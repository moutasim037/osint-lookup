"""Optional "Google account" step for Gmail addresses, using GHunt in its own virtual environment.

Off by default (needs --ghunt and a credentials file the user created). What this module guarantees:

* The credentials file is only READ. It must be a regular file you own, mode 0600, outside the project
  folder, in a directory nobody else can write to. Nothing is ever written back to it.
* GHunt runs in a child process with a throw-away HOME (mode 0700, tmpfs when available) that holds a
  private copy of the file. GHunt refreshes and re-saves its tokens there; the folder is shredded after
  every run. The tool never prints, logs, caches or stores the file's content or any token in it.
* Every text that leaves this module (errors, results) goes through redact(): every string value from the
  credentials file, and anything that looks like a Google token or cookie, is replaced by [redacted].
* The child gets a clean environment (no proxy variables, no tokens from your shell), no stdin (GHunt can
  never ask you to log in), CPU/memory/file-size limits and a timeout.
* Only a fixed list of fields from GHunt's JSON is kept (see summarize()).

GHunt itself is a third-party tool that talks to Google's private APIs. It breaks when Google changes
them, and Google can lock the account whose credentials it uses. Use a secondary account.
"""
import base64
import json
import os
import re
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

GMAIL_DOMAINS = ("gmail.com", "googlemail.com")
MAX_CREDS_BYTES = 65536
RUN_TIMEOUT = 120
MIN_GAP = 5.0          # seconds between two GHunt runs in one process
MAX_RUNS = 5           # GHunt runs per process (so a long --file list cannot hammer Google)
GHUNT_CODE = "from ghunt.cli import parse_and_run; parse_and_run()"
SECRET_SHAPES = re.compile(
    r"(aas_et/[A-Za-z0-9_\-./=]{10,}|oauth2_4/[A-Za-z0-9_\-./=]{10,}|ya29\.[A-Za-z0-9_\-.]{10,}"
    r"|1//[A-Za-z0-9_\-]{20,}|[A-Za-z0-9+/_\-]{60,}={0,2})")

_state = {"runs": 0, "last": 0.0}


class GoogleError(Exception):
    """Message is already safe to show (no secrets)."""


def is_gmail(addr):
    return addr.rsplit("@", 1)[-1].lower() in GMAIL_DOMAINS


def _clean(v, n=200):
    s = "".join(ch if ch.isprintable() else " " for ch in str(v if v is not None else ""))
    return s.strip()[:n]


# ------------------------------------------------------------------ credentials file
def _flatten(o, out):
    if isinstance(o, dict):
        for v in o.values():
            _flatten(v, out)
    elif isinstance(o, (list, tuple)):
        for v in o:
            _flatten(v, out)
    elif isinstance(o, str) and len(o) >= 8:
        out.add(o)


def load_creds(path, project_root):
    """Validate the file and return (raw_bytes, secrets). Raises GoogleError with a safe message.
    Opens with O_NOFOLLOW and checks the open descriptor, so a swap between check and read is not possible."""
    p = Path(os.path.expanduser(str(path)))
    try:
        p = p.absolute()
        real = p.resolve()
    except OSError:
        raise GoogleError("credentials path cannot be resolved")
    root = Path(project_root).resolve()
    if real == root or root in real.parents:
        raise GoogleError("the credentials file must be OUTSIDE the project folder (so it can never be committed or copied)")
    parent = p.parent
    try:
        pst = os.stat(parent)
    except OSError:
        raise GoogleError(f"folder of the credentials file not found: {_clean(parent)}")
    if pst.st_uid not in (os.geteuid(), 0) or (pst.st_mode & 0o022 and not pst.st_mode & stat.S_ISVTX):
        raise GoogleError(f"the folder {_clean(parent)} must be owned by you and not writable by group/others (chmod go-w)")
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise GoogleError(f"credentials file not found: {_clean(p)} (see README: Google account step)")
    except OSError:
        raise GoogleError("credentials file cannot be opened (a symlink is not accepted; give the real path)")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GoogleError("credentials path is not a regular file")
        if st.st_uid != os.geteuid():
            raise GoogleError("credentials file must be owned by you")
        if st.st_mode & 0o077:
            raise GoogleError(f"credentials file permissions are too open ({oct(st.st_mode & 0o777)}). Run: chmod 600 {_clean(p)}")
        if not 0 < st.st_size <= MAX_CREDS_BYTES:
            raise GoogleError("credentials file has an unexpected size")
        raw = b""
        while len(raw) <= MAX_CREDS_BYTES:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    secrets = {raw.decode("utf-8", "ignore").strip()}
    try:
        data = json.loads(base64.b64decode(raw.strip(), validate=False))
        ok = (isinstance(data, dict) and data.get("cookies") and data.get("osids")
              and isinstance(data.get("android"), dict) and data["android"].get("master_token"))
    except Exception:
        ok = False
    if not ok:
        raise GoogleError("credentials file is not a GHunt session file (expected the creds.m that `ghunt login` creates)")
    _flatten(data, secrets)
    return raw, {s for s in secrets if len(s) >= 8}


def redact(text, secrets, shapes=True):
    """Replace every known secret string (and, with shapes=True, anything that looks like a token)."""
    s = str(text)
    for sec in sorted(secrets or (), key=len, reverse=True):
        s = s.replace(sec, "[redacted]")
    return SECRET_SHAPES.sub("[redacted]", s) if shapes else s


# ------------------------------------------------------------------ run GHunt
def _private_tmp():
    base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    d = Path(tempfile.mkdtemp(prefix="osint-ghunt-", dir=base))
    os.chmod(d, 0o700)
    return d


def _limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (RUN_TIMEOUT, RUN_TIMEOUT + 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (20_000_000, 20_000_000))
    os.setsid()


def _shred(d):
    """Overwrite files with zeros, then remove the folder."""
    try:
        for f in Path(d).rglob("*"):
            if f.is_file() and not f.is_symlink():
                try:
                    n = f.stat().st_size
                    with open(f, "r+b") as fh:
                        fh.write(b"\0" * n)
                        fh.flush()
                        os.fsync(fh.fileno())
                except OSError:
                    pass
    finally:
        shutil.rmtree(d, ignore_errors=True)


def ghunt_python(project_root, override=None):
    py = Path(override) if override else Path(project_root) / ".venv-ghunt" / "bin" / "python"
    if not py.exists():
        raise GoogleError("GHunt is not installed. Run ./install-ghunt.sh (separate virtual environment, hash-pinned).")
    return py


def run(email, creds_path, project_root, python=None, extra_env=None):
    """Return the summarized Google data (dict), or raise GoogleError (message safe)."""
    if _state["runs"] >= MAX_RUNS:
        raise GoogleError(f"GHunt limit reached ({MAX_RUNS} lookups per run); start a new run for more")
    py = ghunt_python(project_root, python)
    raw, secrets = load_creds(creds_path, project_root)
    wait = _state["last"] + MIN_GAP - time.time()
    if wait > 0:
        time.sleep(wait)
    _state["runs"] += 1
    _state["last"] = time.time()
    tmp = _private_tmp()
    try:
        cdir = tmp / ".malfrats" / "ghunt"
        cdir.mkdir(parents=True, mode=0o700)
        cf = cdir / "creds.m"
        fd = os.open(cf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        out = tmp / "out.json"
        env = {"HOME": str(tmp), "TMPDIR": str(tmp), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1", "NO_COLOR": "1", "TERM": "dumb"}
        env.update(extra_env or {})
        try:
            cp = subprocess.run([str(py), "-c", GHUNT_CODE, "email", email, "--json", str(out)],
                                cwd=tmp, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=RUN_TIMEOUT, preexec_fn=_limits)
        except subprocess.TimeoutExpired:
            raise GoogleError("GHunt timed out (Google may be slow or blocking this network); nothing was counted")
        text = redact((cp.stdout or b"").decode("utf-8", "replace") + "\n" + (cp.stderr or b"").decode("utf-8", "replace"), secrets)
        low = text.lower()
        if not out.exists():
            if "wasn't found" in low or "does not match a public google account" in low:
                raise GoogleError("not found: this address is not a public Google account (or Google hid it)")
            if any(k in low for k in ("invalidsession", "session", "creds", "master token", "oauth")):
                raise GoogleError("GHunt session rejected or expired. Create a fresh creds.m with `ghunt login` (README step 4)")
            if any(k in low for k in ("429", "too many", "captcha", "unusual traffic", "blocked")):
                raise GoogleError("Google rate-limited or challenged this request. Not bypassed; try later from another network")
            if any(k in low for k in ("modulenotfound", "importerror", "no module named")):
                raise GoogleError("GHunt environment is broken. Re-run ./install-ghunt.sh")
            raise GoogleError(f"GHunt failed (exit code {cp.returncode}); Google probably changed something. No data was counted")
        try:
            js = json.loads(out.read_text("utf-8"))
        except Exception:
            raise GoogleError("GHunt wrote output this tool cannot read; Google or GHunt changed. No data was counted")
        return summarize(js, secrets)
    finally:
        _shred(tmp)


# ------------------------------------------------------------------ keep a fixed list of fields
def _g(o, *keys):
    for k in keys:
        if not isinstance(o, dict):
            return None
        o = o.get(k)
    return o


def _safe_url(u):
    try:
        p = urlparse(str(u))
        return str(u)[:300] if p.scheme == "https" and p.hostname else ""
    except Exception:
        return ""


def summarize(js, secrets=()):
    """GHunt `email --json` output -> small dict of public fields. Names are NOT in the data: Google
    removed them from the API GHunt 2.3.x uses, so this step cannot return the account name."""
    c = js.get("PROFILE_CONTAINER") if isinstance(js, dict) else None
    if not isinstance(c, dict):
        return {"found": False}
    prof = c.get("profile") or {}
    d = {"found": True}
    d["gaia_id"] = _clean(prof.get("personId"), 40)
    em = _g(prof, "emails", "PROFILE", "value")
    if em:
        d["email"] = _clean(em, 120)
    d["last_profile_edit"] = _clean(_g(prof, "sourceIds", "PROFILE", "lastUpdated"), 40)
    ph = _g(prof, "profilePhotos", "PROFILE")
    if isinstance(ph, dict):
        d["profile_photo"] = {"custom": not ph.get("isDefault"), "url": _safe_url(ph.get("url")),
                              "average_hash": _clean(ph.get("flathash"), 32)}
    cv = _g(prof, "coverPhotos", "PROFILE")
    if isinstance(cv, dict):
        d["cover_photo_custom"] = not cv.get("isDefault")
    ut = _g(prof, "profileInfos", "PROFILE", "userTypes")
    if isinstance(ut, list):
        d["user_types"] = [_clean(x, 40) for x in ut[:10]]
    apps = _g(prof, "inAppReachability", "PROFILE", "apps")
    if isinstance(apps, list):
        d["activated_services"] = [_clean(x, 40) for x in apps[:20]]
    ext = prof.get("extendedData") or {}
    d["workspace_customer_id"] = _clean(_g(ext, "dynamiteData", "customerId"), 40)
    d["enterprise_user"] = bool(_g(ext, "gplusData", "isEntrepriseUser"))
    pg = c.get("play_games")
    if isinstance(pg, dict):
        d["play_games"] = {"name": _clean(pg.get("name"), 80), "id": _clean(pg.get("id"), 40)}
    maps = c.get("maps") or {}
    st = maps.get("stats")
    if isinstance(st, dict):
        d["maps_stats"] = {_clean(k, 40): _clean(v, 20) for k, v in list(st.items())[:15]}
    revs = maps.get("reviews") if isinstance(maps.get("reviews"), list) else []
    d["maps_reviews_total"] = len(revs)
    d["maps_reviews"] = [{"place": _clean(_g(r, "location", "name"), 100), "address": _clean(_g(r, "location", "address"), 120),
                          "rating": r.get("rating"), "date": _clean(r.get("date"), 30), "comment": _clean(r.get("comment"), 200)}
                         for r in revs[:10] if isinstance(r, dict)]
    photos = maps.get("photos") if isinstance(maps.get("photos"), list) else []
    d["maps_photos_total"] = len(photos)
    cal = c.get("calendar")
    d["public_calendar"] = bool(cal)
    if isinstance(cal, dict):
        ev = _g(cal, "events", "items")
        d["calendar_events_seen"] = len(ev) if isinstance(ev, list) else 0
    # last line of defence: no string from the credentials file may survive into the report/cache
    return json.loads(redact(json.dumps(d, ensure_ascii=False), secrets, shapes=False))


def lines(d):
    """Plain-text lines of a summarized result, for the terminal."""
    if not d.get("found"):
        return ["no public Google account data returned"]
    out = [f"Gaia ID: {d.get('gaia_id') or '-'}", f"Last profile edit: {d.get('last_profile_edit') or '-'}"]
    pp = d.get("profile_photo")
    if pp:
        out.append("Profile photo: " + (f"custom, average-hash {pp.get('average_hash') or '-'}" if pp["custom"] else "default"))
    if d.get("user_types"):
        out.append("User types: " + ", ".join(d["user_types"]))
    if d.get("activated_services"):
        out.append("Activated services: " + ", ".join(d["activated_services"]))
    if d.get("workspace_customer_id") or d.get("enterprise_user"):
        out.append(f"Workspace customer ID: {d.get('workspace_customer_id') or '-'}  enterprise: {d.get('enterprise_user')}")
    if d.get("play_games"):
        out.append(f"Play Games: {d['play_games']['name']} ({d['play_games']['id']})")
    out.append(f"Maps: {d.get('maps_reviews_total', 0)} review(s), {d.get('maps_photos_total', 0)} photo(s) seen")
    for r in d.get("maps_reviews", [])[:5]:
        out.append(f"  - {r['place']} ({r['rating']}/5, {r['date']})")
    out.append("Public calendar: " + ("yes" if d.get("public_calendar") else "no"))
    return out
