#!/usr/bin/env python3
"""Free OSINT lookup: username (Maigret), email (holehe), phone (PhoneInfoga).

Every hit is re-verified before it is shown as a match and gets a 0-100 confidence
score. Results are labelled Confirmed / Possible; errors, captchas and blocks are
flagged, never counted. Only the sites being checked are contacted: no telemetry,
no third-party APIs, no CAPTCHA or block bypassing, no password-recovery probes.
History is stored encrypted (gpg, AES256). See README.md.
"""
import argparse, asyncio, csv, difflib, getpass, hashlib, hmac, html, io, json, os
import random, re, shutil, string, subprocess, sys, tarfile, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlparse, urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import apiprobe, autolock, googleacct, identity  # noqa: E402
from i18n import tr  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HISTORY = ROOT / "history"
STATE = ROOT / "state"
CACHE_TTL = 24 * 3600
UA = ("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")

# ------------------------------------------------------------ input validation
# Allow-lists. Nothing outside these patterns ever reaches a subprocess argument,
# a file name, a URL or a report. No shell is used anywhere (argument lists only).
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9._\-]{0,63}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,24}$")
PHONE_RE = re.compile(r"^\+?[\d\s().\-]{7,25}$")
SITE_RE = re.compile(r"^[A-Za-z0-9 ._\-]{1,40}$")
PROXY_RE = re.compile(r"^(socks5h?|socks4a?|https?)://[A-Za-z0-9._~%:@\-\[\]]+(:\d{1,5})?/?$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")

CATEGORIES = {  # --sites aliases -> Maigret tags
    "social": "social", "dev": "coding", "coding": "coding", "gaming": "gaming", "video": "video",
    "music": "music", "photo": "photo", "news": "news", "finance": "finance", "crypto": "crypto",
    "blog": "blog", "forum": "forum", "art": "art", "sport": "sport", "tech": "tech",
    "education": "education", "business": "business", "streaming": "streaming", "hobby": "hobby"}
EMAIL_CATEGORIES = {  # --sites aliases -> holehe module folders
    "social": ["social_media"], "dev": ["programing", "software"], "coding": ["programing"],
    "music": ["music"], "shopping": ["shopping"], "jobs": ["jobs"], "forum": ["forum"],
    "video": ["medias"], "media": ["medias"], "payment": ["payment"], "sport": ["sport"],
    "learning": ["learning"], "mail": ["mails"], "software": ["software"]}


def clean(s, n=300):
    """Make untrusted text safe for a terminal (no escape sequences or bidi tricks)."""
    return CTRL_RE.sub("?", str(s))[:n]


def clean_ml(s, n=6000):
    """Like clean() but keeps newlines and tabs (multi-line tool output)."""
    return "".join(ch if ch in "\n\t" else CTRL_RE.sub("?", ch) for ch in str(s)[:n])


def validate_target(raw, forced=None, region=None):
    """Return (kind, normalized). Raises ValueError for anything not on the allow-list."""
    s = (raw or "").strip()
    if not s or len(s) > 254:
        raise ValueError("empty or too long")
    if CTRL_RE.search(s):
        raise ValueError("control characters are not allowed")
    kind = forced
    if not kind:
        if EMAIL_RE.match(s):
            kind = "email"
        elif PHONE_RE.match(s) and len(re.sub(r"\D", "", s)) >= 7 and (
                s.startswith("+") or re.search(r"[\s().\-]", s) or s.isdigit()):
            kind = "phone"
        else:
            kind = "username"
    if kind == "email":
        if not EMAIL_RE.match(s) or len(s) > 254:
            raise ValueError("not a valid email address")
        return kind, s
    if kind == "username":
        if not USERNAME_RE.match(s) or set(s) <= {"."}:
            raise ValueError("username must be 1-64 chars of letters, digits, . _ - (not starting with -)")
        return kind, s
    if kind == "phone":
        if not PHONE_RE.match(s):
            raise ValueError("not a phone number")
        import phonenumbers
        try:
            if s.startswith("+"):
                pn = phonenumbers.parse(s)
            elif region and re.match(r"^[A-Za-z]{2}$", region):
                pn = phonenumbers.parse(s, region.upper())
            else:
                raise ValueError("phone numbers need a country code, e.g. +14155552671 (or --region US)")
        except phonenumbers.NumberParseException as e:
            raise ValueError(f"cannot parse phone number: {e}")
        return kind, phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.E164)
    raise ValueError("unknown type")


def valid_proxy(p):
    if p and not PROXY_RE.match(p):
        raise ValueError("--proxy must look like socks5h://127.0.0.1:9050 (socks5, socks5h, socks4, http, https)")
    return p


def safe_url(u):
    """Only plain http(s) URLs without whitespace/quotes may become links."""
    return bool(u) and isinstance(u, str) and re.match(r"^https?://[^\s<>\"'`]{1,2000}$", u) is not None


# ------------------------------------------------------------------ output
C = {"g": "\033[32m", "y": "\033[33m", "r": "\033[31m", "d": "\033[2m", "b": "\033[1m", "0": "\033[0m"}
if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    C = {k: "" for k in C}
plock = threading.Lock()
SAY_SINK = None      # the local web UI sets these to show live progress
RESULT_SINK = None


def say(msg=""):
    with plock:
        print(msg, flush=True)
        if SAY_SINK:
            SAY_SINK(msg)


class Result:
    def __init__(self, source, site, url, label, reason, extra=None, score=0, checks=None):
        self.source, self.site, self.url, self.label, self.reason = source, site, url, label, reason
        self.extra, self.score, self.checks = extra or {}, score, checks or []

    def d(self):
        return dict(self.__dict__)

    @staticmethod
    def from_d(d):
        return Result(d["source"], d["site"], d["url"], d["label"], d["reason"], d.get("extra"),
                      d.get("score", 0), d.get("checks"))


def score_of(checks):
    """checks = [(name, passed, weight)] -> 0-100 by weight of passed checks."""
    tot = sum(w for _, _, w in checks) or 1
    return round(100 * sum(w for _, ok, w in checks if ok) / tot)


def show(r):
    if RESULT_SINK:
        RESULT_SINK(r)
    col = {"Confirmed": C["g"], "Possible": C["y"], "Flagged": C["r"]}[r.label]
    say(f"  {col}[{r.label:9} {r.score:>3}]{C['0']} {clean(r.site, 40):<28} {clean(r.url or '')}  {C['d']}{clean(r.reason)}{C['0']}")


# --------------------------------------------------- encryption / secure delete
_PASS = {}


def get_passphrase(confirm=False):
    if "p" in _PASS:
        return _PASS["p"]
    pf = os.environ.get("OSINT_PASSPHRASE_FILE")
    if pf:
        p = Path(pf).read_text().splitlines()[0]
    elif sys.stdin.isatty():
        p = getpass.getpass("History passphrase (used to encrypt/decrypt saved results): ")
        if confirm and not (HISTORY / "passcheck.key").exists():
            if getpass.getpass("Repeat passphrase (first use, there is no recovery): ") != p:
                sys.exit("Passphrases differ.")
    else:
        sys.exit("No terminal for the passphrase. Use --no-history, or set OSINT_PASSPHRASE_FILE=/path/to/file (chmod 600).")
    try:
        set_passphrase(p)
    except ValueError as e:
        sys.exit(str(e))
    return p


def set_passphrase(p):
    """Check p against the history folder (or create the check file on first use) and keep it in memory."""
    if len(p) < 8:
        raise ValueError("Passphrase must be at least 8 characters.")
    chk = HISTORY / "passcheck.key"
    ensure_dir(HISTORY)
    if chk.exists():
        try:
            if decrypt(chk.read_bytes(), p) != b"osint-lookup-passphrase-check":
                raise RuntimeError("mismatch")
        except Exception:
            raise ValueError("Wrong passphrase for this history folder. Nothing was read or written.")
    else:
        chk.write_bytes(encrypt(b"osint-lookup-passphrase-check", p))
        os.chmod(chk, 0o600)
    _PASS["p"] = p
    return p


def _gpg(args, data, passphrase):
    r, w = os.pipe()
    os.write(w, (passphrase + "\n").encode())
    os.close(w)
    try:
        p = subprocess.run(["gpg", "--batch", "--yes", "--quiet", "--no-symkey-cache", "--pinentry-mode", "loopback",
                            "--passphrase-fd", str(r)] + args, input=data, capture_output=True, pass_fds=(r,), timeout=120)
    finally:
        os.close(r)
    if p.returncode != 0:
        raise RuntimeError("gpg failed: " + clean(p.stderr.decode("utf-8", "replace"), 200))
    return p.stdout


def encrypt(data, passphrase):
    if not shutil.which("gpg"):
        sys.exit("gpg not found. Install it: sudo apt install gnupg")
    return _gpg(["--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3", "--s2k-count", "65011712", "-o", "-"],
                data, passphrase)


def decrypt(data, passphrase):
    return _gpg(["--decrypt", "-o", "-"], data, passphrase)


def secure_delete(path):
    """Overwrite with random bytes, fsync, then unlink. Best effort: SSD wear levelling and
    journaling/snapshot file systems can keep old copies; full-disk encryption is the real protection."""
    path = Path(path)
    if path.is_dir() and not path.is_symlink():
        for c in path.iterdir():
            secure_delete(c)
        path.rmdir()
        return
    try:
        if path.is_file() and not path.is_symlink():
            size = path.stat().st_size
            with open(path, "r+b", buffering=0) as f:
                for _ in range(2):
                    f.seek(0)
                    left = size
                    while left > 0:
                        n = min(left, 1 << 20)
                        f.write(os.urandom(n))
                        left -= n
                    os.fsync(f.fileno())
    finally:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def ensure_dir(p):
    p.mkdir(mode=0o700, exist_ok=True)
    os.chmod(p, 0o700)
    return p


def purge(days):
    n = 0
    if HISTORY.exists():
        cutoff = time.time() - days * 86400
        for f in HISTORY.glob("*.gpg"):
            if f.is_file() and f.stat().st_mtime <= cutoff:
                secure_delete(f)
                n += 1
    say(f"Purged {n} encrypted file(s) older than {days} day(s) (history archives and cache entries).")
    return n


def cache_key(kind, norm, opts):
    return hmac.new(get_passphrase().encode(), f"{kind}|{norm}|{opts}".encode(), hashlib.sha256).hexdigest()[:40]


def cache_get(key):
    f = HISTORY / f"cache_{key}.json.gpg"
    if not f.exists() or time.time() - f.stat().st_mtime > CACHE_TTL:
        return None
    try:
        d = json.loads(decrypt(f.read_bytes(), get_passphrase()))
    except Exception:
        return None
    return d


def cache_put(key, payload):
    ensure_dir(HISTORY)
    f = HISTORY / f"cache_{key}.json.gpg"
    f.write_bytes(encrypt(json.dumps(payload, default=str).encode(), get_passphrase()))
    os.chmod(f, 0o600)


# ---------------------------------------------------------------- username
class Fetcher:
    """httpx client with per-host rate limiting (min delay between requests)."""

    def __init__(self, timeout, delay, proxy=None):
        import httpx
        kw = {"proxy": proxy} if proxy else {}
        self.client = httpx.Client(timeout=timeout, follow_redirects=True, trust_env=False,
                                   headers={"User-Agent": UA, "Accept-Language": "en-US,en;q=0.8"}, **kw)
        self.delay, self.last, self.lock, self.proxy = delay, {}, threading.Lock(), proxy
        self.nofollow = httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                                     headers={"User-Agent": UA}, **kw)

    def _wait(self, url):
        host = urlparse(url).netloc
        with self.lock:
            wait = self.last.get(host, 0) + self.delay - time.time()
            self.last[host] = max(time.time(), self.last.get(host, 0) + self.delay)
        if wait > 0:
            time.sleep(wait)

    def get_raw(self, url, max_bytes):
        """One request, no redirect following, body capped. -> (status, content-type, bytes, location) or None."""
        self._wait(url)
        try:
            with self.nofollow.stream("GET", url) as r:
                data = b""
                if r.status_code == 200:
                    for chunk in r.iter_bytes():
                        data += chunk
                        if len(data) > max_bytes:
                            return None
                return r.status_code, r.headers.get("content-type", ""), data, r.headers.get("location", "")
        except Exception:
            return None

    def get(self, url):
        self._wait(url)
        try:
            r = self.client.get(url)
            return r.status_code, r.text[:400000], str(r.url)
        except Exception as e:
            return None, "", f"{type(e).__name__}"


BLOCK_MARKERS = ["captcha", "cf-chl", "just a moment", "attention required",
                 "access denied", "unusual traffic", "are you a robot",
                 "verify you are human", "checking your browser", "pardon our interruption",
                 "request blocked", "bot detection", "security check"]
NOTFOUND_MARKERS = ["page not found", "user not found", "profile not found",
                    "doesn't exist", "does not exist", "no such user", "account suspended",
                    "this account doesn", "nothing here", "couldn't find", "could not find"]


def strip_html(t):
    t = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", t)
    return re.sub(r"\s+", " ", re.sub(r"(?s)<[^>]+>", " ", t))[:30000]


def blocked(status, body):
    if status in (401, 403, 429, 503, 999, 451):
        return f"HTTP {status} (blocked or login wall)"
    title = (re.search(r"(?is)<title[^>]*>(.*?)</title>", body) or [0, ""])[1].lower()
    text = strip_html(body).lower()
    for m in BLOCK_MARKERS:
        if m in title or (m in text and len(text) < 1500):
            return f"challenge/block page ('{m}')"
    return None


def find_emails(text, site_host):
    out = []
    for m in re.finditer(r"[A-Za-z0-9._%+\-]{1,40}@[A-Za-z0-9\-]{1,40}(?:\.[A-Za-z0-9\-]{1,40}){1,3}", text):
        e = m.group(0).strip(".")
        low = e.lower()
        dom = low.split("@")[1]
        if re.search(r"(noreply|no-reply|example\.|sentry|support@|privacy@|abuse@|press@|\.png|\.jpg|\.gif|\.svg|\.webp)", low):
            continue
        if site_host and dom.endswith(site_host.replace("www.", "")):
            continue
        if EMAIL_RE.match(e) and e not in out:
            out.append(e)
    return out[:3]


def control_url(url, username, ctrl):
    """Swap the username for a made-up one in the URL path/query only, never in the host."""
    sp = urlsplit(url)
    def sub(part):
        return part.replace(quote(username), ctrl).replace(username, ctrl)
    new = sp._replace(path=sub(sp.path), query=sub(sp.query), fragment=sub(sp.fragment))
    return urlunsplit(new)


def verify_profile(fetch, site, url, username, maigret_ids=None):
    """Second, independent request + content checks. Returns Result with a score."""
    checks = [("maigret_claimed", True, 10)]
    s, body, final = fetch.get(url)
    if s is None:
        return Result("username", site, url, "Flagged", f"re-check failed: {final}", score=0)
    b = blocked(s, body)
    if b:
        return Result("username", site, url, "Flagged", "re-check " + b, score=0)
    if s >= 400:
        return Result("username", site, url, "Flagged", f"re-check returned HTTP {s}, likely not a real profile (rejected)", score=0)
    text = strip_html(body)
    title = (re.search(r"(?is)<title[^>]*>(.*?)</title>", body) or [0, ""])[1].lower()
    for m in NOTFOUND_MARKERS:
        if m in title or (m in text.lower() and len(text) < 3000):
            return Result("username", site, url, "Flagged", f"page says '{m}' (rejected as false positive)", score=0)
    checks += [("recheck_ok", True, 25), ("no_notfound_text", True, 10)]
    ctrl = "zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    curl_ = control_url(url, username, ctrl)
    cs, cbody, _ = fetch.get(curl_) if curl_ != url else (None, "", "")
    has_name = username.lower() in unquote(body).lower()
    same = None
    if cs == 200:
        same = difflib.SequenceMatcher(None, strip_html(cbody)[:8000], text[:8000]).quick_ratio()
    if cs == 200 and same is not None and same > 0.97:
        return Result("username", site, url, "Flagged",
                      "site serves the same page for a made-up username (cannot tell, not counted)", score=0)
    ctrl_ok = bool(cs) and (cs != 200 or same is not None)
    checks += [("name_in_page", has_name, 30), ("control_differs", ctrl_ok, 25)]
    ctrl_note = (f"made-up username gives HTTP {cs}" if cs and cs != 200 else
                 "made-up username gives a different page" if cs == 200 else "no control available")
    extra = {}
    emails = find_emails(text, urlparse(url).netloc)
    if emails:
        extra["emails"] = emails
    sc = score_of(checks)
    if has_name and curl_ != url:
        res = Result("username", site, url, "Confirmed",
                     f"2nd request HTTP {s}, page contains the username, {ctrl_note}", extra, sc, checks)
        attach_identity(res, fetch, body, url, username, cbody if cs == 200 else "")
        return res
    sc = min(sc, 69)
    if has_name:
        return Result("username", site, url, "Possible", f"2nd request HTTP {s}, username on page, no control possible", extra, sc, checks)
    res = Result("username", site, url, "Possible",
                 f"2nd request HTTP {s} but username not in page text (JS-rendered or redirect), {ctrl_note}", extra, sc, checks)
    return api_upgrade(res, fetch, site, username, ctrl, body, url)


def site_entry(site):
    """Maigret's own record of a site (URL patterns, public API endpoint), or None."""
    global _SITES
    if _SITES is None:
        _SITES = {}
        try:
            f = STATE / "sites.json"
            if not f.exists():
                import maigret
                f = Path(maigret.__file__).parent / "resources" / "data.json"
            _SITES = json.loads(f.read_text()).get("sites", {})
        except Exception:
            pass
    return _SITES.get(site)


_SITES = None


def api_upgrade(res, fetch, site, username, ctrl, body, url):
    """Possible + site has a public JSON/API endpoint in Maigret's data: ask it, real name vs made-up name."""
    verdict, note, host = apiprobe.check(fetch, site_entry(site), username, ctrl)
    if verdict == "confirmed":
        res.label, res.score = "Confirmed", 80
        res.checks = res.checks + [("api_probe_real_yes_fake_no", True, 40)]
        res.reason = f"{note} (profile page is JS-rendered; API host {clean(host, 60)})"
        res.extra["api_probe"] = "confirmed"
        attach_identity(res, fetch, body, url, username, "")
    elif verdict == "rejected":
        res.label, res.score = "Flagged", 0
        res.reason = f"{note}. Page said Possible only because it is JS-rendered."
        res.extra["api_probe"] = "rejected"
    elif note:
        res.reason += f"; {note}"
    return res


def attach_identity(res, fetch, body, url, username, control_body):
    """Store what identifies the person on this profile (avatar hash, name, bio, links) for grouping."""
    try:
        fp = identity.extract(body, url, username, res.site)
        ctrl = identity.extract(control_body, url, "zq", res.site) if control_body else None
        fp = identity.strip_generic(fp, ctrl)
        av = identity.fetch_avatar(fetch, fp["image_url"]) if fp.get("image_url") else None
        if av:
            fp["avatar_sha"] = av
        fp.pop("image_url", None)
        res.extra["fp"] = {k: v for k, v in fp.items() if v not in ("", None, [])}
    except Exception as e:
        res.extra["fp_error"] = type(e).__name__


def sites_args(args):
    """--sites -> Maigret flags. Categories become --tags, names become --site. No mixing."""
    if not args.sites:
        return []
    items = [x.strip() for x in args.sites.split(",") if x.strip()]
    cats = [CATEGORIES[x.lower()] for x in items if x.lower() in CATEGORIES]
    names = [x for x in items if x.lower() not in CATEGORIES]
    if cats and names:
        sys.exit("--sites: use either categories or site names, not both.")
    for n in names:
        if not SITE_RE.match(n):
            sys.exit(f"--sites: bad site name {clean(n, 40)!r}")
    out = []
    if cats:
        out += ["--tags", ",".join(dict.fromkeys(cats))]
    for n in names:
        out += ["--site", n]
    return out


def maigret_db():
    f = STATE / "sites.json"
    return ["--db", str(f)] if f.exists() else []


def run_maigret(username, args, outdir):
    exe = shutil.which("maigret", path=str(Path(sys.executable).parent)) or "maigret"
    mdir = ensure_dir(outdir / "maigret")
    cmd = [exe, "--timeout", str(args.timeout), "--retries", "1",
           "-n", str(args.connections), "--no-recursion", "--no-progressbar", "--no-color",
           "--no-autoupdate", "-J", "simple", "--folderoutput", str(mdir)] + maigret_db()
    if args.proxy:
        cmd += ["--proxy", args.proxy]
    if not args.all_sites and "--site" not in sites_args(args):
        cmd += ["--top-sites", str(args.top_sites)]
    cmd += sites_args(args)
    cmd += ["--", username]
    say(f"{C['b']}Step 1/2: Maigret{C['0']} ({'all sites' if args.all_sites else ('selected sites' if '--site' in sites_args(args) else 'top ' + str(args.top_sites) + ' sites')}"
        f"{', ' + clean(args.sites) if args.sites else ''}, {args.connections} parallel connections, {args.timeout}s timeout)")
    p = autolock.track_proc(subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"))
    raw = []
    for line in p.stdout:
        raw.append(line)
        if line.startswith("[+]") or line.startswith("[!]"):
            say("  maigret " + clean(line.rstrip()))
        if line.startswith("[!] Too many errors"):
            args._mg_warn.append(clean(line.strip()[4:]))
    p.wait()
    (outdir / "maigret.log").write_text("".join(raw))
    jf = next(iter(mdir.glob("report_*_simple.json")), None)
    if not jf:
        say(f"{C['r']}Maigret produced no report (see maigret.log){C['0']}")
        return {}
    return json.loads(jf.read_text())


def do_username(username, args, outdir):
    args._mg_warn = []
    data = run_maigret(username, args, outdir)
    results, errors, claimed = [], [], []
    for site, v in (data or {}).items():
        st = v.get("status", {})
        s = st.get("status")
        if s == "Claimed":
            claimed.append((site, v.get("url_user") or st.get("url")))
        elif s == "Unknown":
            errors.append(Result("username", site, v.get("url_user"), "Flagged",
                                 f"site error/block, skipped: {clean(st.get('error') or st.get('context') or 'unknown', 120)}"))
    say(f"\n{C['b']}Re-verifying {len(claimed)} Maigret hit(s){C['0']} (second request + page content + made-up-username control, {args.delay}s per-host delay)")
    fetch = Fetcher(args.timeout, args.delay, args.proxy)
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(verify_profile, fetch, site, url, username): site for site, url in claimed}
        for f in as_completed(futs):
            try:
                r = f.result()
            except Exception as e:
                r = Result("username", futs[f], None, "Flagged", f"verification crashed: {type(e).__name__}")
            ids = (data.get(r.site, {}).get("status", {}) or {}).get("ids", {})
            if isinstance(ids, dict) and ids:
                r.extra["ids"] = {clean(k, 40): clean(v if not isinstance(v, (list, tuple)) else ", ".join(map(str, v)), 200)
                                  for k, v in list(ids.items())[:12]}
            show(r)
            results.append(r)
    results += errors
    if errors:
        say(f"  {C['d']}{len(errors)} site(s) returned errors/blocks and were skipped (listed in report){C['0']}")
    meta = {"sites_hit_by_maigret": len(claimed), "sites_errored_in_json": len(errors)}
    for i, w in enumerate(args._mg_warn):
        meta[f"maigret_warning_{i+1}"] = w + " (those sites were skipped by Maigret, not counted as matches)"
    return results, meta


# ------------------------------------------------------------------- email
def email_modules(args):
    import holehe.core as hc
    import holehe.modules as hm
    mods = hc.get_functions(hc.import_submodules(hm), type("A", (), {"nopasswordrecovery": True})())
    off = set()
    f = STATE / "email_disabled.json"
    if f.exists():
        off = set(json.loads(f.read_text()).get("disabled", []))
    mods = [m for m in mods if m.__name__ not in off]
    if args.sites:
        items = [x.strip().lower() for x in args.sites.split(",") if x.strip()]
        folders, names = [], []
        for i in items:
            if i in EMAIL_CATEGORIES:
                folders += EMAIL_CATEGORIES[i]
            elif SITE_RE.match(i):
                names.append(i)
            else:
                sys.exit(f"--sites: bad name {clean(i, 40)!r}")
        mods = [m for m in mods if m.__module__.split(".")[2:3] and (
            m.__module__.split(".")[2] in folders or m.__name__.lower() in names)]
        if not mods:
            sys.exit("--sites: no email module matched. Categories: " + ", ".join(sorted(EMAIL_CATEGORIES)))
    return hc, mods


def host_url(domain):
    """https://domain only for a real host name; holehe sometimes returns none (then no link, site = module name)."""
    d = str(domain or "")
    return f"https://{d}" if re.match(r"^[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+$", d) else None


def do_email(email, args, outdir):
    import httpx
    hc, mods = email_modules(args)
    say(f"{C['b']}Step 1/{2 if getattr(args, 'ghunt', False) else 1}: holehe{C['0']} ({len(mods)} sites, password-recovery probes disabled, {args.workers} parallel, {args.timeout}s timeout)")
    results = []

    async def one(client, mod, sem, delay):
        async with sem:
            await asyncio.sleep(random.uniform(0, delay))
            out = []
            await hc.launch_module(mod, email, client, out)
            return out[0] if out else None

    async def run_all(modlist):
        sem = asyncio.Semaphore(args.workers)
        kw = {"proxy": args.proxy} if args.proxy else {}
        async with httpx.AsyncClient(timeout=args.timeout, headers={"User-Agent": UA}, trust_env=False, **kw) as client:
            return await asyncio.gather(*[one(client, m, sem, args.delay * 3) for m in modlist])

    first = [o for o in asyncio.run(run_all(mods)) if o]
    pos = [o for o in first if o.get("exists") and not o.get("rateLimit")]
    say(f"  pass 1 done: {len(first)} sites queried, {len(pos)} positive. Re-verifying positives with a second request...")
    time.sleep(2)
    modmap = {m.__name__: m for m in mods}
    second = {}
    if pos:
        for o in asyncio.run(run_all([modmap[o["name"]] for o in pos if o["name"] in modmap])):
            if o:
                second[o["name"]] = o
    for o in first:
        dom = clean(o.get("domain") or o.get("name") or "unknown", 80)
        url = host_url(o.get("domain"))
        extra = {k: clean(o.get(k)) for k in ("emailrecovery", "phoneNumber", "others") if o.get(k)}
        if o.get("name"):
            extra["module"] = clean(o.get("name"), 60)
        if o.get("rateLimit") or not o.get("exists"):
            continue
        s2 = second.get(o.get("name"))
        if s2 and s2.get("exists") and not s2.get("rateLimit"):
            checks = [("first_pass", True, 40), ("second_pass", True, 40), ("no_page_evidence_cap", False, 10)]
            r = Result("email", dom, url, "Confirmed",
                       "site's own sign-up/login check said 'registered' in two separate requests", extra, score_of(checks), checks)
        elif s2 and s2.get("rateLimit"):
            checks = [("first_pass", True, 40), ("second_pass", False, 40), ("not_blocked", False, 20)]
            r = Result("email", dom, url, "Possible", "positive once, second request blocked/rate-limited", extra, score_of(checks), checks)
        else:
            checks = [("first_pass", True, 40), ("second_pass", False, 40), ("stable", False, 20)]
            r = Result("email", dom, url, "Possible", "positive once, second request disagreed (unstable)", extra, score_of(checks), checks)
        show(r)
        results.append(r)
    flagged = [o for o in first if o.get("rateLimit")]
    for o in flagged:
        dom = clean(o.get("domain") or o.get("name"), 80)
        results.append(Result("email", dom, host_url(o.get("domain")),
                              "Flagged", "rate-limited, blocked or errored, not counted"))
    if flagged:
        say(f"  {C['y']}{len(flagged)} of {len(first)} sites rate-limited/errored/blocked and skipped, NOT counted as matches (listed in report).{C['0']}")
        say(f"  {C['d']}Many blocks usually mean your IP is flagged (VPN/datacenter). Try again later; this tool does not bypass blocks.{C['0']}")
    if not any(r.label != "Flagged" for r in results):
        say(f"  No registered accounts found among the sites that answered ({len(first) - len(flagged)} sites).")
    say(f"  {C['d']}Note: holehe asks each site's sign-up/reset endpoint, so there is no profile page to re-read; "
        f"'Confirmed' means two consistent answers (max score 80).{C['0']}")
    meta = {"sites_queried": len(first), "positives_first_pass": len(pos)}
    if getattr(args, "ghunt", False):
        meta["google_account"] = google_step(email, args)
    return [r for r in results if r.label != "Flagged"] + [r for r in results if r.label == "Flagged"], meta


def google_step(email, args):
    """Optional step 2 for Gmail addresses (GHunt). Returns the dict stored under meta['google_account']."""
    say(f"\n{C['b']}Step 2/2: Google account{C['0']} (GHunt, optional)")
    if not googleacct.is_gmail(email):
        say("  skipped: GHunt step is only for Gmail addresses (gmail.com, googlemail.com).")
        return {"status": "skipped", "message": "not a Gmail address"}
    say(f"  {C['d']}Asks Google's private APIs about this address with YOUR session file; never bypasses blocks. "
        f"The file is only read; a private copy is shredded after the run.{C['0']}")
    try:
        data = googleacct.run(email, args.ghunt_creds, ROOT, args.ghunt_python)
    except googleacct.GoogleError as e:
        say(f"  {C['y']}{clean(e, 300)}{C['0']}")
        return {"status": "error", "message": clean(e, 300)}
    if not data.get("found"):
        say("  No public Google account data returned.")
        return {"status": "not_found", "message": "no public Google account data returned"}
    for ln in googleacct.lines(data):
        say("  " + clean(ln, 200))
    say(f"  {C['d']}GHunt 2.3.x cannot return the account name (Google removed it from that API). "
        f"The profile-photo value is GHunt's perceptual average-hash.{C['0']}")
    return {"status": "ok", "data": data}


# ------------------------------------------------------------------- phone
LINE_TYPES = {0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE", 3: "TOLL_FREE", 4: "PREMIUM_RATE",
              5: "SHARED_COST", 6: "VOIP", 7: "PERSONAL_NUMBER", 8: "PAGER", 9: "UAN", 10: "VOICEMAIL", 99: "UNKNOWN"}


def do_phone(number, args, outdir):
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone as tz
    say(f"{C['b']}Step 1/1: PhoneInfoga + phonenumbers{C['0']}")
    pn = phonenumbers.parse(number)
    meta = {"e164": phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.E164),
            "international": phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "valid": phonenumbers.is_valid_number(pn), "possible": phonenumbers.is_possible_number(pn),
            "country": geocoder.description_for_number(pn, "en"),
            "region_code": phonenumbers.region_code_for_number(pn),
            "carrier_original": carrier.name_for_number(pn, "en") or "unknown",
            "line_type": LINE_TYPES.get(phonenumbers.number_type(pn), "UNKNOWN"),
            "timezones": list(tz.time_zones_for_number(pn))}
    for k, v in meta.items():
        say(f"  {k:<17} {v}")
    say(f"  {C['d']}Carrier is the ORIGINAL assigned carrier; numbers can be ported to another carrier.{C['0']}")
    if not meta["valid"]:
        say(f"{C['y']}Number is not valid for its country; PhoneInfoga results may be empty.{C['0']}")
    exe = ROOT / "bin" / "phoneinfoga"
    if not exe.exists():
        exe = shutil.which("phoneinfoga")
    pi_text = ""
    if not exe:
        say(f"{C['r']}PhoneInfoga binary not found (run ./install.sh). Showing phonenumbers data only.{C['0']}")
    else:
        say("  running PhoneInfoga local scanner and link generator (ovh, numverify, googlecse are disabled: they call third parties)...")
        try:
            p = subprocess.run([str(exe), "scan", "-D", "ovh", "-D", "numverify", "-D", "googlecse",
                                "-n", meta["e164"]], capture_output=True, text=True, timeout=90,
                               env={"PATH": os.environ.get("PATH", ""), "HOME": str(outdir)})
            pi_text = re.sub(r"\x1b\[[0-9;]*m", "", p.stdout + p.stderr)
        except Exception as e:
            pi_text = f"PhoneInfoga failed: {type(e).__name__}"
        (outdir / "phoneinfoga.txt").write_text(pi_text)
        loc = pi_text.split("Results for local", 1)
        n_links = len(re.findall(r"URL:\s*\S+", pi_text))
        say(f"  {n_links} public-footprint search links generated (listed in the report, never fetched by this tool)")
        if len(loc) == 2:
            say("  Results for local:\n  " + clean_ml(loc[1].strip().replace("\n\n", "\n"), 1500).replace("\n", "\n  "))
    results = []
    for u in list(dict.fromkeys(re.findall(r"URL:\s*(\S+)", pi_text))):
        q = re.search(r"site%3A([\w.\-]+)", u)
        checks = [("link_only", False, 100)]
        r = Result("phone", clean(q.group(1) if q else "search", 60), u if safe_url(u) else None, "Possible",
                   "search link only: open it to check manually, nothing was fetched by this tool", {}, 15, checks)
        results.append(r)
    meta["phoneinfoga_raw"] = pi_text
    return results, meta


# ------------------------------------------------------------------- leads
def collect_leads(results, own):
    """Emails, usernames and profile links found in verified profile data. Unverified pointers."""
    leads = {}

    def add(kind, value, site):
        value = str(value).strip()[:120]
        if not value or value.lower() == own.lower():
            return
        try:
            if kind == "username":
                validate_target(value, "username")
            elif kind == "email":
                validate_target(value, "email")
            elif kind == "link":
                if not safe_url(value):
                    return
        except ValueError:
            return
        leads.setdefault((kind, value), set()).add(site)

    for r in results:
        if r.label == "Flagged":
            continue
        for e in r.extra.get("emails", []) or []:
            add("email", e, r.site)
        ids = r.extra.get("ids") if isinstance(r.extra.get("ids"), dict) else {}
        for k, v in ids.items():
            kl = k.lower()
            parts = [x.strip() for x in str(v).split(",")]
            for x in parts:
                if kl in ("email", "emails"):
                    add("email", x, r.site)
                elif kl in ("username", "nickname", "login"):
                    add("username", x, r.site)
                elif kl in ("fullname", "name", "full_name"):
                    leads.setdefault(("name", x[:80]), set()).add(r.site)
                elif kl in ("links", "other_links", "website", "blog", "homepage", "url") and x.startswith("http"):
                    add("link", x, r.site)
    return [{"type": k, "value": v, "sources": sorted(s)} for (k, v), s in sorted(leads.items())]


# ------------------------------------------------- false-positive marks
MARKS_FILE = STATE / "marks.json"
MARK_LIMIT = 2      # this many "wrong" marks on one site/module and the next --health-check disables it
MARK_RE = re.compile(r"^(username|email):[A-Za-z0-9 ._\-]{1,60}$")


def load_marks():
    try:
        d = json.loads(MARKS_FILE.read_text())
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def norm_mark(spec):
    spec = spec.strip()
    if ":" not in spec:
        spec = "username:" + spec
    if not MARK_RE.match(spec):
        raise ValueError("--mark-wrong takes a site name like GitHub or username:GitHub or email:twitter")
    return spec


def mark_wrong(spec, undo=False):
    """Count one 'this result was wrong' for a site. Only the site name is stored, never what you searched."""
    key = norm_mark(spec)
    marks = load_marks()
    cur = marks.get(key, {}).get("wrong", 0)
    new = max(0, cur - 1) if undo else cur + 1
    if new:
        marks[key] = {"wrong": new, "last": datetime.now().strftime("%Y-%m-%d")}
    else:
        marks.pop(key, None)
    ensure_dir(STATE)
    MARKS_FILE.write_text(json.dumps(marks, indent=1, sort_keys=True))
    os.chmod(MARKS_FILE, 0o600)
    return key, new


def mark_key(r):
    if r.source == "email":
        m = (r.extra or {}).get("module")
        return f"email:{m}" if m else None
    return f"username:{r.site}" if MARK_RE.match(f"username:{r.site}") else None


def annotate_marks(results):
    marks = load_marks()
    for r in results:
        k = mark_key(r)
        n = marks.get(k, {}).get("wrong", 0) if k else 0
        if n and r.label != "Flagged":
            r.reason += f" [you marked this site wrong {n}x" + (", will be disabled by --health-check" if n >= MARK_LIMIT else "") + "]"


def apply_marks(dbf):
    """Health check step: sites/modules marked wrong MARK_LIMIT+ times get disabled. Returns (usernames, emails)."""
    over = [k for k, v in load_marks().items() if v.get("wrong", 0) >= MARK_LIMIT]
    users = sorted(k.split(":", 1)[1] for k in over if k.startswith("username:"))
    mails = sorted(k.split(":", 1)[1] for k in over if k.startswith("email:"))
    hit = []
    if users and dbf.exists():
        d = json.loads(dbf.read_text())
        for u in users:
            if u in d.get("sites", {}):
                d["sites"][u]["disabled"] = True
                hit.append(u)
        dbf.write_text(json.dumps(d))
    return hit, mails


# --------------------------------------------------- archives and --compare
ARCHIVE_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.tar\.gpg$")


def read_archive(name):
    name = Path(name).name
    f = HISTORY / name
    if not ARCHIVE_RE.match(name) or not f.is_file():
        raise ValueError("needs the name of an archive inside history/ (see the 'Saved encrypted' line)")
    data = decrypt(f.read_bytes(), get_passphrase())
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for m in t.getmembers():
            if m.name in ("report.html", "results.json", "results.csv") and m.isfile():
                out[m.name] = t.extractfile(m).read()
    return out


def accounts(results):
    return {(r["site"], r.get("url") or ""): r["label"] for r in results if r.get("label") != "Flagged"}


def diff_results(old_name, old_js, new_results):
    """Accounts new / gone / changed label between an older run and this one."""
    old = accounts(old_js.get("results", []))
    new = accounts([r.d() for r in new_results])
    return {"against": old_name, "old_started": old_js.get("started"),
            "new": sorted([{"site": k[0], "url": k[1], "label": v} for k, v in new.items() if k not in old], key=lambda x: x["site"]),
            "gone": sorted([{"site": k[0], "url": k[1], "label": v} for k, v in old.items() if k not in new], key=lambda x: x["site"]),
            "changed": sorted([{"site": k[0], "url": k[1], "from": old[k], "to": v} for k, v in new.items() if k in old and old[k] != v],
                              key=lambda x: x["site"])}


def latest_pair(old_name):
    """--compare OLD alone: OLD against the newest later archive of the same input and type."""
    old = json.loads(read_archive(old_name)["results.json"])
    for f in sorted(HISTORY.glob("*.tar.gpg"), reverse=True):
        if f.name <= Path(old_name).name:
            break
        try:
            cand = json.loads(read_archive(f.name)["results.json"])
        except Exception:
            continue
        if cand.get("input") == old.get("input") and cand.get("type") == old.get("type"):
            return f.name, cand, old
    return None, None, old


def show_diff(d):
    say(f"\n{C['b']}Changes since {clean(d['against'], 80)}{C['0']} (searched {clean(str(d.get('old_started')), 19)})")
    for k, col, sign in (("new", C["g"], "+"), ("gone", C["r"], "-")):
        for x in d[k]:
            say(f"  {col}{sign} {k.upper():4}{C['0']} {clean(x['site'], 40):<28} {clean(x['url'])}  {C['d']}({x['label']}){C['0']}")
    for x in d["changed"]:
        say(f"  {C['y']}~ CHANGED{C['0']} {clean(x['site'], 40):<24} {x['from']} -> {x['to']}")
    if not (d["new"] or d["gone"] or d["changed"]):
        say("  No changes.")


# ----------------------------------------------------------------- outputs
def csv_safe(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def make_csv(query, kind, results):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["input", "type", "site", "url", "label", "score", "reason"])
    for r in results:
        w.writerow([csv_safe(query), kind, csv_safe(r.site), csv_safe(r.url), r.label, r.score, csv_safe(r.reason)])
    return buf.getvalue()


def make_json(kind, query, results, meta, leads, started, groups=None, diff=None):
    return json.dumps({"input": query, "type": kind, "started": started.isoformat(), "meta": meta,
                       "leads": leads, "identity_groups": groups or [], "diff": diff,
                       "results": [r.d() for r in results]}, indent=2, ensure_ascii=False, default=str)


CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'"


def google_html(ga, T, E):
    """The 'Google account' section (only when the GHunt step ran)."""
    if not ga:
        return ""
    head = f"<h2>{E(T['google_h'])}</h2>"
    if ga.get("status") != "ok":
        return head + f"<p dir=auto>{E(str(ga.get('status')))}: {E(str(ga.get('message', '')))}</p>"
    d = ga["data"]
    rows = "".join(f"<tr><td>{E(k)}</td><td dir=auto>{E(v)}</td></tr>" for k, v in (
        (T["g_gaia"], d.get("gaia_id") or "-"), (T["g_edit"], d.get("last_profile_edit") or "-"),
        (T["g_photo"], ("custom, average-hash " + (d.get("profile_photo") or {}).get("average_hash", "-")) if (d.get("profile_photo") or {}).get("custom") else "default"),
        (T["g_types"], ", ".join(d.get("user_types") or []) or "-"),
        (T["g_services"], ", ".join(d.get("activated_services") or []) or "-"),
        (T["g_ws"], f"{d.get('workspace_customer_id') or '-'} / enterprise: {d.get('enterprise_user')}"),
        (T["g_games"], (f"{d['play_games']['name']} ({d['play_games']['id']})" if d.get("play_games") else "-")),
        (T["g_maps"], f"{d.get('maps_reviews_total', 0)} reviews, {d.get('maps_photos_total', 0)} photos"),
        (T["g_cal"], "yes" if d.get("public_calendar") else "no")))
    revs = "".join(f"<li dir=auto>{E(r['place'])} ({E(str(r['rating']))}/5, {E(r['date'])}): {E(r['comment'])}</li>" for r in d.get("maps_reviews", []))
    return (head + f"<p><small>{E(T['google_note'])}</small></p><table>{rows}</table>"
            + (f"<h3>{E(T['g_reviews'])}</h3><ul>{revs}</ul>" if revs else ""))


def make_html(kind, query, results, meta, leads, started, groups=None, diff=None, lang="en"):
    E = html.escape
    T = tr(lang)

    def rows(items, mark=True):
        if not items:
            return f"<p class=none>{E(T['none'])}</p>"
        out = [f"<table><tr><th>{E(T['site'])}</th><th>{E(T['score'])}</th><th>{E(T['link'])}</th><th>{E(T['why'])}</th>"
               + (f"<th>{E(T['wrong'])}</th>" if mark else "") + "</tr>"]
        for r in items:
            link = (f'<a href="{E(r.url, quote=True)}" rel="noopener noreferrer nofollow">{E(r.url)}</a>'
                    if safe_url(r.url) else (E(r.url) if r.url else ""))
            ex = ""
            ids = r.extra.get("ids") if isinstance(r.extra.get("ids"), dict) else None
            if ids:
                ex = "<br><small>" + E(", ".join(f"{k}: {v}" for k, v in list(ids.items())[:6])) + "</small>"
            other = {k: v for k, v in r.extra.items() if k not in ("ids", "fp", "module", "api_probe") and v}
            if other:
                ex += "<br><small>" + E(json.dumps(other, ensure_ascii=False)) + "</small>"
            mk = mark_key(r) if mark else None
            mcell = (f"<td dir=ltr><code>./lookup.sh --mark-wrong {E(chr(39) + mk + chr(39))}</code></td>" if mk else "<td></td>") if mark else ""
            out.append(f"<tr><td dir=ltr>{E(str(r.site))}</td><td>{int(r.score)}</td><td dir=ltr>{link}</td>"
                       f"<td dir=auto>{E(str(r.reason))}{ex}</td>{mcell}</tr>")
        return "".join(out) + "</table>"

    g = {l: [r for r in results if r.label == l] for l in ("Confirmed", "Possible", "Flagged")}
    for l in g:
        g[l].sort(key=lambda r: -r.score)
    metahtml = "".join(f"<li><b>{E(str(k))}:</b> {E(str(v))}</li>" for k, v in meta.items() if k not in ("phoneinfoga_raw", "google_account"))
    goog = google_html(meta.get("google_account"), T, E)
    raw = (f"<h2>{E(T['raw_h'])}</h2><pre dir=ltr>{E(meta.get('phoneinfoga_raw', ''))}</pre>" if meta.get("phoneinfoga_raw") else "")
    lh = ""
    if leads:
        li = []
        for i, l in enumerate(leads, 1):
            cmd = f"./lookup.sh '{l['value']}'" if l["type"] in ("username", "email") else ""
            li.append(f"<tr><td>{i}</td><td>{E(l['type'])}</td><td dir=ltr>{E(l['value'])}</td>"
                      f"<td dir=ltr>{E(', '.join(l['sources']))}</td><td dir=ltr>{('<code>'+E(cmd)+'</code>') if cmd else ''}</td></tr>")
        lh = (f"<h2>{E(T['leads_h'])}</h2><table><tr><th>{E(T['num'])}</th><th>{E(T['type'])}</th><th>{E(T['value'])}</th>"
              f"<th>{E(T['found_on'])}</th><th>{E(T['search_it'])}</th></tr>" + "".join(li) + "</table>")
    gh = ""
    if groups:
        parts = [f"<h2>{E(T['same_h'])}</h2><p>{E(T['same_note'])}</p>"]
        for n, gr in enumerate(groups, 1):
            ev = "".join(f"<li dir=auto>{E(e['value'])} <small dir=ltr>({E(', '.join(e['sites']))})</small></li>" for e in gr["evidence"])
            parts.append(f"<h3>#{n} &middot; {E(T[gr['strength']])}</h3><p dir=ltr><b>{E(', '.join(gr['sites']))}</b></p>"
                         f"<p>{E(T['evidence'])}:</p><ul>{ev}</ul>")
        gh = "".join(parts)
    dh = ""
    if diff:
        def lst(k, title):
            if not diff[k]:
                return ""
            items = "".join(f"<li dir=ltr>{E(x['site'])} {E(x['url'])} ({E(x.get('label') or (x.get('from', '') + ' -> ' + x.get('to', '')))})</li>" for x in diff[k])
            return f"<h3>{E(title)} ({len(diff[k])})</h3><ul>{items}</ul>"
        body = lst("new", T["new"]) + lst("gone", T["gone"]) + lst("changed", T["changed"])
        dh = f"<h2>{E(T['diff_h'])} <span dir=ltr>{E(diff['against'])}</span></h2>" + (body or f"<p class=none>{E(T['no_change'])}</p>")
    doc = f"""<!doctype html><html lang="{T['lang']}" dir="{T['dir']}"><head><meta charset=utf-8>
<meta http-equiv="Content-Security-Policy" content="{CSP}"><meta name=referrer content=no-referrer>
<title>{E(T['title'])} {E(query)}</title>
<style>body{{font:15px system-ui,"Segoe UI",Tahoma,sans-serif;margin:2em auto;max-width:1000px;padding:0 1em}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #ddd;padding:6px;text-align:start;vertical-align:top;word-break:break-word}}
h2.c{{color:#0a7d2c}}h2.p{{color:#a86a00}}h2.f{{color:#b3261e}}.none{{color:#777}}pre{{background:#f4f4f4;padding:1em;overflow:auto}}code{{background:#f4f4f4;padding:2px 4px}}td:nth-child(2),th:nth-child(2),td:first-child{{white-space:nowrap;word-break:normal}}td code{{font-size:12px}}</style></head><body>
<h1>{E(T['title'])}: <bdi dir=ltr>{E(query)}</bdi></h1>
<p>{E(T['type'])}: <b>{E(kind)}</b> &middot; {E(T['started'])}: {started:%Y-%m-%d %H:%M:%S} &middot; {E(T['confirmed'])} {len(g['Confirmed'])} &middot; {E(T['possible'])} {len(g['Possible'])} &middot; {E(T['flagged'])} {len(g['Flagged'])}</p>
<ul dir=ltr>{metahtml}</ul>
<h2 class=c>{E(T['confirmed'])} ({len(g['Confirmed'])})</h2>{rows(g['Confirmed'])}
{gh}
{goog}
<h2 class=p>{E(T['possible'])} ({len(g['Possible'])})</h2>{rows(g['Possible'])}
{dh}
{lh}
<h2 class=f>{E(T['flagged_h'])} ({len(g['Flagged'])})</h2>
<p>{E(T['not_counted'])}</p>{rows(g['Flagged'], mark=False)}{raw}
<p><small>{E(T['legend'])}</small></p>
</body></html>"""
    return doc


def run_target(kind, norm, args, workdir):
    started = datetime.now()
    say(f"{C['b']}Input:{C['0']} {clean(norm)}  {C['b']}Detected type:{C['0']} {kind}\n")
    fn = {"username": do_username, "email": do_email, "phone": do_phone}[kind]
    results, meta = fn(norm, args, workdir)
    return started, results, meta


def view_html(doc, args):
    """Show a report: write it to a private temp dir, open it, wait, shred it."""
    if args.no_open or not os.environ.get("DISPLAY") or not shutil.which("xdg-open"):
        return
    d = autolock.mkdtemp("osint-view")
    f = d / "report.html"
    f.write_text(doc, encoding="utf-8")
    os.chmod(f, 0o600)
    subprocess.Popen(["xdg-open", str(f)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if sys.stdin.isatty():
        input("Report opened. Press Enter to securely delete the temporary copy... ")
    else:
        time.sleep(5)
    secure_delete(d)
    autolock.untrack(d)


def export(dirpath, stem, doc, js, csvtext):
    d = ensure_dir(Path(dirpath))
    for name, text in ((f"{stem}.html", doc), (f"{stem}.json", js), (f"{stem}.csv", csvtext)):
        p = d / name
        p.write_text(text, encoding="utf-8")
        os.chmod(p, 0o600)
    say(f"Exported (plaintext, your responsibility): {d}/{stem}.html .json .csv")


def process(raw, args, depth=0):
    kind, norm = validate_target(raw, args.type, args.region)
    use_store = not args.no_history
    key = None
    cached = None
    if use_store:
        ensure_dir(HISTORY)
        opts = f"{args.top_sites}|{args.all_sites}|{args.sites}|{args.proxy is not None}|ghunt={bool(getattr(args, 'ghunt', False))}"
        key = cache_key(kind, norm, opts)
        if not args.no_cache and not args.refresh:
            cached = cache_get(key)
    started = datetime.now()
    if cached:
        results = [Result.from_d(d) for d in cached["results"]]
        meta = dict(cached["meta"])
        age = int(time.time() - cached["ts"])
        say(f"{C['b']}Cached result{C['0']} from {age // 60} min ago (24h cache, no site was contacted; use --refresh to re-run).")
        for r in results:
            if r.label != "Flagged":
                show(r)
        meta["served_from_cache_seconds_old"] = age
    else:
        workdir = autolock.mkdtemp("osint-work")  # 0700, shredded below and by auto-lock on exit/crash/Ctrl+C
        try:
            started, results, meta = run_target(kind, norm, args, workdir)
        finally:
            workdir_files = {p.name: p.read_bytes() for p in workdir.rglob("*") if p.is_file() and p.stat().st_size < 5_000_000}
            secure_delete(workdir)
            autolock.untrack(workdir)
        if use_store and not args.no_cache:
            cache_put(key, {"ts": time.time(), "kind": kind, "results": [r.d() for r in results], "meta": meta})
    annotate_marks(results)
    leads = collect_leads(results, norm)
    groups = identity.group(results)
    diff = None
    if getattr(args, "compare", None):
        old_js = json.loads(read_archive(args.compare)["results.json"])
        if (old_js.get("input"), old_js.get("type")) != (norm, kind):
            say(f"{C['y']}Note: {clean(args.compare, 60)} was a search for a different input/type; the comparison may not mean much.{C['0']}")
        diff = diff_results(Path(args.compare).name, old_js, results)
    lang = getattr(args, "lang", "en")
    doc = make_html(kind, norm, results, meta, leads, started, groups, diff, lang)
    js = make_json(kind, norm, results, meta, leads, started, groups, diff)
    args._report = {"doc": doc, "json": js, "kind": kind, "input": norm}
    cs = make_csv(norm, kind, results)
    n = {l: sum(r.label == l for r in results) for l in ("Confirmed", "Possible", "Flagged")}
    say(f"\n{C['b']}Done.{C['0']} Confirmed: {n['Confirmed']}  Possible: {n['Possible']}  Flagged/skipped: {n['Flagged']}")
    if leads:
        say(f"\n{C['b']}Leads{C['0']} (unverified pointers from profile data; search one with: ./lookup.sh '<value>')")
        for i, l in enumerate(leads, 1):
            say(f"  {i}. {l['type']:<8} {clean(l['value'])}  {C['d']}({clean(', '.join(l['sources']), 80)}){C['0']}")
    if groups:
        say(f"\n{C['b']}Likely the same person{C['0']} (Confirmed profiles that share evidence; a pointer, not proof)")
        for n, gr in enumerate(groups, 1):
            say(f"  #{n} [{gr['strength']}] {clean(', '.join(gr['sites']), 200)}")
            for e in gr["evidence"]:
                say(f"      {C['d']}- {clean(e['value'], 120)}{C['0']}")
    if diff:
        show_diff(diff)
    if use_store and not cached:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for name, content in (("report.html", doc.encode()), ("results.json", js.encode()), ("results.csv", cs.encode())):
                ti = tarfile.TarInfo(name)
                ti.size = len(content)
                t.addfile(ti, io.BytesIO(content))
        ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        f = HISTORY / f"{ts}_{kind}_{key[:8]}.tar.gpg"
        f.write_bytes(encrypt(buf.getvalue(), get_passphrase(True)))
        os.chmod(f, 0o600)
        say(f"Saved encrypted: {f}  (view: ./lookup.sh --view {f.name})")
    elif args.no_history:
        say(f"{C['d']}--no-history: nothing was saved or cached. Raw working files were securely deleted.{C['0']}")
    if args.export:
        export(args.export, f"{kind}_{hashlib.sha256(norm.encode()).hexdigest()[:8]}", doc, js, cs)
    view_html(doc, args)
    # one-keystroke follow-up on a lead
    if leads and sys.stdin.isatty() and not args.no_follow and depth < 3:
        usable = [l for l in leads if l["type"] in ("username", "email")]
        if usable:
            c = input("\nSearch a lead now? Enter its number from the list above (or Enter to finish): ").strip()
            if c.isdigit() and 1 <= int(c) <= len(leads) and leads[int(c) - 1]["type"] in ("username", "email"):
                a2 = argparse.Namespace(**vars(args))
                a2.type = None
                a2.compare = None
                process(leads[int(c) - 1]["value"], a2, depth + 1)
    return results


# ------------------------------------------------------------ health check
def health_check(args):
    """Test every site module against a known-existing and a known-fake account; disable wrong ones."""
    ensure_dir(STATE)
    import maigret
    bundled = Path(maigret.__file__).parent / "resources" / "data.json"
    dbf = STATE / "sites.json"
    if not dbf.exists():
        shutil.copy(bundled, dbf)
    exe = shutil.which("maigret", path=str(Path(sys.executable).parent)) or "maigret"
    say(f"{C['b']}Health check: username sites{C['0']} (Maigret's own known-existing and known-fake account for each site, top {args.top_sites})")
    cmd = [exe, "--db", str(dbf), "--no-autoupdate", "--self-check", "--auto-disable", "--no-progressbar", "--no-color",
           "--timeout", str(args.timeout), "-n", str(min(args.connections, 20))]
    if args.proxy:
        cmd += ["--proxy", args.proxy]
    if not args.all_sites:
        cmd += ["--top-sites", str(args.top_sites)]
    cmd += sites_args(args)
    p = subprocess.run(cmd, input="y\n", capture_output=True, text=True, errors="replace", timeout=3600)
    off = sorted(set(re.findall(r"^Disabled site (.+?)\.\.\.$", p.stdout, re.M)))
    say(f"  disabled {len(off)} username site(s) that gave wrong answers: {clean(', '.join(off), 400) or 'none'}")
    # email modules: fake addresses must come back 'not registered'
    import httpx
    hc, mods = email_modules(argparse.Namespace(sites=None))
    say(f"{C['b']}Health check: email modules{C['0']} ({len(mods)} modules, 2 random fake addresses each; a module that says 'registered' for a fake address is wrong)")
    fakes = ["zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=14)) + "@example.com" for _ in range(2)]
    bad, flaky = set(), set()

    async def go():
        sem = asyncio.Semaphore(args.workers)
        kw = {"proxy": args.proxy} if args.proxy else {}
        async with httpx.AsyncClient(timeout=args.timeout, headers={"User-Agent": UA}, trust_env=False, **kw) as cl:
            async def one(m, fk):
                async with sem:
                    await asyncio.sleep(random.uniform(0, args.delay * 3))
                    out = []
                    try:
                        await hc.launch_module(m, fk, cl, out)
                    except Exception:
                        flaky.add(m.__name__)
                        return
                    if not out:
                        flaky.add(m.__name__)
                    elif out[0].get("rateLimit"):
                        flaky.add(m.__name__)
                    elif out[0].get("exists"):
                        bad.add(m.__name__)
            await asyncio.gather(*[one(m, fk) for m in mods for fk in fakes])
    asyncio.run(go())
    f = STATE / "email_disabled.json"
    old = set(json.loads(f.read_text()).get("disabled", [])) if f.exists() else set()
    hit, marked_mail = apply_marks(dbf)
    bad_all = bad | set(marked_mail)
    if hit or marked_mail:
        say(f"  disabled because you marked them wrong {MARK_LIMIT}+ times: {clean(', '.join(hit + marked_mail), 300)}")
    f.write_text(json.dumps({"disabled": sorted(old | bad_all), "unreliable_this_run": sorted(flaky - bad),
                             "checked": datetime.now().isoformat(timespec="seconds"),
                             "note": "disabled = said registered for a made-up address, or marked wrong by you. No known-existing address is tested for email."}, indent=1))
    say(f"  disabled {len(bad)} email module(s) (said 'registered' for a fake address): {clean(', '.join(sorted(bad)), 300) or 'none'}")
    say(f"  {len(flaky - bad)} module(s) errored or were blocked in this run (not disabled; they are flagged at lookup time).")
    say(f"State saved in {STATE} (sites.json, email_disabled.json). Delete that folder to undo.")


# -------------------------------------------------------------------- main
def read_targets(path, limit):
    lines = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                lines.append(line[:300])
    if len(lines) > limit:
        sys.exit(f"{path}: {len(lines)} targets, limit is {limit} (change with --max-targets).")
    return lines


def build_parser():
    ap = argparse.ArgumentParser(description="Free OSINT lookup (username / email / phone)")
    ap.add_argument("input", nargs="?")
    ap.add_argument("--type", choices=["username", "email", "phone"], help="override auto-detection")
    ap.add_argument("--file", metavar="PATH", help="run several lookups, one target per line (# comments allowed)")
    ap.add_argument("--max-targets", type=int, default=50)
    ap.add_argument("--sites", help="limit the scan: categories (social,dev,gaming,video,music,...) OR site names, comma separated")
    ap.add_argument("--top-sites", type=int, default=500, help="Maigret: only the N most popular sites (default 500)")
    ap.add_argument("--all-sites", action="store_true", help="Maigret: check every site (slow, more blocks)")
    ap.add_argument("--timeout", type=int, default=10, help="per-request timeout in seconds (default 10)")
    ap.add_argument("--delay", type=float, default=1.0, help="min seconds between requests to the same host (default 1)")
    ap.add_argument("--workers", type=int, default=6, help="parallel verification/probe workers (default 6)")
    ap.add_argument("--connections", type=int, default=30, help="Maigret parallel connections (default 30)")
    ap.add_argument("--region", help="default country for phone numbers without +, e.g. SA")
    ap.add_argument("--proxy", metavar="URL", help="optional, off by default: socks5h://127.0.0.1:9050 (Tor) or another proxy")
    ap.add_argument("--no-history", action="store_true", help="save nothing: no history, no cache, no passphrase needed")
    ap.add_argument("--no-cache", action="store_true", help="do not read or write the 24h result cache")
    ap.add_argument("--refresh", action="store_true", help="ignore a cached result and search again")
    ap.add_argument("--purge", type=int, metavar="DAYS", help="securely delete history/cache older than DAYS days, then exit")
    ap.add_argument("--view", metavar="FILE", help="decrypt a saved history archive (name in history/) and open its report")
    ap.add_argument("--export", metavar="DIR", help="also write plaintext report .html, .json and .csv into DIR")
    ap.add_argument("--health-check", action="store_true", help="test each site module against a known-existing and a known-fake account and disable wrong ones")
    ap.add_argument("--lang", choices=["en", "ar"], default="en", help="report language: en, or ar (Arabic, right-to-left)")
    ap.add_argument("--compare", metavar="ARCHIVE", help="show accounts new/gone since an older saved run (name in history/); with a target it runs a fresh search first")
    ap.add_argument("--mark-wrong", metavar="SITE", help="tell the tool a result was wrong: GitHub, username:GitHub or email:twitter (stores the site name only)")
    ap.add_argument("--unmark", metavar="SITE", help="take back one --mark-wrong")
    ap.add_argument("--list-marks", action="store_true", help="show which sites you marked wrong")
    ap.add_argument("--ui", action="store_true", help="start the local web UI on 127.0.0.1 only")
    ap.add_argument("--port", type=int, default=8765, help="port for --ui (default 8765)")
    ap.add_argument("--ghunt", action="store_true", help="optional, off by default: for Gmail addresses add a Google account step with GHunt (needs --ghunt-creds and ./install-ghunt.sh; see README)")
    ap.add_argument("--ghunt-creds", metavar="FILE", help="GHunt session file you created yourself (secondary Google account). Read only, never stored or logged. Or set OSINT_GHUNT_CREDS")
    ap.add_argument("--ghunt-python", metavar="PATH", help=argparse.SUPPRESS)
    ap.add_argument("--no-follow", action="store_true", help="do not offer to search leads interactively")
    ap.add_argument("--no-open", action="store_true", help="do not try to open the report")
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        valid_proxy(args.proxy)
    except ValueError as e:
        sys.exit(str(e))
    if not (1 <= args.timeout <= 120 and 0 <= args.delay <= 60 and 1 <= args.workers <= 50 and 1 <= args.connections <= 100 and 1 <= args.top_sites <= 20000):
        sys.exit("Option out of range.")
    if args.ghunt:
        cpath = args.ghunt_creds or os.environ.get("OSINT_GHUNT_CREDS")
        if not cpath:
            sys.exit("--ghunt needs the session file you created: --ghunt-creds FILE (or OSINT_GHUNT_CREDS). See README, 'Google account step'.")
        try:
            googleacct.ghunt_python(ROOT, args.ghunt_python)
            googleacct.load_creds(cpath, ROOT)   # fail fast on bad permissions, nothing is stored
        except googleacct.GoogleError as e:
            sys.exit(f"--ghunt: {e}")
        args.ghunt_creds = cpath
    autolock.install(secure_delete, wipe=_PASS.clear)
    swept = autolock.sweep_stale(secure_delete)
    if swept:
        say(f"{C['d']}Auto-lock: removed {swept} leftover temp folder(s) from an earlier run that was killed.{C['0']}")
    if args.mark_wrong or args.unmark:
        try:
            key, n = mark_wrong(args.mark_wrong or args.unmark, undo=bool(args.unmark))
        except ValueError as e:
            sys.exit(str(e))
        say(f"{key}: marked wrong {n}x" + (f" (the next --health-check disables it)" if n >= MARK_LIMIT else f" (disabled at {MARK_LIMIT})"))
        return
    if args.list_marks:
        for k, v in sorted(load_marks().items()):
            say(f"{k:<40} {v.get('wrong', 0)}x  last {v.get('last', '?')}")
        if not load_marks():
            say("No marks.")
        return
    if args.ui:
        import webui
        webui.serve(sys.modules[__name__], args.port)
        return
    if args.compare and args.no_history:
        sys.exit("--compare reads saved runs, so it cannot be used with --no-history.")
    if args.compare and not args.input and not args.file:
        try:
            newer, cand, old = latest_pair(args.compare)
        except ValueError as e:
            sys.exit(f"--compare: {e}")
        if not newer:
            sys.exit("No newer saved run of the same input and type. Search again with: ./lookup.sh '<target>' --compare " + Path(args.compare).name)
        class R:  # minimal result objects for diff_results
            pass
        news = []
        for x in cand.get("results", []):
            r = R()
            r.d = (lambda x=x: x)
            news.append(r)
        show_diff(diff_results(Path(args.compare).name, old, news))
        say(f"(compared {Path(args.compare).name} with {newer})")
        return
    if args.compare:
        args.refresh = True
    if args.purge is not None:
        if args.purge < 0:
            sys.exit("--purge needs a number of days >= 0")
        purge(args.purge)
        return
    if args.view:
        name = Path(args.view).name
        f = HISTORY / name
        if not re.match(r"^[A-Za-z0-9_.\-]+\.tar\.gpg$", name) or not f.is_file():
            sys.exit("--view needs the name of an archive inside history/ (see the 'Saved encrypted' line).")
        data = decrypt(f.read_bytes(), get_passphrase())
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            doc = t.extractfile("report.html").read().decode()
        args.no_open = False
        if not os.environ.get("DISPLAY"):
            sys.exit("No desktop to open the report. Use --export DIR with the original search, or view on a machine with a desktop.")
        view_html(doc, args)
        return
    if args.health_check:
        health_check(args)
        return
    targets = []
    if args.file:
        targets = read_targets(args.file, args.max_targets)
    if args.input:
        targets.insert(0, args.input)
    if not targets:
        ap.error("give a target, --file, --purge, --view or --health-check")
    if not args.no_history:
        get_passphrase(True)
    allres = []
    for i, t in enumerate(targets):
        try:
            allres += process(t, args)
        except ValueError as e:
            say(f"{C['r']}Skipped {clean(t, 60)!r}: {clean(e)}{C['0']}")
        except KeyboardInterrupt:
            say("\nInterrupted.")
            sys.exit(130)
        if i < len(targets) - 1:
            time.sleep(max(args.delay * 2, 2))
    if len(targets) > 1:
        say(f"\n{C['b']}All {len(targets)} targets done.{C['0']}")


if __name__ == "__main__":
    main()
