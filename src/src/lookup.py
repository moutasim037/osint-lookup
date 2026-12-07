#!/usr/bin/env python3
"""Free OSINT lookup: username (Maigret), email (holehe), phone (PhoneInfoga).

Every hit is re-verified before it is shown as a match. Results are labelled
Confirmed / Possible; errors, captchas and blocks are flagged, never counted.
Only queries public endpoints, no CAPTCHA or block bypassing, no paid APIs.
"""
import argparse, asyncio, difflib, html, json, os, random, re, shutil, string
import subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
HISTORY = ROOT / "history"
UA = ("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^\+?[\d\s().\-]{7,20}$")

BLOCK_MARKERS = ["captcha", "cf-chl", "just a moment", "attention required",
                 "access denied", "unusual traffic", "are you a robot",
                 "verify you are human", "checking your browser", "pardon our interruption",
                 "request blocked", "bot detection", "security check"]
NOTFOUND_MARKERS = ["page not found", "user not found", "profile not found",
                    "doesn't exist", "does not exist", "no such user", "account suspended",
                    "this account doesn", "nothing here", "couldn't find", "could not find"]

C = {"g": "\033[32m", "y": "\033[33m", "r": "\033[31m", "d": "\033[2m", "b": "\033[1m", "0": "\033[0m"}
if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    C = {k: "" for k in C}
plock = threading.Lock()
def say(msg=""):
    with plock:
        print(msg, flush=True)

def detect(s):
    s = s.strip()
    if EMAIL_RE.match(s):
        return "email"
    if PHONE_RE.match(s) and len(re.sub(r"\D", "", s)) >= 7 and (s.startswith("+") or re.search(r"[\s().\-]", s) or s.isdigit()):
        return "phone"
    return "username"

class Result:
    def __init__(self, source, site, url, label, reason, extra=None):
        self.source, self.site, self.url, self.label, self.reason = source, site, url, label, reason
        self.extra = extra or {}
    def d(self):
        return self.__dict__

def show(r):
    col = {"Confirmed": C["g"], "Possible": C["y"], "Flagged": C["r"]}[r.label]
    say(f"  {col}[{r.label:9}]{C['0']} {r.site:<28} {r.url or ''}  {C['d']}{r.reason}{C['0']}")

# ---------------------------------------------------------------- username
class Fetcher:
    """httpx client with per-host rate limiting (min delay between requests)."""
    def __init__(self, timeout, delay):
        import httpx
        self.httpx = httpx
        self.client = httpx.Client(timeout=timeout, follow_redirects=True,
                                   headers={"User-Agent": UA, "Accept-Language": "en-US,en;q=0.8"})
        self.delay, self.last, self.lock = delay, {}, threading.Lock()
    def get(self, url):
        host = urlparse(url).netloc
        with self.lock:
            wait = self.last.get(host, 0) + self.delay - time.time()
            self.last[host] = max(time.time(), self.last.get(host, 0) + self.delay)
        if wait > 0:
            time.sleep(wait)
        try:
            r = self.client.get(url)
            return r.status_code, r.text[:400000], str(r.url)
        except Exception as e:
            return None, "", f"{type(e).__name__}"

def strip_html(t):
    t = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", t)
    return re.sub(r"\s+", " ", re.sub(r"(?s)<[^>]+>", " ", t))[:30000]

def blocked(status, body):
    if status in (401, 403, 429, 503, 999, 451):
        return f"HTTP {status} (blocked or login wall)"
    title = (re.search(r"(?is)<title[^>]*>(.*?)</title>", body) or [0, ""])[1].lower()
    text = strip_html(body).lower()
    for m in BLOCK_MARKERS:
        # only visible text/title count, and only on short pages: real profiles merely
        # containing the word in scripts or footers must not be rejected
        if m in title or (m in text and len(text) < 1500):
            return f"challenge/block page ('{m}')"
    return None

def verify_profile(fetch, site, url, username):
    """Second, independent request + content checks. Returns Result."""
    s, body, final = fetch.get(url)
    if s is None:
        return Result("username", site, url, "Flagged", f"re-check failed: {final}")
    b = blocked(s, body)
    if b:
        return Result("username", site, url, "Flagged", "re-check " + b)
    if s >= 400:
        return Result("username", site, url, "Flagged", f"re-check returned HTTP {s}, likely not a real profile (rejected)")
    text = strip_html(body)
    title = (re.search(r"(?is)<title[^>]*>(.*?)</title>", body) or [0, ""])[1].lower()
    for m in NOTFOUND_MARKERS:
        if m in title or (m in text.lower() and len(text) < 3000):
            return Result("username", site, url, "Flagged", f"page says '{m}' (rejected as false positive)")
    # control request: same URL pattern with a username that cannot exist
    ctrl = "zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    curl_ = url.replace(quote(username), ctrl).replace(username, ctrl)
    cs, cbody, _ = fetch.get(curl_) if curl_ != url else (None, "", "")
    has_name = username.lower() in unquote(body).lower()
    same = None
    if cs == 200:
        same = difflib.SequenceMatcher(None, strip_html(cbody)[:8000], text[:8000]).quick_ratio()
    if cs == 200 and same is not None and same > 0.97:
        return Result("username", site, url, "Flagged",
                      "site serves the same page for a made-up username (cannot tell, not counted)")
    ctrl_note = (f"made-up username gives HTTP {cs}" if cs and cs != 200 else
                 "made-up username gives a different page" if cs == 200 else "no control available")
    if has_name and curl_ != url:
        return Result("username", site, url, "Confirmed",
                      f"2nd request HTTP {s}, page contains the username, {ctrl_note}")
    if has_name:
        return Result("username", site, url, "Possible", f"2nd request HTTP {s}, username on page, no control possible")
    return Result("username", site, url, "Possible",
                  f"2nd request HTTP {s} but username not in page text (JS-rendered or redirect), {ctrl_note}")

def run_maigret(username, args, outdir):
    exe = shutil.which("maigret", path=str(Path(sys.executable).parent)) or "maigret"
    mdir = outdir / "maigret"
    mdir.mkdir(parents=True, exist_ok=True)
    cmd = [exe, username, "--timeout", str(args.timeout), "--retries", "1",
           "-n", str(args.connections), "--no-recursion", "--no-progressbar", "--no-color",
           "-J", "simple", "--folderoutput", str(mdir)]
    if not args.all_sites:
        cmd += ["--top-sites", str(args.top_sites)]
    say(f"{C['b']}Step 1/2: Maigret{C['0']} ({'all sites' if args.all_sites else 'top ' + str(args.top_sites) + ' sites'}, "
        f"{args.connections} parallel connections, {args.timeout}s timeout)")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    raw = []
    for line in p.stdout:
        raw.append(line)
        if line.startswith("[+]") or line.startswith("[!]"):
            say("  maigret " + line.rstrip())
        if line.startswith("[!] Too many errors"):
            args._mg_warn.append(line.strip()[4:])
    p.wait()
    (outdir / "maigret.log").write_text("".join(raw))
    jf = next(iter(mdir.glob("report_*_simple.json")), None)
    if not jf:
        say(f"{C['r']}Maigret produced no report (see maigret.log){C['0']}")
        return [], {}
    return json.loads(jf.read_text()), {}

def do_username(username, args, outdir):
    args._mg_warn = []
    data, _ = run_maigret(username, args, outdir)
    results, errors = [], []
    claimed = []
    for site, v in (data or {}).items():
        st = v.get("status", {})
        s = st.get("status")
        if s == "Claimed":
            claimed.append((site, v.get("url_user") or st.get("url")))
        elif s == "Unknown":
            errors.append(Result("username", site, v.get("url_user"), "Flagged",
                                 f"site error/block, skipped: {st.get('error') or st.get('context') or 'unknown'}"))
    say(f"\n{C['b']}Re-verifying {len(claimed)} Maigret hit(s){C['0']} (second request + page content + made-up-username control, {args.delay}s per-host delay)")
    fetch = Fetcher(args.timeout, args.delay)
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(verify_profile, fetch, site, url, username): site for site, url in claimed}
        for f in as_completed(futs):
            try:
                r = f.result()
            except Exception as e:
                r = Result("username", futs[f], None, "Flagged", f"verification crashed: {type(e).__name__}")
            r.extra["ids"] = (data.get(r.site, {}).get("status", {}) or {}).get("ids", {})
            show(r)
            results.append(r)
    for e in errors:
        results.append(e)
    if errors:
        say(f"  {C['d']}{len(errors)} site(s) returned errors/blocks and were skipped (listed in report){C['0']}")
    meta = {"sites_hit_by_maigret": len(claimed), "sites_errored_in_json": len(errors)}
    for i, w in enumerate(args._mg_warn):
        meta[f"maigret_warning_{i+1}"] = w + " (those sites were skipped by Maigret, not counted as matches)"
    return results, meta

# ------------------------------------------------------------------- email
def do_email(email, args, outdir):
    import httpx
    import holehe.core as hc
    import holehe.modules as hm
    say(f"{C['b']}Step 1/1: holehe{C['0']} (password-recovery probes disabled, {args.workers} parallel, {args.timeout}s timeout)")
    mods = hc.get_functions(hc.import_submodules(hm), type("A", (), {"nopasswordrecovery": True})())
    results, lock = [], threading.Lock()

    async def one(client, mod, sem, delay):
        async with sem:
            await asyncio.sleep(random.uniform(0, delay))
            out = []
            await hc.launch_module(mod, email, client, out)
            return out[0] if out else None

    async def run_all(modlist):
        sem = asyncio.Semaphore(args.workers)
        async with httpx.AsyncClient(timeout=args.timeout, headers={"User-Agent": UA}) as client:
            return await asyncio.gather(*[one(client, m, sem, args.delay * 3) for m in modlist])

    first = [o for o in asyncio.run(run_all(mods)) if o]
    byname = {m.__name__: m for m in mods}
    pos = [o for o in first if o.get("exists") and not o.get("rateLimit")]
    say(f"  pass 1 done: {len(first)} sites queried, {len(pos)} positive. Re-verifying positives with a second request...")
    time.sleep(2)
    modmap = {}
    for m in mods:
        modmap[m.__name__] = m
    second = {}
    if pos:
        sub = [modmap[o["name"]] for o in pos if o["name"] in modmap]
        for o in asyncio.run(run_all(sub)):
            if o:
                second[o["name"]] = o
    for o in first:
        name, dom = o.get("name"), o.get("domain") or o.get("name")
        url = f"https://{dom}"
        extra = {k: o.get(k) for k in ("emailrecovery", "phoneNumber", "others") if o.get(k)}
        if o.get("rateLimit"):
            continue  # listed once below as Flagged
        elif o.get("exists"):
            s2 = second.get(name)
            if s2 and s2.get("exists") and not s2.get("rateLimit"):
                r = Result("email", dom, url, "Confirmed",
                           "site's own sign-up/login check said 'registered' in two separate requests", extra)
            elif s2 and s2.get("rateLimit"):
                r = Result("email", dom, url, "Possible", "positive once, second request blocked/rate-limited", extra)
            else:
                r = Result("email", dom, url, "Possible", "positive once, second request disagreed (unstable)", extra)
        else:
            continue
        show(r)
        results.append(r)
    flagged = [o for o in first if o.get("rateLimit")]
    for o in flagged:
        results.append(Result("email", o.get("domain") or o.get("name"), f"https://{o.get('domain')}",
                              "Flagged", "rate-limited, blocked or errored, not counted"))
    if flagged:
        say(f"  {C['y']}{len(flagged)} of {len(first)} sites rate-limited/errored/blocked and skipped, NOT counted as matches (listed in report).{C['0']}")
        say(f"  {C['d']}Many blocks usually mean your IP is flagged (VPN/datacenter). Try again later or from your home connection; this tool does not bypass blocks.{C['0']}")
    if not any(r.label != "Flagged" for r in results):
        say(f"  No registered accounts found among the sites that answered ({len(first) - len(flagged)} sites).")
    say(f"  {C['d']}Note: holehe asks each site's sign-up/reset endpoint, so there is no profile page to re-read; "
        f"'Confirmed' means two consistent answers.{C['0']}")
    return [r for r in results if r.label != "Flagged"] + [r for r in results if r.label == "Flagged"], \
        {"sites_queried": len(first), "positives_first_pass": len(pos)}

# ------------------------------------------------------------------- phone
def do_phone(number, args, outdir):
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone as tz
    say(f"{C['b']}Step 1/1: PhoneInfoga + phonenumbers{C['0']}")
    num = number.strip()
    if not num.startswith("+"):
        if args.region:
            pn = phonenumbers.parse(num, args.region.upper())
            num = phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.E164)
        else:
            say(f"{C['r']}Phone numbers need a country code, e.g. +14155552671 (or pass --region US).{C['0']}")
            sys.exit(2)
    results, meta = [], {}
    try:
        pn = phonenumbers.parse(num)
        valid = phonenumbers.is_valid_number(pn)
        meta = {"e164": phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.E164),
                "international": phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                "valid": valid, "possible": phonenumbers.is_possible_number(pn),
                "country": geocoder.description_for_number(pn, "en"),
                "region_code": phonenumbers.region_code_for_number(pn),
                "carrier_original": carrier.name_for_number(pn, "en") or "unknown",
                "line_type": {0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE", 3: "TOLL_FREE", 4: "PREMIUM_RATE", 5: "SHARED_COST", 6: "VOIP", 7: "PERSONAL_NUMBER", 8: "PAGER", 9: "UAN", 10: "VOICEMAIL", 99: "UNKNOWN"}.get(phonenumbers.number_type(pn), "UNKNOWN"),
                "timezones": list(tz.time_zones_for_number(pn))}
    except Exception as e:
        say(f"{C['r']}Could not parse number: {e}{C['0']}")
        sys.exit(2)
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
        say("  running PhoneInfoga scanners (local, ovh, googlesearch)...")
        try:
            p = subprocess.run([str(exe), "scan", "-n", meta["e164"]], capture_output=True, text=True, timeout=90)
            pi_text = re.sub(r"\x1b\[[0-9;]*m", "", p.stdout + p.stderr)
        except Exception as e:
            pi_text = f"PhoneInfoga failed: {type(e).__name__}"
        (outdir / "phoneinfoga.txt").write_text(pi_text)
        say(pi_text.strip().replace("\n\n", "\n"))
    # Public-footprint search links: generated only, never auto-fetched (search engines block bots).
    urls = list(dict.fromkeys(re.findall(r"URL:\s*(\S+)", pi_text)))
    for u in urls:
        q = re.search(r"site%3A([\w.\-]+)", u)
        r = Result("phone", q.group(1) if q else "search", u, "Possible",
                   "search link only: open it to check manually, nothing was fetched by this tool")
        results.append(r)
    meta["phoneinfoga_raw"] = pi_text
    return results, meta

# -------------------------------------------------------------------- html
def make_html(kind, query, results, meta, started, outdir):
    def rows(items):
        if not items:
            return "<p class=none>None.</p>"
        out = ["<table><tr><th>Site</th><th>Link</th><th>Why</th></tr>"]
        for r in items:
            link = (f'<a href="{html.escape(r.url, quote=True)}" rel="noopener noreferrer">{html.escape(r.url)}</a>'
                    if r.url and r.url.startswith("http") else "")
            ex = ""
            ids = r.extra.get("ids") if isinstance(r.extra.get("ids"), dict) else None
            if ids:
                ex = "<br><small>" + html.escape(", ".join(f"{k}: {v}" for k, v in list(ids.items())[:6] if not str(v).startswith("http"))) + "</small>"
            other = {k: v for k, v in r.extra.items() if k != "ids" and v}
            if other:
                ex += "<br><small>" + html.escape(json.dumps(other, ensure_ascii=False)) + "</small>"
            out.append(f"<tr><td>{html.escape(r.site)}</td><td>{link}</td><td>{html.escape(r.reason)}{ex}</td></tr>")
        return "".join(out) + "</table>"
    g = {l: [r for r in results if r.label == l] for l in ("Confirmed", "Possible", "Flagged")}
    metahtml = "".join(f"<li><b>{html.escape(str(k))}:</b> {html.escape(str(v))}</li>"
                       for k, v in meta.items() if k != "phoneinfoga_raw")
    raw = (f"<h2>PhoneInfoga raw output</h2><pre>{html.escape(meta.get('phoneinfoga_raw', ''))}</pre>"
           if meta.get("phoneinfoga_raw") else "")
    doc = f"""<!doctype html><html><head><meta charset=utf-8><title>OSINT report {html.escape(query)}</title>
<style>body{{font:15px system-ui;margin:2em auto;max-width:1000px;padding:0 1em}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #ddd;padding:6px;text-align:left;vertical-align:top;word-break:break-word}}
h2.c{{color:#0a7d2c}}h2.p{{color:#a86a00}}h2.f{{color:#b3261e}}.none{{color:#777}}pre{{background:#f4f4f4;padding:1em;overflow:auto}}</style></head><body>
<h1>OSINT report: {html.escape(query)}</h1>
<p>Type: <b>{kind}</b> &middot; Started: {started:%Y-%m-%d %H:%M:%S} &middot; Confirmed {len(g['Confirmed'])} &middot; Possible {len(g['Possible'])} &middot; Flagged/skipped {len(g['Flagged'])}</p>
<ul>{metahtml}</ul>
<h2 class=c>Confirmed ({len(g['Confirmed'])})</h2>{rows(g['Confirmed'])}
<h2 class=p>Possible ({len(g['Possible'])})</h2>{rows(g['Possible'])}
<h2 class=f>Flagged / skipped: errors, captchas, blocks, rejected ({len(g['Flagged'])})</h2>
<p>These were NOT counted as matches.</p>{rows(g['Flagged'])}{raw}
<p><small>Confirmed = re-checked with a second request and passed content checks. Possible = could not fully verify. Public data only; use responsibly and lawfully.</small></p>
</body></html>"""
    p = outdir / "report.html"
    p.write_text(doc, encoding="utf-8")
    return p

# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Free OSINT lookup (username / email / phone)")
    ap.add_argument("input")
    ap.add_argument("--type", choices=["username", "email", "phone"], help="override auto-detection")
    ap.add_argument("--top-sites", type=int, default=500, help="Maigret: only the N most popular sites (default 500)")
    ap.add_argument("--all-sites", action="store_true", help="Maigret: check every site (slow, more blocks)")
    ap.add_argument("--timeout", type=int, default=10, help="per-request timeout in seconds (default 10)")
    ap.add_argument("--delay", type=float, default=1.0, help="min seconds between requests to the same host (default 1)")
    ap.add_argument("--workers", type=int, default=6, help="parallel verification/probe workers (default 6)")
    ap.add_argument("--connections", type=int, default=30, help="Maigret parallel connections (default 30)")
    ap.add_argument("--region", help="default country for phone numbers without +, e.g. SA")
    ap.add_argument("--no-open", action="store_true", help="do not try to open the report")
    args = ap.parse_args()

    q = args.input.strip()
    kind = args.type or detect(q)
    started = datetime.now()
    slug = re.sub(r"[^A-Za-z0-9._@+-]", "_", q)[:60]
    outdir = HISTORY / f"{started:%Y-%m-%d_%H-%M-%S}_{kind}_{slug}"
    outdir.mkdir(parents=True, exist_ok=True)
    say(f"{C['b']}Input:{C['0']} {q}  {C['b']}Detected type:{C['0']} {kind}\n")
    fn = {"username": do_username, "email": do_email, "phone": do_phone}[kind]
    try:
        results, meta = fn(q, args, outdir)
    except KeyboardInterrupt:
        say("\nInterrupted.")
        sys.exit(130)
    rep = make_html(kind, q, results, meta, started, outdir)
    (outdir / "results.json").write_text(json.dumps(
        {"input": q, "type": kind, "started": started.isoformat(), "meta": meta,
         "results": [r.d() for r in results]}, indent=2, ensure_ascii=False, default=str))
    n = {l: sum(r.label == l for r in results) for l in ("Confirmed", "Possible", "Flagged")}
    say(f"\n{C['b']}Done.{C['0']} Confirmed: {n['Confirmed']}  Possible: {n['Possible']}  Flagged/skipped: {n['Flagged']}")
    say(f"HTML report: {rep}\nSaved in:    {outdir}")
    if not args.no_open and os.environ.get("DISPLAY") and shutil.which("xdg-open"):
        subprocess.Popen(["xdg-open", str(rep)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

if __name__ == "__main__":
    main()
