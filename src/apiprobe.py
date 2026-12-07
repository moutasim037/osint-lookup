"""JS-rendered sites: the profile page is an empty shell, so the username is not in its HTML.
Maigret's own site list names a public JSON/API endpoint ("urlProbe") for some of these sites.
We ask that endpoint about the real username and about a made-up one. Real yes + made-up no =
Confirmed. Real no = rejected. Anything else (blocked, both yes, odd answer) = stays Possible.
No custom headers, no captcha or block bypass: a block or login wall simply means "unknown".
"""
import json
from urllib.parse import quote, urlsplit


def probe_url(entry, username):
    u = entry.get("urlProbe")
    if not u or not isinstance(u, str):
        return None
    u = (u.replace("{urlMain}", entry.get("urlMain", "")).replace("{urlSubpath}", entry.get("urlSubpath", ""))
          .replace("{username}", quote(username, safe="")))
    sp = urlsplit(u)
    if sp.scheme not in ("http", "https") or not sp.hostname or "{" in u:
        return None
    return u


def judge(entry, status, body):
    """One answer -> True (account exists), False (does not), None (cannot tell)."""
    kind = entry.get("checkType")
    if status is None:
        return None
    if kind == "status_code":
        if status == 200:
            return True
        return False if status in (404, 410) else None
    if kind == "message":
        if status in (401, 403, 429, 503, 999, 451):
            return None
        absent = [s for s in entry.get("absenceStrs", []) if s]
        present = [s for s in entry.get("presenseStrs", []) if s]
        if any(s in body for s in absent):
            return False
        if present:
            return any(s in body for s in present)
        return None
    return None


def check(fetch, entry, username, ctrl):
    """Returns (verdict, note, probe_host). verdict: 'confirmed' | 'rejected' | None."""
    if not entry or entry.get("headers") or entry.get("checkType") not in ("status_code", "message"):
        return None, "", ""
    real_u, ctrl_u = probe_url(entry, username), probe_url(entry, ctrl)
    if not real_u or not ctrl_u or real_u == ctrl_u:
        return None, "", ""
    host = urlsplit(real_u).hostname or ""
    rs, rb, _ = fetch.get(real_u)
    real = judge(entry, rs, rb)
    if real is None:
        return None, f"API check inconclusive (HTTP {rs})", host
    if real is False:
        return "rejected", f"public API says no such user (HTTP {rs}), rejected", host
    cs, cb, _ = fetch.get(ctrl_u)
    control = judge(entry, cs, cb)
    if control is False:
        return "confirmed", f"public API knows the username (HTTP {rs}) and not a made-up one (HTTP {cs})", host
    return None, "API answers the same for a made-up username, cannot tell", host
