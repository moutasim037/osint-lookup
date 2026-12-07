"""Identity cross-check: do several Confirmed profiles look like the same person?

Evidence kinds (strong = avatar, bio, linked account; weak = display name only):
  avatar  same image bytes (sha256). The image is only hashed, never decoded (image parsers have CVEs).
  bio     same descriptive text
  link    one profile links to another confirmed profile, or both link to the same outside page
  name    same display name (weak: many people share a name)
A value that is also served for a made-up username (site template), or that shows up on many sites,
is treated as generic and ignored.
"""
import hashlib, ipaddress, re, socket
from urllib.parse import urljoin, urlparse, urlsplit

MAX_IMG = 1_500_000
GENERIC_SITES = 5          # a value seen on more than this many sites is a template, not a person
STRONG = ("avatar", "bio", "link")


def norm_text(s):
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", (s or "").lower(), flags=re.U)).strip()


def _meta(html_text, *names):
    for n in names:
        for pat in (r'(?is)<meta[^>]+(?:property|name)\s*=\s*["\']%s["\'][^>]*?content\s*=\s*["\']([^"\']*)["\']' % re.escape(n),
                    r'(?is)<meta[^>]+content\s*=\s*["\']([^"\']*)["\'][^>]*?(?:property|name)\s*=\s*["\']%s["\']' % re.escape(n)):
            m = re.search(pat, html_text)
            if m and m.group(1).strip():
                import html as _h
                return _h.unescape(m.group(1)).strip()
    return ""


def _same_family(host, base):
    """docs.github.com and avatars.githubusercontent.com belong to github.com: not outside links."""
    a, b = host.split(".")[-2:][0], base.split(".")[-2:][0]
    return host == base or host.endswith("." + base) or base.endswith("." + host) or a.startswith(b) or b.startswith(a)


def norm_link(u):
    try:
        sp = urlsplit(u.strip())
    except ValueError:
        return ""
    if sp.scheme not in ("http", "https") or not sp.hostname:
        return ""
    host = sp.hostname.lower()
    host = host[4:] if host.startswith("www.") else host
    return host + sp.path.rstrip("/").lower()


def extract(body, url, username, site):
    """Pull the identity fields out of one profile page. Pure function, no network."""
    base_host = (urlparse(url).hostname or "").lower().replace("www.", "")
    site_words = {w for w in re.split(r"\W+", (site + " " + base_host).lower()) if len(w) > 2}
    title = _meta(body, "og:title", "twitter:title") or (re.search(r"(?is)<title[^>]*>(.*?)</title>", body) or [0, ""])[1]
    import html as _h
    title = _h.unescape(re.sub(r"\s+", " ", title)).strip()
    name = title
    for sep in (" | ", " - ", " \u2022 ", " \u00b7 ", " \u2013 ", " on "):
        if sep in name:
            parts = [p.strip() for p in name.split(sep)]
            keep = [p for p in parts if norm_text(p) and not (set(norm_text(p).split()) <= site_words)]
            name = keep[0] if keep else ""
            break
    name = re.sub(r"\(@?[^)]*\)", "", name).strip()
    nn = norm_text(name)
    if len(nn) < 3 or nn == norm_text(username) or set(nn.split()) <= site_words:
        name = ""
    bio = _meta(body, "og:description", "twitter:description", "description")
    if len(norm_text(bio)) < 20:
        bio = ""
    img = _meta(body, "og:image", "twitter:image", "twitter:image:src")
    img = urljoin(url, img) if img else ""
    if not img.startswith(("http://", "https://")):
        img = ""
    links = []
    for m in re.finditer(r'(?is)<a\b[^>]*\bhref\s*=\s*["\']([^"\'#][^"\']*)["\'][^>]*>', body[:300000]):
        href = urljoin(url, m.group(1))
        nl = norm_link(href)
        if not nl or _same_family(nl.split("/")[0], base_host):
            continue
        if "/" in nl and nl.split("/", 1)[1] and nl not in links:   # a real path, not just a site root
            links.append(nl)
        if len(links) >= 60:
            break
    return {"name": name[:120], "bio": bio[:300], "image_url": img, "links": links}


def strip_generic(fp, control_fp):
    """Drop fields that the made-up-username control page shares (site template text)."""
    if not control_fp:
        return fp
    out = dict(fp)
    if control_fp.get("bio") and norm_text(control_fp["bio"]) == norm_text(fp.get("bio")):
        out["bio"] = ""
    if control_fp.get("name") and norm_text(control_fp["name"]) == norm_text(fp.get("name")):
        out["name"] = ""
    if control_fp.get("image_url") and control_fp["image_url"] == fp.get("image_url"):
        out["image_url"] = ""
    out["links"] = [l for l in fp.get("links", []) if l not in set(control_fp.get("links", []))]
    return out


# ------------------------------------------------------------- safe avatar download
def _bad_ip(ip):
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified)


def public_url(url, via_proxy=False):
    """True only for http(s) on port 80/443 to a public host. Stops a profile page from pointing us at
    localhost, a router or a cloud metadata address (SSRF). With a proxy we never resolve DNS locally."""
    try:
        sp = urlsplit(url)
        host = sp.hostname
        port = sp.port or (443 if sp.scheme == "https" else 80)
    except ValueError:
        return False
    if sp.scheme not in ("http", "https") or not host or port not in (80, 443) or sp.username or sp.password:
        return False
    try:
        return not _bad_ip(ipaddress.ip_address(host))
    except ValueError:
        pass
    low = host.lower()
    if low == "localhost" or low.endswith((".localhost", ".local", ".internal", ".lan", ".home")) or "." not in low:
        return False
    if via_proxy:
        return True
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    return bool(infos) and all(not _bad_ip(ipaddress.ip_address(i[4][0])) for i in infos)


def fetch_avatar(fetch, url):
    """Download an avatar (public hosts only, size capped, no redirects to private hosts).
    Returns the sha256 hex of the image bytes, or None. The image is never decoded or parsed."""
    via_proxy = bool(getattr(fetch, "proxy", None))
    for _ in range(4):
        if not public_url(url, via_proxy):
            return None
        r = fetch.get_raw(url, MAX_IMG)
        if r is None:
            return None
        status, ctype, data, loc = r
        if status in (301, 302, 303, 307, 308) and loc:
            url = urljoin(url, loc)
            continue
        if status != 200 or not data or len(data) < 200 or not ctype.lower().startswith("image/"):
            return None
        return hashlib.sha256(data).hexdigest()
    return None


# ------------------------------------------------------------------- grouping
def group(results):
    """results: objects with .site .url .label .extra. Returns a list of groups
    {"sites": [...], "strength": "strong"|"weak", "evidence": [{"kind", "value", "sites"}]}."""
    conf = [r for r in results if r.label == "Confirmed"]
    ev = {}   # (kind, key) -> {"sites": set, "show": str}

    def add(kind, key, show, site):
        if key:
            ev.setdefault((kind, key), {"sites": set(), "show": show})["sites"].add(site)

    by_url = {norm_link(r.url): r.site for r in conf if r.url}
    for r in conf:
        fp = r.extra.get("fp") or {}
        ids = r.extra.get("ids") if isinstance(r.extra.get("ids"), dict) else {}
        if fp.get("avatar_sha"):
            add("avatar", fp["avatar_sha"], "same avatar image (" + fp["avatar_sha"][:10] + ")", r.site)
        name = fp.get("name") or ""
        for k, v in ids.items():
            if k.lower() in ("fullname", "name", "full_name") and len(norm_text(v)) >= 3:
                name = name or str(v)
        add("name", norm_text(name), "display name: " + name[:60], r.site)
        add("bio", norm_text(fp.get("bio")), "same bio: " + (fp.get("bio") or "")[:80], r.site)
        for l in fp.get("links", []):
            if l in by_url and by_url[l] != r.site:
                add("link", "x:" + "|".join(sorted([norm_link(r.url), l])), "links to the other profile", r.site)
                add("link", "x:" + "|".join(sorted([norm_link(r.url), l])), "links to the other profile", by_url[l])
            elif l not in by_url:
                add("link", l, "both link to " + l[:80], r.site)
        for k, v in ids.items():
            if k.lower() in ("links", "other_links", "website", "blog", "homepage", "url"):
                for x in str(v).split(","):
                    nl = norm_link(x)
                    if nl and nl not in by_url:
                        add("link", nl, "both list " + nl[:80], r.site)
    # union-find over evidence shared by >=2 sites; drop template values seen on too many sites
    parent = {r.site: r.site for r in conf}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    used = []
    for (kind, key), v in ev.items():
        s = sorted(v["sites"])
        if len(s) < 2 or len(s) > GENERIC_SITES:
            continue
        used.append((kind, v["show"], s))
        for x in s[1:]:
            parent[find(x)] = find(s[0])
    comps = {}
    for r in conf:
        comps.setdefault(find(r.site), set()).add(r.site)
    out = []
    for members in comps.values():
        if len(members) < 2:
            continue
        evid = [{"kind": k, "value": show, "sites": s} for k, show, s in used if set(s) <= members]
        strong = any(e["kind"] in STRONG for e in evid)
        out.append({"sites": sorted(members), "strength": "strong" if strong else "weak", "evidence": evid})
    out.sort(key=lambda g: (g["strength"] != "strong", -len(g["sites"]), g["sites"]))
    return out
