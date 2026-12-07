"""Local web UI: one search box, live results, history behind the same passphrase.
Safety rules, all enforced here:
  * binds to 127.0.0.1 only (any other host is refused); no CORS; one launch token in the first URL
  * Host header must be 127.0.0.1:PORT or localhost:PORT (stops DNS-rebinding from web pages)
  * login with the history passphrase (5 wrong tries lock it for a minute); cookie is HttpOnly + SameSite=Strict
  * every POST needs a per-session CSRF header and a JSON body
  * pages load only /app.js and /style.css from this server (CSP script-src 'self'); the app writes
    results with textContent, never innerHTML; saved reports are shown in a sandboxed iframe (no scripts)
  * same rules as the command line: rate limits on, no captcha or block bypass, recovery probes off
"""
import json, re, secrets, threading, time
from datetime import datetime

NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.tar\.gpg$")
ANSI = re.compile(r"\x1b\[[0-9;]*m")

PAGE = """<!doctype html><html lang=en><head><meta charset=utf-8><title>OSINT lookup (local)</title>
<meta name=viewport content="width=device-width,initial-scale=1"><meta name=referrer content=no-referrer>
<link rel=stylesheet href=/style.css></head><body><main>
<h1>OSINT lookup <small>local, 127.0.0.1 only</small></h1>
<section id=login hidden><p id=lmsg></p>
<input id=pass type=password placeholder="History passphrase" autocomplete=off>
<input id=pass2 type=password placeholder="Repeat passphrase (first use)" autocomplete=off hidden>
<button id=lbtn>Unlock</button><p id=lerr class=err></p></section>
<section id=app hidden>
<form id=sf><input id=q placeholder="username, email or phone" maxlength=120 autocomplete=off>
<select id=kind><option value="">auto-detect</option><option>username</option><option>email</option><option>phone</option></select>
<select id=lang><option value=en>report: English</option><option value=ar>report: Arabic</option></select>
<label><input type=checkbox id=nohist> do not save</label>
<button id=go>Search</button></form>
<p id=status></p>
<div id=counts></div><table id=res></table><pre id=log></pre>
<iframe id=rep sandbox referrerpolicy=no-referrer title=report></iframe>
<h2>History</h2><ul id=hist></ul></section></main><script src=/app.js></script></body></html>"""

CSS = """body{font:15px system-ui,sans-serif;margin:0;background:#f6f6f6}main{max-width:1000px;margin:2em auto;padding:0 1em}
h1 small{font-weight:400;color:#777;font-size:.5em}input,select,button{font:inherit;padding:6px;margin:2px}
#q{width:40%}table{border-collapse:collapse;width:100%;background:#fff}td{border-bottom:1px solid #ddd;padding:5px;word-break:break-word;vertical-align:top}td:nth-child(-n+3){white-space:nowrap;word-break:normal}
.Confirmed{color:#0a7d2c}.Possible{color:#a86a00}.Flagged{color:#b3261e}.err{color:#b3261e}pre{background:#fff;padding:.7em;max-height:12em;overflow:auto}
iframe{width:100%;height:520px;border:1px solid #ccc;background:#fff;margin-top:1em}iframe:not([src]){display:none}[hidden]{display:none!important}
button.x{padding:1px 6px;font-size:.8em}"""

JS = r"""
const $=id=>document.getElementById(id);let csrf='',job=null,after=0,timer=null;
async function api(p,body){const o={credentials:'same-origin',headers:{}};
 if(body!==undefined){o.method='POST';o.headers['Content-Type']='application/json';o.headers['X-CSRF']=csrf;o.body=JSON.stringify(body)}
 const r=await fetch(p,o);return r.json()}
function td(t,c){const e=document.createElement('td');e.textContent=t;if(c)e.className=c;return e}
async function boot(){const s=await api('/api/state');csrf=s.csrf||'';
 if(!s.authed){$('login').hidden=false;$('app').hidden=true;$('pass2').hidden=!s.first_use;
  $('lmsg').textContent=s.first_use?'First use: choose a passphrase (8+ characters, there is no recovery).':'Enter the same passphrase as the command line.';return}
 $('login').hidden=true;$('app').hidden=false;loadHist()}
$('lbtn').onclick=async()=>{const r=await api('/api/login',{passphrase:$('pass').value,repeat:$('pass2').value});
 if(r.ok){$('pass').value='';$('pass2').value='';boot()}else $('lerr').textContent=r.error||'failed'};
$('sf').onsubmit=async e=>{e.preventDefault();$('res').textContent='';$('log').textContent='';$('rep').removeAttribute('src');
 const r=await api('/api/search',{input:$('q').value,type:$('kind').value,lang:$('lang').value,no_history:$('nohist').checked});
 if(!r.ok){$('status').textContent=r.error;return}job=r.job;after=0;$('status').textContent='Running...';poll()};
async function poll(){const r=await api('/api/job/'+job+'?after='+after);after=r.next;
 for(const l of r.lines){$('log').textContent+=l+'\n'}$('log').scrollTop=1e9;
 for(const x of r.results){const tr=document.createElement('tr');tr.appendChild(td(x.label,x.label));tr.appendChild(td(x.score));tr.appendChild(td(x.site));
  tr.appendChild(td(x.url||''));tr.appendChild(td(x.reason));
  if(x.mark){const c=document.createElement('td'),b=document.createElement('button');b.className='x';b.textContent='wrong';
   b.onclick=async()=>{const m=await api('/api/mark',{spec:x.mark});b.textContent=m.ok?('marked '+m.count+'x'):m.error;b.disabled=true};c.appendChild(b);tr.appendChild(c)}
  $('res').appendChild(tr)}
 $('counts').textContent=r.counts;
 if(r.done){$('status').textContent=r.error?('Error: '+r.error):'Done.';if(r.report)$('rep').src='/report/'+job;loadHist();return}
 timer=setTimeout(poll,1000)}
async function loadHist(){const r=await api('/api/history');const u=$('hist');u.textContent='';
 for(const h of r.items){const li=document.createElement('li'),a=document.createElement('a');a.textContent=h.when+'  '+h.kind;a.href='#';
  a.onclick=e=>{e.preventDefault();$('rep').src='/history/'+encodeURIComponent(h.name)};li.appendChild(a);u.appendChild(li)}
 if(!r.items.length)u.textContent='No saved runs.'}
boot();
"""


def make_app(L, port):
    """Build the Flask app. L is the lookup module. Returns (app, launch_token)."""
    from flask import Flask, Response, jsonify, request

    token = secrets.token_urlsafe(24)
    sessions = {}                       # session id -> csrf
    st = {"fails": 0, "locked_until": 0.0}
    jobs, jlock = {}, threading.Lock()
    run_lock = threading.Lock()
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 20_000

    UI_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; "
              "frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    REP_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"

    def authed():
        return request.cookies.get("sid") in sessions

    @app.before_request
    def guard():
        if request.host not in allowed_hosts:
            return Response("bad host", 400)
        if request.method == "POST":
            sid = request.cookies.get("sid")
            if sid not in sessions and request.path != "/api/login":
                return jsonify(ok=False, error="not signed in"), 401
            if request.path != "/api/login" and request.headers.get("X-CSRF") != sessions.get(sid):
                return jsonify(ok=False, error="bad csrf"), 403
            if request.path == "/api/login" and request.headers.get("X-CSRF", "") != sessions.get(sid, "x"):
                return jsonify(ok=False, error="bad csrf"), 403
            if not request.is_json:
                return jsonify(ok=False, error="json only"), 415

    @app.after_request
    def headers(r):
        r.headers.setdefault("Content-Security-Policy", UI_CSP)
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.route("/")
    def index():
        t = request.args.get("token")
        if t is not None:
            if not secrets.compare_digest(t, token):
                return Response("bad token", 403)
            sid = secrets.token_urlsafe(24)
            sessions[sid] = secrets.token_urlsafe(24)
            r = Response("", 302, {"Location": "/"})
            r.set_cookie("sid", sid, httponly=True, samesite="Strict", path="/")
            return r
        if not authed():
            return Response("Open the full URL printed in the terminal (it has the one-time token).", 403)
        return Response(PAGE, mimetype="text/html")

    @app.route("/app.js")
    def appjs():
        return Response(JS, mimetype="text/javascript") if authed() else Response("", 403)

    @app.route("/style.css")
    def style():
        return Response(CSS, mimetype="text/css") if authed() else Response("", 403)

    @app.route("/api/state", methods=["GET", "POST"])
    def state():
        if not authed():
            return jsonify(authed=False), 401
        first = not (L.HISTORY / "passcheck.key").exists()
        return jsonify(authed="p" in L._PASS, csrf=sessions[request.cookies["sid"]], first_use=first)

    @app.route("/api/login", methods=["POST"])
    def login():
        if not authed():
            return jsonify(ok=False, error="not signed in"), 401
        if time.time() < st["locked_until"]:
            return jsonify(ok=False, error="too many wrong tries, wait a minute"), 429
        d = request.get_json(silent=True) or {}
        p = str(d.get("passphrase", ""))[:200]
        first = not (L.HISTORY / "passcheck.key").exists()
        if first and p != str(d.get("repeat", "")):
            return jsonify(ok=False, error="passphrases differ")
        try:
            L.set_passphrase(p)
        except ValueError as e:
            st["fails"] += 1
            if st["fails"] >= 5:
                st["locked_until"], st["fails"] = time.time() + 60, 0
            time.sleep(1)
            return jsonify(ok=False, error=str(e))
        st["fails"] = 0
        return jsonify(ok=True)

    def need_pass():
        return "p" in L._PASS

    @app.route("/api/search", methods=["POST"])
    def search():
        if not need_pass():
            return jsonify(ok=False, error="locked, enter the passphrase"), 401
        d = request.get_json(silent=True) or {}
        raw = str(d.get("input", ""))[:300]
        forced = d.get("type") or None
        if forced not in (None, "username", "email", "phone"):
            return jsonify(ok=False, error="bad type")
        try:
            L.validate_target(raw, forced, None)
        except ValueError as e:
            return jsonify(ok=False, error=L.clean(str(e)))
        if not run_lock.acquire(blocking=False):
            return jsonify(ok=False, error="a search is already running (one at a time, to respect rate limits)")
        jid = secrets.token_urlsafe(8)
        job = {"lines": [], "results": [], "done": False, "error": None, "report": None, "counts": ""}
        with jlock:
            jobs[jid] = job
        args = L.build_parser().parse_args([])
        args.no_open = args.no_follow = True
        args.type = forced
        args.lang = "ar" if d.get("lang") == "ar" else "en"
        args.no_history = bool(d.get("no_history"))

        def sink(msg):
            job["lines"].append(ANSI.sub("", str(msg))[:600])

        def rsink(r):
            job["results"].append({"label": r.label, "score": r.score, "site": L.clean(r.site, 60), "url": L.clean(r.url or "", 300) if L.safe_url(r.url) else "",
                                   "reason": L.clean(r.reason, 300), "mark": L.mark_key(r) if r.label != "Flagged" else None})
            c = {}
            for x in job["results"]:
                c[x["label"]] = c.get(x["label"], 0) + 1
            job["counts"] = "  ".join(f"{k}: {v}" for k, v in c.items())

        def work():
            L.SAY_SINK, L.RESULT_SINK = sink, rsink
            try:
                L.process(raw, args)
                job["report"] = getattr(args, "_report", None)
            except BaseException as e:          # SystemExit from deep inside included
                job["error"] = L.clean(str(e) or type(e).__name__, 200)
            finally:
                L.SAY_SINK = L.RESULT_SINK = None
                job["done"] = True
                run_lock.release()
        threading.Thread(target=work, daemon=True).start()
        return jsonify(ok=True, job=jid)

    @app.route("/api/job/<jid>", methods=["POST", "GET"])
    def jobstate(jid):
        if not authed() or not need_pass():
            return jsonify(error="locked"), 401
        job = jobs.get(jid)
        if not job:
            return jsonify(error="no such job"), 404
        a = max(0, int(request.args.get("after", 0) or 0))
        lines, res = job["lines"][a:a + 200], job["results"]
        # results are sent once: index them by cursor too (lines and results use the same cursor via counts)
        sent = job.setdefault("sent", 0)
        newres = res[sent:]
        job["sent"] = len(res)
        return jsonify(lines=lines, results=newres, next=a + len(lines), done=job["done"] and a + len(lines) >= len(job["lines"]),
                       error=job["error"], report=bool(job["report"]), counts=job["counts"])

    def page(doc):
        return Response(doc, mimetype="text/html", headers={"Content-Security-Policy": REP_CSP, "X-Frame-Options": "SAMEORIGIN"})

    @app.route("/report/<jid>")
    def report(jid):
        job = jobs.get(jid)
        if not authed() or not need_pass() or not job or not job.get("report"):
            return Response("", 404)
        return page(job["report"]["doc"])

    @app.route("/api/history", methods=["GET", "POST"])
    def hist():
        if not authed() or not need_pass():
            return jsonify(items=[]), 401
        items = []
        for f in sorted(L.HISTORY.glob("*.tar.gpg"), reverse=True)[:100]:
            m = re.match(r"^(\d{4}-\d\d-\d\d)_(\d\d)-(\d\d)-(\d\d)_(username|email|phone)_", f.name)
            if m:
                items.append({"name": f.name, "when": f"{m.group(1)} {m.group(2)}:{m.group(3)}", "kind": m.group(5)})
        return jsonify(items=items)

    @app.route("/history/<name>")
    def history(name):
        if not authed() or not need_pass() or not NAME_RE.match(name):
            return Response("", 404)
        try:
            return page(L.read_archive(name)["report.html"].decode("utf-8", "replace"))
        except Exception:
            return Response("cannot open", 404)

    @app.route("/api/mark", methods=["POST"])
    def mark():
        d = request.get_json(silent=True) or {}
        try:
            key, n = L.mark_wrong(str(d.get("spec", ""))[:80])
        except ValueError as e:
            return jsonify(ok=False, error=str(e))
        return jsonify(ok=True, key=key, count=n)

    return app, token


def serve(L, port):
    """Blocks until Ctrl+C. Always binds 127.0.0.1."""
    from werkzeug.serving import make_server
    if not (1024 <= port <= 65535):
        raise SystemExit("--port must be 1024-65535")
    app, token = make_app(L, port)
    srv = make_server("127.0.0.1", port, app, threaded=True)
    url = f"http://127.0.0.1:{port}/?token={token}"
    L.say(f"Local web UI on 127.0.0.1 only (not reachable from other machines).\nOpen: {url}\nCtrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
