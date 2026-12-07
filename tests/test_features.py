"""Offline tests for round 3: identity grouping, API probe, false-positive marks, --compare, Arabic report,
auto-lock (exit / crash / Ctrl+C / SIGTERM / SIGKILL sweep) and the local web UI.
Run: .venv/bin/python -m unittest discover -s tests -v   (no network needed)
"""
import io, json, os, signal, subprocess, sys, tempfile, textwrap, time, unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

SRC = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC))
import apiprobe, identity  # noqa: E402
import lookup as L  # noqa: E402


def R(site, url, label="Confirmed", fp=None, ids=None, source="username"):
    extra = {}
    if fp:
        extra["fp"] = fp
    if ids:
        extra["ids"] = ids
    return L.Result(source, site, url, label, "test", extra, 90)


def page(title="", desc="", img="", links=()):
    h = "<html><head>"
    if title:
        h += f'<meta property="og:title" content="{title}">'
    if desc:
        h += f'<meta property="og:description" content="{desc}">'
    if img:
        h += f'<meta property="og:image" content="{img}">'
    return h + "</head><body>" + "".join(f'<a href="{l}">x</a>' for l in links) + "</body></html>"


class Identity(unittest.TestCase):
    def test_extract_fields(self):
        fp = identity.extract(page("Jane Roe | GitHub", "Security researcher and open source maintainer from Cairo",
                                   "/a.png", ["https://twitter.com/janeroe", "/local"]),
                              "https://github.com/janeroe99", "janeroe99", "GitHub")
        self.assertEqual(fp["name"], "Jane Roe")
        self.assertTrue(fp["bio"].startswith("Security researcher"))
        self.assertEqual(fp["image_url"], "https://github.com/a.png")
        self.assertEqual(fp["links"], ["twitter.com/janeroe"])

    def test_username_and_site_name_are_not_a_display_name(self):
        fp = identity.extract(page("janeroe99 - GitHub"), "https://github.com/janeroe99", "janeroe99", "GitHub")
        self.assertEqual(fp["name"], "")

    def test_template_text_from_control_page_is_dropped(self):
        real = identity.extract(page("Jane Roe | Foo", "Join Foo today and share your work with the world"), "https://foo.com/u", "u", "Foo")
        ctrl = identity.extract(page("Nobody | Foo", "Join Foo today and share your work with the world"), "https://foo.com/z", "z", "Foo")
        out = identity.strip_generic(real, ctrl)
        self.assertEqual(out["bio"], "")
        self.assertEqual(out["name"], "Jane Roe")

    def test_group_by_avatar_bio_link_and_name_only_is_weak(self):
        a = R("A", "https://a.com/u", fp={"avatar_sha": "ab" * 32})
        b = R("B", "https://b.com/u", fp={"avatar_sha": "ab" * 32})
        c = R("C", "https://c.com/u", fp={"bio": "Cairo based security researcher and writer"})
        d = R("D", "https://d.com/u", fp={"bio": "Cairo based security researcher and writer"})
        e = R("E", "https://e.com/u", fp={"links": ["d.com/u"]})
        f = R("F", "https://f.com/u", fp={"name": "Jane Roe"})
        g = R("G", "https://g.com/u", fp={"name": "Jane Roe"})
        h = R("H", "https://h.com/u", fp={"name": "Unique Person"})
        gr = identity.group([a, b, c, d, e, f, g, h])
        sets = {tuple(x["sites"]): x["strength"] for x in gr}
        self.assertEqual(sets[("A", "B")], "strong")
        self.assertEqual(sets[("C", "D", "E")], "strong")      # bio shared C-D, E links to D
        self.assertEqual(sets[("F", "G")], "weak")
        self.assertNotIn("H", [s for x in gr for s in x["sites"]])
        self.assertEqual(gr[0]["strength"], "strong")          # strong groups sort first

    def test_only_confirmed_are_grouped(self):
        a = R("A", "https://a.com/u", fp={"avatar_sha": "cd" * 32})
        b = R("B", "https://b.com/u", label="Possible", fp={"avatar_sha": "cd" * 32})
        self.assertEqual(identity.group([a, b]), [])

    def test_template_value_on_many_sites_is_ignored(self):
        rs = [R(f"S{i}", f"https://s{i}.com/u", fp={"avatar_sha": "ee" * 32}) for i in range(identity.GENERIC_SITES + 1)]
        self.assertEqual(identity.group(rs), [])

    def test_name_from_maigret_ids(self):
        a = R("A", "https://a.com/u", ids={"fullname": "Jane Roe"})
        b = R("B", "https://b.com/u", ids={"name": "jane  roe"})
        self.assertEqual(identity.group([a, b])[0]["strength"], "weak")

    def test_ssrf_guard(self):
        for u in ["http://127.0.0.1/a.png", "http://localhost/a.png", "http://[::1]/a.png", "http://10.0.0.5/x",
                  "http://169.254.169.254/latest/meta-data", "http://192.168.1.1/x", "ftp://example.com/a.png",
                  "http://example.com:8080/a.png", "http://user:pw@example.com/a.png", "file:///etc/passwd",
                  "http://printer.local/a.png", "http://intranet/a.png"]:
            with self.subTest(u=u):
                self.assertFalse(identity.public_url(u, via_proxy=True))
        self.assertTrue(identity.public_url("https://avatars.example.com/a.png", via_proxy=True))
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.1.2.3", 443))]):
            self.assertFalse(identity.public_url("https://sneaky.example.com/a.png"))   # DNS points inside
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            self.assertTrue(identity.public_url("https://ok.example.com/a.png"))

    def test_fetch_avatar_checks_every_redirect_hop_and_size(self):
        class F:
            proxy = "socks5h://x"
            def __init__(s, seq): s.seq, s.calls = seq, []
            def get_raw(s, url, mx):
                s.calls.append(url)
                return s.seq.pop(0)
        data = bytes(range(256)) * 4      # never decoded as an image, only hashed
        ok = F([(302, "", b"", "https://cdn.example.com/p.png"), (200, "image/png", data, "")])
        self.assertEqual(identity.fetch_avatar(ok, "https://example.com/a"), __import__("hashlib").sha256(data).hexdigest())
        evil = F([(302, "", b"", "http://127.0.0.1:9/secret")])
        self.assertIsNone(identity.fetch_avatar(evil, "https://example.com/a"))
        self.assertEqual(evil.calls, ["https://example.com/a"])   # the private hop was never requested
        html_not_image = F([(200, "text/html", b"<html>" * 100, "")])
        self.assertIsNone(identity.fetch_avatar(html_not_image, "https://example.com/a"))


class FakeFetch:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def get(self, url):
        self.calls.append(url)
        for k, v in self.answers.items():
            if k in url:
                return v[0], v[1], url
        return 404, "", url


ENTRY = {"checkType": "message", "url": "https://x.com/user/{username}", "urlMain": "https://x.com",
         "urlProbe": "https://api.x.com/u?name={username}", "presenseStrs": ['"user_id":'], "absenceStrs": ['"user_id":"0"']}


class ApiProbe(unittest.TestCase):
    def test_probe_url_encodes_username_and_rejects_templates(self):
        self.assertEqual(apiprobe.probe_url(ENTRY, "a b"), "https://api.x.com/u?name=a%20b")
        self.assertIsNone(apiprobe.probe_url({"urlProbe": "javascript:alert(1)"}, "a"))
        self.assertIsNone(apiprobe.probe_url({"urlProbe": "https://x.com/{other}/{username}"}, "a"))
        self.assertIsNone(apiprobe.probe_url({}, "a"))

    def test_confirmed_when_real_yes_and_fake_no(self):
        f = FakeFetch({"name=alice": (200, '{"user_id":"42"}'), "name=zqfake": (200, '{"user_id":"0"}')})
        v, note, host = apiprobe.check(f, ENTRY, "alice", "zqfake")
        self.assertEqual((v, host), ("confirmed", "api.x.com"))

    def test_rejected_when_api_says_no_user(self):
        f = FakeFetch({"name=alice": (200, '{"user_id":"0"}')})
        self.assertEqual(apiprobe.check(f, ENTRY, "alice", "zqfake")[0], "rejected")

    def test_unknown_when_blocked_or_template(self):
        self.assertIsNone(apiprobe.check(FakeFetch({"name=": (403, "")}), ENTRY, "alice", "zqfake")[0])
        self.assertIsNone(apiprobe.check(FakeFetch({"name=": (429, "")}), ENTRY, "alice", "zqfake")[0])
        same = FakeFetch({"name=": (200, '{"user_id":"42"}')})
        self.assertIsNone(apiprobe.check(same, ENTRY, "alice", "zqfake")[0])     # fake name also "exists"

    def test_status_code_sites(self):
        e = dict(ENTRY, checkType="status_code")
        e.pop("presenseStrs"), e.pop("absenceStrs")
        self.assertEqual(apiprobe.check(FakeFetch({"name=alice": (200, "{}"), "name=zq": (404, "")}), e, "alice", "zq")[0], "confirmed")
        self.assertEqual(apiprobe.check(FakeFetch({"name=alice": (404, "")}), e, "alice", "zq")[0], "rejected")

    def test_sites_with_custom_headers_or_other_check_types_are_skipped(self):
        f = FakeFetch({})
        self.assertEqual(apiprobe.check(f, dict(ENTRY, headers={"Authorization": "x"}), "a", "z")[0], None)
        self.assertEqual(apiprobe.check(f, dict(ENTRY, checkType="response_url"), "a", "z")[0], None)
        self.assertEqual(f.calls, [])

    def test_api_upgrade_changes_label(self):
        res = L.Result("username", "X", "https://x.com/user/alice", "Possible", "js shell", {}, 60, [])
        f = FakeFetch({"name=alice": (200, '{"user_id":"42"}'), "name=zqfake": (200, '{"user_id":"0"}')})
        with mock.patch.object(L, "site_entry", return_value=ENTRY):
            out = L.api_upgrade(res, f, "X", "alice", "zqfake", "<html></html>", res.url)
        self.assertEqual((out.label, out.score), ("Confirmed", 80))
        res2 = L.Result("username", "X", "https://x.com/user/alice", "Possible", "js shell", {}, 60, [])
        f2 = FakeFetch({"name=alice": (200, '{"user_id":"0"}')})
        with mock.patch.object(L, "site_entry", return_value=ENTRY):
            out2 = L.api_upgrade(res2, f2, "X", "alice", "zqfake", "", res2.url)
        self.assertEqual((out2.label, out2.score), ("Flagged", 0))


class Marks(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.state = Path(self.t.name) / "state"
        self.ps = [mock.patch.object(L, "STATE", self.state), mock.patch.object(L, "MARKS_FILE", self.state / "marks.json")]
        for p in self.ps:
            p.start()

    def tearDown(self):
        for p in self.ps:
            p.stop()
        self.t.cleanup()

    def test_mark_unmark_and_only_site_name_is_stored(self):
        self.assertEqual(L.mark_wrong("GitHub"), ("username:GitHub", 1))
        self.assertEqual(L.mark_wrong("username:GitHub"), ("username:GitHub", 2))
        self.assertEqual(L.mark_wrong("GitHub", undo=True), ("username:GitHub", 1))
        raw = (self.state / "marks.json").read_text()
        self.assertEqual(set(json.loads(raw)["username:GitHub"]), {"wrong", "last"})
        L.mark_wrong("GitHub", undo=True)
        self.assertEqual(L.load_marks(), {})
        self.assertEqual(oct((self.state).stat().st_mode & 0o777), "0o700")

    def test_bad_specs_rejected(self):
        for bad in ["", "x;id", "../etc", "phone:123", "email:a/b", "a" * 80, "$(id)"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                L.mark_wrong(bad)

    def test_health_check_disables_sites_marked_enough_times(self):
        L.ensure_dir(self.state)
        db = self.state / "sites.json"
        db.write_text(json.dumps({"sites": {"BadSite": {"url": "x"}, "GoodSite": {"url": "y"}, "Once": {}}}))
        for _ in range(L.MARK_LIMIT):
            L.mark_wrong("BadSite")
            L.mark_wrong("email:badmod")
        L.mark_wrong("Once")
        hit, mails = L.apply_marks(db)
        d = json.loads(db.read_text())["sites"]
        self.assertEqual((hit, mails), (["BadSite"], ["badmod"]))
        self.assertTrue(d["BadSite"]["disabled"])
        self.assertNotIn("disabled", d["GoodSite"])
        self.assertNotIn("disabled", d["Once"])

    def test_results_from_marked_sites_get_a_note(self):
        L.mark_wrong("Foo")
        r = [R("Foo", "https://foo.com/u"), R("Bar", "https://bar.com/u")]
        L.annotate_marks(r)
        self.assertIn("you marked this site wrong 1x", r[0].reason)
        self.assertNotIn("marked", r[1].reason)

    def test_email_marks_use_module_name(self):
        r = L.Result("email", "twitter.com", "https://twitter.com", "Confirmed", "x", {"module": "twitter"}, 80)
        self.assertEqual(L.mark_key(r), "email:twitter")

    def test_report_shows_mark_command(self):
        doc = L.make_html("username", "alice", [R("Foo", "https://foo.com/u")], {}, [], datetime.now())
        self.assertIn("--mark-wrong &#x27;username:Foo&#x27;", doc)


class Compare(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.hist = Path(self.t.name) / "history"
        pf = Path(self.t.name) / "pw"
        pf.write_text("correct horse battery\n")
        os.chmod(pf, 0o600)
        self.ps = [mock.patch.object(L, "HISTORY", self.hist), mock.patch.dict(os.environ, {"OSINT_PASSPHRASE_FILE": str(pf)})]
        for p in self.ps:
            p.start()
        L._PASS.clear()

    def tearDown(self):
        for p in self.ps:
            p.stop()
        L._PASS.clear()
        self.t.cleanup()

    def archive(self, name, results):
        import tarfile
        js = json.dumps({"input": "alice", "type": "username", "started": "2026-01-01T10:00:00", "results": [r.d() for r in results]}).encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            ti = tarfile.TarInfo("results.json")
            ti.size = len(js)
            t.addfile(ti, io.BytesIO(js))
        L.get_passphrase(True)
        (self.hist / name).write_bytes(L.encrypt(buf.getvalue(), L.get_passphrase()))

    def test_diff_new_gone_changed(self):
        old = {"results": [r.d() for r in [R("A", "https://a/u"), R("B", "https://b/u"), R("C", "https://c/u", "Possible"),
                                            R("F", "https://f/u", "Flagged")]]}
        new = [R("A", "https://a/u"), R("C", "https://c/u", "Confirmed"), R("D", "https://d/u"), R("F", "https://f/u", "Flagged")]
        d = L.diff_results("old.tar.gpg", old, new)
        self.assertEqual([x["site"] for x in d["new"]], ["D"])
        self.assertEqual([x["site"] for x in d["gone"]], ["B"])
        self.assertEqual([(x["site"], x["from"], x["to"]) for x in d["changed"]], [("C", "Possible", "Confirmed")])

    def test_archive_roundtrip_and_name_checks(self):
        self.archive("2026-01-01_10-00-00_username_aaaa.tar.gpg", [R("A", "https://a/u")])
        out = L.read_archive("2026-01-01_10-00-00_username_aaaa.tar.gpg")
        self.assertEqual(json.loads(out["results.json"])["results"][0]["site"], "A")
        for bad in ["../x.tar.gpg", "nope.tar.gpg", "a;b.tar.gpg", "x.txt"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                L.read_archive(bad)

    def test_latest_pair_picks_newest_later_run_of_same_input(self):
        self.archive("2026-01-01_10-00-00_username_aaaa.tar.gpg", [R("A", "https://a/u")])
        self.archive("2026-01-02_10-00-00_username_bbbb.tar.gpg", [R("A", "https://a/u"), R("B", "https://b/u")])
        name, cand, old = L.latest_pair("2026-01-01_10-00-00_username_aaaa.tar.gpg")
        self.assertEqual(name, "2026-01-02_10-00-00_username_bbbb.tar.gpg")
        self.assertIsNone(L.latest_pair("2026-01-02_10-00-00_username_bbbb.tar.gpg")[0])

    def test_html_and_json_carry_the_diff(self):
        d = {"against": "old.tar.gpg", "old_started": "x", "new": [{"site": "D", "url": "https://d/u", "label": "Confirmed"}], "gone": [], "changed": []}
        doc = L.make_html("username", "alice", [R("D", "https://d/u")], {}, [], datetime.now(), None, d)
        self.assertIn("Changes since", doc)
        self.assertIn('"diff"', L.make_json("username", "alice", [], {}, [], datetime.now(), None, d))


class Arabic(unittest.TestCase):
    def test_rtl_report(self):
        doc = L.make_html("username", "alice", [R("Foo", "https://foo.com/u")], {}, [], datetime.now(), lang="ar")
        self.assertIn('lang="ar" dir="rtl"', doc)
        self.assertIn("تقرير OSINT", doc)
        self.assertIn("مؤكد", doc)
        self.assertIn("https://foo.com/u", doc)
        self.assertIn('lang="en" dir="ltr"', L.make_html("username", "alice", [], {}, [], datetime.now()))

    def test_arabic_report_still_escapes_html(self):
        evil = R("<script>alert(1)</script>", "javascript:alert(1)")
        evil.reason = '"><img src=x onerror=alert(1)>'
        doc = L.make_html("username", "<b>q</b>", [evil], {}, [], datetime.now(), lang="ar")
        for bad in ("<script>alert", "<img src=x", "<b>q</b>", 'href="javascript'):
            self.assertNotIn(bad, doc)

    def test_identity_section_in_arabic(self):
        g = [{"sites": ["A", "B"], "strength": "strong", "evidence": [{"kind": "avatar", "value": "same avatar image (abc)", "sites": ["A", "B"]}]}]
        doc = L.make_html("username", "alice", [], {}, [], datetime.now(), g, None, "ar")
        self.assertIn("غالبًا نفس الشخص", doc)
        self.assertIn("دليل قوي", doc)

    def test_cli_option(self):
        self.assertEqual(L.build_parser().parse_args(["--lang", "ar", "x"]).lang, "ar")
        with self.assertRaises(SystemExit):
            L.build_parser().parse_args(["--lang", "fr", "x"])


CHILD = textwrap.dedent("""
    import os, sys, time, signal
    sys.path.insert(0, {src!r})
    import lookup as L, autolock
    autolock.install(L.secure_delete, wipe=L._PASS.clear)
    d = autolock.mkdtemp("osint-work")
    (d / "secret.txt").write_text("decrypted data")
    v = autolock.mkdtemp("osint-view")
    (v / "report.html").write_text("<html>report</html>")
    print(d, v, flush=True)
    mode = sys.argv[1]
    if mode == "exit":
        sys.exit(0)
    if mode == "crash":
        raise RuntimeError("boom")
    if mode == "thread":
        import threading
        t = threading.Thread(target=lambda: 1 / 0); t.start(); t.join(); time.sleep(1); sys.exit(0)
    time.sleep(60)
""")


class AutoLock(unittest.TestCase):
    def run_child(self, mode, sig=None):
        env = dict(os.environ, TMPDIR=self.tmp)
        p = subprocess.Popen([sys.executable, "-c", CHILD.format(src=str(SRC)), mode], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env)
        line = p.stdout.readline().split()
        self.assertEqual(len(line), 2, "child did not start")
        if sig:
            time.sleep(0.3)
            p.send_signal(sig)
        p.wait(timeout=20)
        p.err = p.stderr.read()
        p.stdout.close(), p.stderr.close()
        return [Path(x) for x in line], p

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def test_normal_exit(self):
        paths, p = self.run_child("exit")
        self.assertEqual(p.returncode, 0)
        self.assertFalse(any(x.exists() for x in paths))

    def test_crash(self):
        paths, p = self.run_child("crash")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("boom", p.err)
        self.assertFalse(any(x.exists() for x in paths))

    def test_crash_in_thread(self):
        paths, p = self.run_child("thread")
        self.assertFalse(any(x.exists() for x in paths))

    def test_ctrl_c(self):
        paths, p = self.run_child("sleep", signal.SIGINT)
        self.assertEqual(p.returncode, -signal.SIGINT)
        self.assertFalse(any(x.exists() for x in paths))

    def test_sigterm_and_sighup(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig):
                paths, p = self.run_child("sleep", sig)
                self.assertEqual(p.returncode, -sig)
                self.assertFalse(any(x.exists() for x in paths))

    def test_sigkill_leaves_files_but_next_start_sweeps_them(self):
        paths, p = self.run_child("sleep", signal.SIGKILL)
        self.assertTrue(all(x.exists() for x in paths))            # cannot be caught, honest limit
        with mock.patch("tempfile.gettempdir", return_value=self.tmp):
            self.assertEqual(L.autolock.sweep_stale(L.secure_delete), 2)
        self.assertFalse(any(x.exists() for x in paths))

    def test_sweep_leaves_live_runs_and_foreign_names_alone(self):
        mine = Path(self.tmp) / f"osint-work-{os.getpid()}-abc"
        other = Path(self.tmp) / "somebody-elses-dir"
        mine.mkdir(), other.mkdir()
        with mock.patch("tempfile.gettempdir", return_value=self.tmp):
            self.assertEqual(L.autolock.sweep_stale(L.secure_delete), 0)
        self.assertTrue(mine.exists() and other.exists())

    def test_child_processes_are_stopped_before_files_are_deleted(self):
        p = subprocess.Popen(["sleep", "60"])
        L.autolock.track_proc(p)
        L.autolock.cleanup()
        self.assertIsNotNone(p.poll())

    def test_passphrase_is_wiped(self):
        L._PASS["p"] = "secret-secret"
        L.autolock._wipers.append(L._PASS.clear)
        L.autolock.cleanup()
        self.assertEqual(L._PASS, {})
        L.autolock._wipers.remove(L._PASS.clear)


class WebUI(unittest.TestCase):
    def setUp(self):
        import webui
        self.t = tempfile.TemporaryDirectory()
        self.hist = Path(self.t.name) / "history"
        self.p = mock.patch.object(L, "HISTORY", self.hist)
        self.p.start()
        L._PASS.clear()
        self.app, self.token = webui.make_app(L, 8765)
        self.c = self.app.test_client()
        self.H = {"Host": "127.0.0.1:8765"}

    def tearDown(self):
        self.p.stop()
        L._PASS.clear()
        self.t.cleanup()

    def sign_in(self):
        r = self.c.get(f"/?token={self.token}", headers=self.H)
        self.assertEqual(r.status_code, 302)
        return self.c.get("/api/state", headers=self.H).get_json()["csrf"]

    def post(self, path, body, csrf, host="127.0.0.1:8765"):
        return self.c.post(path, json=body, headers={"Host": host, "X-CSRF": csrf})

    def test_binds_to_loopback_only(self):
        import webui
        src = Path(webui.__file__).read_text()
        self.assertIn('make_server("127.0.0.1"', src)
        self.assertNotIn("0.0.0.0", src)

    def test_no_token_no_access_and_wrong_token(self):
        self.assertEqual(self.c.get("/", headers=self.H).status_code, 403)
        self.assertEqual(self.c.get("/?token=nope", headers=self.H).status_code, 403)
        self.assertEqual(self.c.get("/app.js", headers=self.H).status_code, 403)

    def test_dns_rebinding_host_rejected(self):
        for h in ("evil.example.com", "127.0.0.1:9999", "127.0.0.1.evil.com:8765"):
            self.assertEqual(self.c.get(f"/?token={self.token}", headers={"Host": h}).status_code, 400)

    def test_csp_and_security_headers(self):
        self.sign_in()
        r = self.c.get("/", headers=self.H)
        csp = r.headers["Content-Security-Policy"]
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp.split("style-src")[0] + csp.split("style-src")[1].split(";")[0])
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertNotIn("innerHTML", __import__("webui").JS)

    def test_csrf_and_json_required(self):
        csrf = self.sign_in()
        self.assertEqual(self.c.post("/api/search", json={"input": "x"}, headers=self.H).status_code, 403)
        self.assertEqual(self.post("/api/search", {"input": "x"}, "wrong").status_code, 403)
        self.assertEqual(self.c.post("/api/search", data="input=x", headers={**self.H, "X-CSRF": csrf}).status_code, 415)

    def test_login_wrong_passphrase_locks_out(self):
        csrf = self.sign_in()
        self.assertTrue(self.post("/api/login", {"passphrase": "first-use-pass", "repeat": "first-use-pass"}, csrf).get_json()["ok"])
        L._PASS.clear()
        with mock.patch("time.sleep"):
            for _ in range(5):
                self.assertFalse(self.post("/api/login", {"passphrase": "wrong-wrong-1"}, csrf).get_json()["ok"])
        r = self.post("/api/login", {"passphrase": "first-use-pass"}, csrf)
        self.assertEqual(r.status_code, 429)
        self.assertNotIn("p", L._PASS)

    def test_search_needs_unlock_and_rejects_evil_input(self):
        csrf = self.sign_in()
        self.assertEqual(self.post("/api/search", {"input": "alice"}, csrf).status_code, 401)
        self.post("/api/login", {"passphrase": "first-use-pass", "repeat": "first-use-pass"}, csrf)
        for evil in ["x; rm -rf ~", "$(id)", "../../etc/passwd", "<script>alert(1)</script>", "a|b"]:
            with self.subTest(evil=evil):
                r = self.post("/api/search", {"input": evil}, csrf).get_json()
                self.assertFalse(r["ok"])
        self.assertFalse(self.post("/api/search", {"input": "alice", "type": "shell"}, csrf).get_json()["ok"])

    def test_live_search_streams_results_and_report(self):
        csrf = self.sign_in()
        self.post("/api/login", {"passphrase": "first-use-pass", "repeat": "first-use-pass"}, csrf)

        def fake_process(raw, args):
            r = R("Foo", "https://foo.com/alice")
            L.show(r)
            L.say("hello")
            args._report = {"doc": "<html>REPORT</html>", "json": "{}", "kind": "username", "input": raw}
            return [r]
        with mock.patch.object(L, "process", fake_process):
            jid = self.post("/api/search", {"input": "alice", "lang": "ar"}, csrf).get_json()["job"]
            got, after = [], 0
            for _ in range(50):
                d = self.c.get(f"/api/job/{jid}?after={after}", headers=self.H).get_json()
                got += d["results"]
                after = d["next"]
                if d["done"]:
                    break
                time.sleep(0.1)
        self.assertTrue(d["done"] and d["report"])
        self.assertEqual(got[0]["site"], "Foo")
        self.assertEqual(got[0]["mark"], "username:Foo")
        rep = self.c.get(f"/report/{jid}", headers=self.H)
        self.assertIn("sandbox", rep.headers["Content-Security-Policy"])
        self.assertIn(b"REPORT", rep.data)

    def test_history_list_and_path_traversal(self):
        csrf = self.sign_in()
        self.post("/api/login", {"passphrase": "first-use-pass", "repeat": "first-use-pass"}, csrf)
        (self.hist / "2026-01-01_10-00-00_username_abcd1234.tar.gpg").write_bytes(b"x")
        items = self.c.get("/api/history", headers=self.H).get_json()["items"]
        self.assertEqual(items[0]["kind"], "username")
        for bad in ("..%2F..%2Fetc%2Fpasswd", "x.txt", "a%3Bb.tar.gpg"):
            self.assertEqual(self.c.get(f"/history/{bad}", headers=self.H).status_code, 404)

    def test_history_is_locked_without_passphrase(self):
        self.sign_in()
        self.assertEqual(self.c.get("/api/history", headers=self.H).status_code, 401)

    def test_mark_endpoint_validates(self):
        csrf = self.sign_in()
        with mock.patch.object(L, "STATE", Path(self.t.name) / "state"), mock.patch.object(L, "MARKS_FILE", Path(self.t.name) / "state" / "marks.json"):
            self.assertTrue(self.post("/api/mark", {"spec": "username:Foo"}, csrf).get_json()["ok"])
            self.assertFalse(self.post("/api/mark", {"spec": "x;id"}, csrf).get_json()["ok"])


if __name__ == "__main__":
    unittest.main()
