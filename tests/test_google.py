"""Offline tests for the optional Google account (GHunt) step. GHunt is replaced by a stub package, so no
Google request is made and no real credentials exist. Run: .venv/bin/python -m unittest discover -s tests -v
"""
import base64, glob, hashlib, io, json, os, shutil, stat, sys, tempfile, textwrap, unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import googleacct as G  # noqa: E402
import lookup as L  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MASTER = "aas_et/FAKEMASTERTOKEN0123456789abcdefghijklmnop"
COOKIE = "FAKECOOKIEVALUE-0123456789"
CREDS = {"cookies": {"SID": COOKIE}, "osids": {"cl": "FAKEOSID123456789"},
         "android": {"master_token": MASTER, "authorization_tokens": {}}}

STUB = textwrap.dedent('''
    import base64, json, os, stat, sys
    from pathlib import Path

    def parse_and_run():
        email = sys.argv[2]
        out = Path(sys.argv[sys.argv.index("--json") + 1])
        home = Path(os.environ["HOME"])
        cf = home / ".malfrats" / "ghunt" / "creds.m"
        mode = stat.S_IMODE(cf.stat().st_mode)
        assert mode == 0o600 and stat.S_IMODE(home.stat().st_mode) == 0o700, "private home expected"
        raw = cf.read_text()
        cf.write_text(raw + "REFRESHED")          # GHunt re-saves tokens: must only hit the private copy
        if email.startswith("none"):
            print("[-] The target wasn't found."); sys.exit(1)
        if email.startswith("sess"):
            print("GHuntInvalidSession: Stored session is corrupted. " + raw); sys.exit(1)
        if email.startswith("leak"):
            sys.stderr.write("Traceback ... master_token=" + json.loads(base64.b64decode(raw))["android"]["master_token"] + "\\n"); sys.exit(1)
        if email.startswith("weird"):
            print("something nobody planned for"); sys.exit(3)
        if email.startswith("hang"):
            import time; time.sleep(30)
        data = {"PROFILE_CONTAINER": {
            "profile": {"personId": "1234567890", "emails": {"PROFILE": {"value": email}},
                        "sourceIds": {"PROFILE": {"lastUpdated": "2026/11/01 10:00:00 (UTC)"}},
                        "profilePhotos": {"PROFILE": {"url": "https://lh3.googleusercontent.com/a/" + "A" * 80, "isDefault": False, "flathash": "ffee00112233aabb"}},
                        "coverPhotos": {"PROFILE": {"isDefault": True}},
                        "profileInfos": {"PROFILE": {"userTypes": ["GOOGLE_USER"]}},
                        "inAppReachability": {"PROFILE": {"apps": ["Youtube", "Maps"]}},
                        "extendedData": {"dynamiteData": {"customerId": ""}, "gplusData": {"isEntrepriseUser": False}}},
            "play_games": None,
            "maps": {"stats": {"Reviews": 2}, "photos": [],
                     "reviews": [{"location": {"name": "Cafe <b>X</b>", "address": "Riyadh"}, "rating": 5, "date": "2026/10/01 (UTC)", "comment": "great\\x1b[31m"}]},
            "calendar": None, "env": sorted(os.environ), "cwd": os.getcwd()}}
        out.write_text(json.dumps(data))
''')


def enc(d):
    return base64.b64encode(json.dumps(d).encode()).decode()


def leftovers():
    return glob.glob("/dev/shm/osint-ghunt-*") + glob.glob(tempfile.gettempdir() + "/osint-ghunt-*")


class Base(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="gtest-"))
        os.chmod(self.td, 0o700)
        self.creds = self.td / "creds.m"
        self.creds.write_text(enc(CREDS))
        os.chmod(self.creds, 0o600)
        d = self.td / "stub" / "ghunt"
        d.mkdir(parents=True)
        (d / "__init__.py").write_text("")
        (d / "cli.py").write_text(STUB)
        self.env = {"PYTHONPATH": str(self.td / "stub")}
        self.p = [mock.patch.object(G, "MIN_GAP", 0), mock.patch.dict(G._state, {"runs": 0, "last": 0.0})]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()
        shutil.rmtree(self.td, ignore_errors=True)

    def run_g(self, email="found@gmail.com"):
        return G.run(email, self.creds, ROOT, python=sys.executable, extra_env=self.env)


class CredsFile(Base):
    def test_good_file(self):
        raw, secrets = G.load_creds(self.creds, ROOT)
        self.assertIn(MASTER, secrets)
        self.assertIn(COOKIE, secrets)

    def test_open_permissions_rejected(self):
        for mode in (0o644, 0o640, 0o604, 0o660):
            os.chmod(self.creds, mode)
            with self.assertRaises(G.GoogleError) as c:
                G.load_creds(self.creds, ROOT)
            self.assertIn("chmod 600", str(c.exception))
            self.assertNotIn(MASTER, str(c.exception))

    def test_symlink_rejected(self):
        link = self.td / "link.m"
        link.symlink_to(self.creds)
        with self.assertRaises(G.GoogleError):
            G.load_creds(link, ROOT)

    def test_inside_project_rejected(self):
        with self.assertRaises(G.GoogleError) as c:
            G.load_creds(ROOT / "tests" / "creds.m", ROOT)
        self.assertIn("OUTSIDE", str(c.exception))

    def test_group_writable_folder_rejected(self):
        os.chmod(self.td, 0o770)
        with self.assertRaises(G.GoogleError):
            G.load_creds(self.creds, ROOT)

    def test_not_a_ghunt_file_rejected(self):
        for body in ("not-a-session", enc({"cookies": {"a": "b"}}), "", enc([1, 2])):
            self.creds.write_text(body)
            os.chmod(self.creds, 0o600)
            with self.assertRaises(G.GoogleError):
                G.load_creds(self.creds, ROOT)

    def test_missing_file(self):
        with self.assertRaises(G.GoogleError):
            G.load_creds(self.td / "nope.m", ROOT)

    def test_redact(self):
        s = G.redact(f"x {MASTER} y {COOKIE} z ya29.{'a' * 40} " + "B" * 70, {MASTER, COOKIE})
        self.assertNotIn(MASTER, s)
        self.assertNotIn(COOKIE, s)
        self.assertNotIn("ya29", s)
        self.assertNotIn("B" * 70, s)


class RunStub(Base):
    def test_success_fields_and_cleanup(self):
        before = hashlib.sha256(self.creds.read_bytes()).hexdigest()
        tmps_before = set(leftovers())
        d = self.run_g()
        self.assertTrue(d["found"])
        self.assertEqual(d["gaia_id"], "1234567890")
        self.assertTrue(d["profile_photo"]["custom"])
        self.assertEqual(d["profile_photo"]["average_hash"], "ffee00112233aabb")
        self.assertTrue(d["profile_photo"]["url"].startswith("https://lh3.googleusercontent.com/"))
        self.assertEqual(d["activated_services"], ["Youtube", "Maps"])
        self.assertEqual(d["maps_reviews_total"], 1)
        self.assertNotIn("\x1b", json.dumps(d))
        self.assertNotIn("env", d)   # only the fixed field list survives
        # the user's file is untouched even though the stub "re-saved" its own copy
        self.assertEqual(hashlib.sha256(self.creds.read_bytes()).hexdigest(), before)
        self.assertEqual(stat.S_IMODE(self.creds.stat().st_mode), 0o600)
        self.assertEqual(set(leftovers()), tmps_before)

    def test_clean_environment(self):
        seen = {}
        real = G.subprocess.run

        def spy(*a, **k):
            seen.update(k["env"])
            return real(*a, **k)
        with mock.patch.dict(os.environ, {"MY_SECRET_ENV": "x", "HTTPS_PROXY": "http://evil:1", "AWS_SECRET_ACCESS_KEY": "y"}):
            with mock.patch.object(G.subprocess, "run", spy):
                self.run_g()
        for k in ("MY_SECRET_ENV", "HTTPS_PROXY", "AWS_SECRET_ACCESS_KEY"):
            self.assertNotIn(k, seen)
        self.assertTrue(seen["HOME"].startswith(("/dev/shm", tempfile.gettempdir())))

    def test_not_found(self):
        with self.assertRaises(G.GoogleError) as c:
            self.run_g("none@gmail.com")
        self.assertIn("not a public Google account", str(c.exception))

    def test_session_error_never_shows_the_file(self):
        with self.assertRaises(G.GoogleError) as c:
            self.run_g("sess@gmail.com")
        m = str(c.exception)
        self.assertIn("ghunt login", m)
        self.assertNotIn(self.creds.read_text()[:40], m)
        self.assertNotIn(MASTER, m)

    def test_leaked_token_in_traceback_is_redacted(self):
        with self.assertRaises(G.GoogleError) as c:
            self.run_g("leak@gmail.com")
        self.assertNotIn(MASTER, str(c.exception))
        self.assertNotIn("aas_et", str(c.exception))

    def test_unknown_failure_is_generic(self):
        with self.assertRaises(G.GoogleError) as c:
            self.run_g("weird@gmail.com")
        self.assertIn("exit code 3", str(c.exception))

    def test_timeout_cleans_up(self):
        with mock.patch.object(G, "RUN_TIMEOUT", 2):
            with self.assertRaises(G.GoogleError) as c:
                self.run_g("hang@gmail.com")
        self.assertIn("timed out", str(c.exception))
        self.assertEqual(leftovers(), [])

    def test_run_cap(self):
        with mock.patch.object(G, "MAX_RUNS", 2):
            self.run_g()
            self.run_g()
            with self.assertRaises(G.GoogleError) as c:
                self.run_g()
        self.assertIn("limit", str(c.exception))

    def test_min_gap_between_runs(self):
        slept = []
        with mock.patch.object(G, "MIN_GAP", 5.0), mock.patch.object(G.time, "sleep", lambda s: slept.append(s)):
            self.run_g()
            self.run_g()
        self.assertTrue(slept and slept[0] > 3)

    def test_missing_ghunt_install(self):
        with self.assertRaises(G.GoogleError) as c:
            G.run("a@gmail.com", self.creds, ROOT, python=self.td / "no-python")
        self.assertIn("install-ghunt.sh", str(c.exception))

    def test_bad_creds_stop_before_any_process(self):
        os.chmod(self.creds, 0o644)
        with mock.patch.object(G.subprocess, "run") as r:
            with self.assertRaises(G.GoogleError):
                self.run_g()
        r.assert_not_called()


class Summarize(unittest.TestCase):
    def test_not_a_profile(self):
        self.assertEqual(G.summarize({}), {"found": False})
        self.assertEqual(G.summarize({"CONTACT_CONTAINER": {}}), {"found": False})

    def test_garbage_does_not_crash(self):
        d = G.summarize({"PROFILE_CONTAINER": {"profile": {"profilePhotos": {"PROFILE": 5}, "emails": 3}, "maps": {"reviews": "x"}}})
        self.assertTrue(d["found"])

    def test_http_photo_url_dropped_and_secret_scrubbed(self):
        d = G.summarize({"PROFILE_CONTAINER": {"profile": {"personId": "1", "profilePhotos": {"PROFILE": {"url": "http://x/y", "flathash": "ab"}}}}})
        self.assertEqual(d["profile_photo"]["url"], "")
        d = G.summarize({"PROFILE_CONTAINER": {"profile": {"personId": "1"}, "play_games": {"name": "pw-" + COOKIE, "id": "1"}}}, {COOKIE})
        self.assertNotIn(COOKIE, json.dumps(d))

    def test_gmail_only(self):
        self.assertTrue(G.is_gmail("a@gmail.com"))
        self.assertTrue(G.is_gmail("a@GoogleMail.com"))
        self.assertFalse(G.is_gmail("a@example.com"))
        self.assertFalse(G.is_gmail("a@gmail.com.evil.io"))


class Flow(Base):
    def args(self):
        a = L.build_parser().parse_args(["x@gmail.com"])
        a.ghunt, a.ghunt_creds, a.ghunt_python = True, str(self.creds), sys.executable
        return a

    def patched_run(self):
        real = G.run
        return mock.patch.object(G, "run", lambda e, c, r, p=None: real(e, c, r, p, self.env))

    def test_off_by_default(self):
        a = L.build_parser().parse_args(["x@gmail.com"])
        self.assertFalse(a.ghunt)
        self.assertIsNone(a.ghunt_creds)

    def test_main_needs_creds_and_checks_perms(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("OSINT_GHUNT_CREDS", None)
            with self.assertRaises(SystemExit) as c:
                L.main(["--ghunt", "--no-history", "x@gmail.com"])
            self.assertIn("--ghunt-creds", str(c.exception))
        os.chmod(self.creds, 0o644)
        with self.assertRaises(SystemExit) as c:
            L.main(["--ghunt", "--ghunt-creds", str(self.creds), "--ghunt-python", sys.executable, "--no-history", "x@gmail.com"])
        self.assertIn("chmod 600", str(c.exception))

    def test_google_step_ok_skipped_error(self):
        a = self.args()
        with self.patched_run(), mock.patch("sys.stdout", io.StringIO()):
            ok = L.google_step("found@gmail.com", a)
            self.assertEqual(ok["status"], "ok")
            self.assertEqual(ok["data"]["gaia_id"], "1234567890")
            self.assertEqual(L.google_step("x@example.com", a)["status"], "skipped")
            self.assertEqual(L.google_step("none@gmail.com", a)["status"], "error")

    def test_report_section_and_no_secret_in_outputs(self):
        a = self.args()
        out = io.StringIO()
        with self.patched_run(), mock.patch("sys.stdout", out):
            ga = L.google_step("found@gmail.com", a)
            bad = L.google_step("leak@gmail.com", a)
        docs = ""
        for lang in ("en", "ar"):
            doc = L.make_html("email", "found@gmail.com", [], {"google_account": ga, "sites_queried": 3}, [], datetime.now(), None, None, lang)
            docs += doc
            self.assertIn("<h2>" + ("Google account" if lang == "en" else "حساب جوجل") + "</h2>", doc)
            self.assertIn("1234567890", doc)
            self.assertIn("ffee00112233aabb", doc)
            self.assertNotIn("Cafe <b>X</b>", doc)      # escaped
            self.assertNotIn("google_account", doc)     # not dumped as a raw meta line
        js = L.make_json("email", "found@gmail.com", [], {"google_account": ga}, [], datetime.now())
        err_doc = L.make_html("email", "x", [], {"google_account": bad}, [], datetime.now())
        self.assertIn("Google account", err_doc)
        everything = out.getvalue() + docs + js + err_doc + json.dumps(bad)
        for secret in (MASTER, COOKIE, "FAKEOSID123456789", enc(CREDS)):
            self.assertNotIn(secret, everything)

    def test_cache_key_differs_when_ghunt_requested(self):
        with mock.patch.object(L, "get_passphrase", return_value="pw"):
            k1 = L.cache_key("email", "x@gmail.com", "500|False|None|False|ghunt=False")
            k2 = L.cache_key("email", "x@gmail.com", "500|False|None|False|ghunt=True")
        self.assertNotEqual(k1, k2)


if __name__ == "__main__":
    unittest.main()
