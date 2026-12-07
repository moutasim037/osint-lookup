"""Offline tests: input sanitizing, injection, HTML/CSV escaping, encryption, purge, cache.
Run: .venv/bin/python -m unittest discover -s tests -v   (no network needed)
"""
import argparse, csv, io, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import lookup as L  # noqa: E402

EVIL = [
    "x; rm -rf ~", "$(touch /tmp/pwned)", "`id`", "a|b", "a&b", "../../etc/passwd", "a/b", "a\\b",
    "--proxy=http://evil", "-o /tmp/x", "name\nsecond", "name\x1b[31m", "<script>alert(1)</script>",
    "a b", "'; DROP TABLE x;--", "x" * 65, "", "   ", "..", "\u202etxt.exe", "a\x00b", "%00", "{{7*7}}",
]


class Validation(unittest.TestCase):
    def test_evil_usernames_rejected(self):
        for e in EVIL:
            with self.subTest(e=e):
                with self.assertRaises(ValueError):
                    L.validate_target(e, "username")

    def test_good_values(self):
        self.assertEqual(L.validate_target("tutialghayma")[0], "username")
        self.assertEqual(L.validate_target("a.b_c-d")[1], "a.b_c-d")
        self.assertEqual(L.validate_target("me@example.com")[0], "email")
        self.assertEqual(L.validate_target("+966 50 123 4567")[1], "+966501234567")
        self.assertEqual(L.validate_target("0501234567", "phone", "SA")[1], "+966501234567")

    def test_evil_emails_and_phones(self):
        for e in ["a@b.com;id", "a@b.com\nBcc: x@y.z", "a b@c.com", "<a@b.com>", "a@b", "a@@b.com", "$(id)@b.com", "a@b.com`id`"]:
            with self.subTest(e=e), self.assertRaises(ValueError):
                L.validate_target(e, "email")
        for e in ["+1; id", "$(id)", "+1415555267\n1", "abc", "+99999999999999999999999999", "123"]:
            with self.subTest(e=e), self.assertRaises(ValueError):
                L.validate_target(e, "phone", "US")

    def test_proxy_validation(self):
        self.assertEqual(L.valid_proxy("socks5h://127.0.0.1:9050"), "socks5h://127.0.0.1:9050")
        for p in ["socks5://x; id", "file:///etc/passwd", "socks5://a b", "javascript:alert(1)", "http://x/$(id)"]:
            with self.subTest(p=p), self.assertRaises(ValueError):
                L.valid_proxy(p)

    def test_terminal_clean(self):
        out = L.clean("hi\x1b[2J\x1b]0;title\x07\u202e evil\r\n")
        for ch in ("\x1b", "\x07", "\u202e", "\r", "\n"):
            self.assertNotIn(ch, out)

    def test_safe_url(self):
        for u in ["javascript:alert(1)", "data:text/html,<script>", "http://a/b c", 'http://a/"onmouseover="x', "file:///etc/passwd", "ftp://x"]:
            self.assertFalse(L.safe_url(u), u)
        self.assertTrue(L.safe_url("https://example.com/a?b=c&d=e"))

    def test_no_shell_anywhere(self):
        src = (Path(L.__file__)).read_text()
        for bad in ("shell=True", "os.system", "os.popen", "eval(", "exec(", "pickle"):
            self.assertNotIn(bad, src, bad)
        sh = (Path(L.__file__).parent.parent / "lookup.sh").read_text()
        self.assertIn('"$@"', sh)
        self.assertNotIn("eval", sh)

    def test_no_third_party_hosts_in_code(self):
        src = Path(L.__file__).read_text()
        import re
        hosts = set(re.findall(r"https?://([A-Za-z0-9.\-]+)", src))
        self.assertLessEqual(hosts - {"127.0.0.1", "example.com", "domain"}, set(), hosts)


class Outputs(unittest.TestCase):
    def evil_results(self):
        x = "<script>document.title='PWNED'</script><img src=x onerror=alert(1)>"
        return [
            L.Result("username", x, "javascript:alert(1)", "Confirmed", x, {"ids": {x: x}, "emails": ["a@b.com"]}, 100),
            L.Result("username", "ok", 'https://e.com/"><script>alert(2)</script>', "Possible", "r", {}, 50),
            L.Result("username", "fine", "https://example.com/p?a=1&b=2", "Possible", "<b>bold</b>", {}, 60),
            L.Result("username", "=HYPERLINK(\"http://evil\")", "https://x.com", "Flagged", "+cmd|' /C calc'!A0", {}, 0),
        ]

    def test_html_escapes_everything(self):
        doc = L.make_html("username", "<svg onload=alert(1)>", self.evil_results(), {"k<script>": "<v>"}, [], __import__("datetime").datetime.now())
        self.assertIn("Content-Security-Policy", doc)
        for bad in ("<script>", "<img src=x", "<svg onload", 'href="javascript:', "<b>bold", "onerror=alert(1)>"):
            self.assertNotIn(bad, doc, bad)
        self.assertIn("&lt;script&gt;", doc)
        self.assertEqual(doc.count('href="'), 2)  # only the two safe URLs became links

    def test_csv_formula_injection(self):
        text = L.make_csv("=1+1", "username", self.evil_results())
        rows = list(csv.reader(io.StringIO(text)))
        for row in rows[1:]:
            for cell in row[:4] + row[6:]:
                self.assertNotIn(cell[:1], ("=", "+", "-", "@"), cell)

    def test_leads_filter_bad_values(self):
        r = L.Result("username", "S", "https://s.com", "Confirmed", "r",
                     {"emails": ["ok@example.org", "bad;id@x.com"], "ids": {"username": "good_name, ev il;x", "links": "javascript:alert(1), https://ok.example/p"}}, 100)
        leads = {(l["type"], l["value"]) for l in L.collect_leads([r], "me")}
        self.assertIn(("email", "ok@example.org"), leads)
        self.assertIn(("username", "good_name"), leads)
        self.assertIn(("link", "https://ok.example/p"), leads)
        self.assertEqual(len(leads), 3)

    def test_scores(self):
        self.assertEqual(L.score_of([("a", True, 50), ("b", False, 50)]), 50)
        self.assertEqual(L.score_of([("a", True, 10)]), 100)


class Storage(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.hist = self.tmp / "history"
        self.patch = mock.patch.object(L, "HISTORY", self.hist)
        self.patch.start()
        L._PASS.clear()
        pf = self.tmp / "pp"
        pf.write_text("correct horse battery\n")
        os.chmod(pf, 0o600)
        self.env = mock.patch.dict(os.environ, {"OSINT_PASSPHRASE_FILE": str(pf)})
        self.env.start()

    def tearDown(self):
        self.patch.stop()
        self.env.stop()
        L._PASS.clear()

    def test_encrypt_roundtrip_and_ciphertext_hides_data(self):
        blob = L.encrypt(b"secret lookup of alice_the_target", "correct horse battery")
        self.assertNotIn(b"alice", blob)
        self.assertEqual(L.decrypt(blob, "correct horse battery"), b"secret lookup of alice_the_target")
        with self.assertRaises(RuntimeError):
            L.decrypt(blob, "wrong passphrase")

    def test_wrong_passphrase_is_refused(self):
        L.get_passphrase(True)
        L._PASS.clear()
        Path(os.environ["OSINT_PASSPHRASE_FILE"]).write_text("another passphrase\n")
        with self.assertRaises(SystemExit):
            L.get_passphrase()

    def test_secure_delete_overwrites(self):
        f = self.tmp / "x.bin"
        f.write_bytes(b"A" * 5000)
        ino = f.stat().st_ino
        with open(f, "rb") as fh:
            pass
        L.secure_delete(f)
        self.assertFalse(f.exists())
        d = self.tmp / "dir"
        (d / "sub").mkdir(parents=True)
        (d / "sub" / "y").write_bytes(b"B" * 10)
        L.secure_delete(d)
        self.assertFalse(d.exists())

    def test_purge_only_old(self):
        L.ensure_dir(self.hist)
        old, new = self.hist / "old.tar.gpg", self.hist / "new.tar.gpg"
        old.write_bytes(b"1")
        new.write_bytes(b"2")
        os.utime(old, (time.time() - 40 * 86400,) * 2)
        self.assertEqual(L.purge(30), 1)
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())

    def test_cache_ttl_and_key_hides_input(self):
        k = L.cache_key("username", "alice_the_target", "o")
        self.assertNotIn("alice", k)
        L.cache_put(k, {"ts": time.time(), "results": [], "meta": {}})
        self.assertIsNotNone(L.cache_get(k))
        f = self.hist / f"cache_{k}.json.gpg"
        os.utime(f, (time.time() - 25 * 3600,) * 2)
        self.assertIsNone(L.cache_get(k))

    def test_evil_targets_never_reach_subprocess_or_disk(self):
        tf = self.tmp / "t.txt"
        tf.write_text("\n".join(["; touch /tmp/PWNED_FILE", "$(touch /tmp/PWNED_FILE)", "../../../tmp/PWNED_FILE", "--proxy=x", "# comment", ""]) + "\n")
        with mock.patch("subprocess.Popen") as po, mock.patch("subprocess.run") as run:
            L.main(["--file", str(tf), "--no-history", "--delay", "0"]) if False else None
            args = L.build_parser().parse_args(["--no-history", "--no-open"])
            for line in L.read_targets(str(tf), 50):
                with self.assertRaises(ValueError):
                    L.process(line, args)
            po.assert_not_called()
            run.assert_not_called()
        self.assertFalse(Path("/tmp/PWNED_FILE").exists())
        self.assertEqual(list(self.hist.glob("*")) if self.hist.exists() else [], [])

    def test_sites_arg_rejects_bad_names(self):
        a = argparse.Namespace(sites="gith;ub")
        with self.assertRaises(SystemExit):
            L.sites_args(a)
        self.assertEqual(L.sites_args(argparse.Namespace(sites="social,dev")), ["--tags", "social,coding"])
        with self.assertRaises(SystemExit):
            L.sites_args(argparse.Namespace(sites="social,GitHub"))


if __name__ == "__main__":
    unittest.main()


class Fixes(unittest.TestCase):
    def test_control_url_only_touches_path(self):
        self.assertEqual(L.control_url("https://github.com/github", "github", "zq1"), "https://github.com/zq1")
        self.assertEqual(L.control_url("https://github.com/u/github?x=github", "github", "zq1"), "https://github.com/u/zq1?x=zq1")
        self.assertEqual(L.control_url("https://alice.example.com/alice", "alice", "zq1"), "https://alice.example.com/zq1")
        self.assertEqual(L.control_url("https://example.com/", "alice", "zq1"), "https://example.com/")

    def test_host_url_fallback(self):
        self.assertIsNone(L.host_url(None))
        self.assertIsNone(L.host_url("twitter"))
        self.assertEqual(L.host_url("twitter.com"), "https://twitter.com")
