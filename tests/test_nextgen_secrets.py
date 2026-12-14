"""Secret detection with context. Every credential below is SYNTHETIC and assembled at run time (so this file itself holds no
secret-shaped literal); nothing is ever sent anywhere; values are never stored, only a redacted preview and a hash."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from alharazin_security import secretscan as S

AWS = "AKIA" + "QX7RZ2M4KD9WTBNP"                 # synthetic
GH = "ghp" + "_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5"   # synthetic, 36 after the prefix
STRIPE_TEST = "sk" + "_test_" + "51Habcdefghijklmnop"


class Formats(unittest.TestCase):
    def test_structured_formats_and_redaction(self):
        recs = S.scan_text("app/config.py", f'AWS_KEY = "{AWS}"\ntoken = "{GH}"\n')
        self.assertEqual(sorted(r["format"] for r in recs), ["aws-access-key-id", "github-token"])
        blob = json.dumps(recs)
        self.assertNotIn(AWS, blob)
        self.assertNotIn(GH, blob)
        aws = next(r for r in recs if r["format"] == "aws-access-key-id")
        self.assertEqual((aws["value"]["preview"], aws["value"]["length"], aws["confidence"]), ("AKIA…", 20, "high"))

    def test_near_misses_are_not_reported(self):
        self.assertEqual(S.scan_text("a.py", 'x = "AKIA' + 'short"\ny = "ghp' + '_tooShort"\n'), [])

    def test_private_key_header(self):
        recs = S.scan_text("deploy/id", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n")
        self.assertEqual(recs[0]["format"], "private-key")


class Context(unittest.TestCase):
    def test_placeholder_env_test_path_and_test_mode_lower_confidence(self):
        self.assertEqual(S.scan_text("a.py", 'password = "changeme123"\n')[0]["confidence"], "low")
        self.assertEqual(S.scan_text("a.py", f'k = "{STRIPE_TEST}"\n')[0]["confidence"], "low")
        r = S.scan_text("tests/fixtures/conf.py", f'k = "{AWS}"\n')[0]
        self.assertEqual(r["confidence"], "medium")                       # lowered, never dropped
        self.assertTrue(r["signals"]["test_or_example_path"])
        self.assertEqual(S.scan_text("a.py", 'password = "aaaaaaaaaa"\n')[0]["confidence"], "low")   # low entropy generic

    def test_prefixed_credential_names_are_matched(self):
        fake = "s3cr3t" + "Val-9kq"          # synthetic test value, assembled at runtime so repository scanners do not report test data
        r = S.scan_text("a.py", 'DB_PASSWORD = "changeme123"\nAPP_SECRET = "' + fake + '"\n')
        self.assertEqual([x["line"] for x in r], [1, 2])          # found in the acceptance run as a recall gap (DB_PASSWORD missed)
        self.assertEqual(r[0]["confidence"], "low")              # placeholder value

    def test_gitleaks_record_enrichment_by_path(self):
        self.assertEqual(S.enrich({"file": "examples/demo.env"})["secret_confidence"], "medium")
        self.assertEqual(S.enrich({"file": "src/app.py"})["secret_confidence"], "high")


class TreeAndHistory(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_tree_dedupes_same_value_in_one_file(self):
        with open(os.path.join(self.d, "c.py"), "w") as fh:
            fh.write(f'a = "{AWS}"\nb = "{AWS}"\n')
        recs = S.scan_tree(self.d)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["also_at"][0]["line"], 2)

    def test_history_finds_a_removed_secret_only_when_asked(self):
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=self.d, check=True, capture_output=True)
        g("init", "-q")
        with open(os.path.join(self.d, "c.py"), "w") as fh:
            fh.write(f'key = "{AWS}"\n')
        g("add", "-A"); g("commit", "-qm", "add")
        with open(os.path.join(self.d, "c.py"), "w") as fh:
            fh.write("key = None\n")
        g("commit", "-qam", "remove")
        self.assertEqual(S.scan_tree(self.d), [])
        hist = S.scan_history(self.d, 5)
        self.assertEqual([(r["format"], r["file"], r["line"]) for r in hist], [("aws-access-key-id", "c.py", 1)])
        self.assertTrue(hist[0]["origin"].startswith("history:"))
        with self.assertRaises(ValueError):
            S.scan_history(self.d, 0)


class Review(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=self.d, check=True, capture_output=True)
        self.g("init", "-q")

    def test_added_line_looking_like_a_diff_header_cannot_leak_a_value(self):
        with open(os.path.join(self.d, "c.py"), "w") as fh:
            fh.write(f'x = 1\n++ b/{AWS}\npassword = "{AWS}"\n')
        self.g("add", "-A"); self.g("commit", "-qm", "add")
        blob = json.dumps(S.scan_history(self.d, 3))
        self.assertNotIn(AWS, blob)

    def test_quoted_and_unusual_file_names_are_scanned(self):
        name = "dir with space/naïve\tname.py"
        os.makedirs(os.path.join(self.d, "dir with space"))
        with open(os.path.join(self.d, name), "w") as fh:
            fh.write(f'k = "{AWS}"\n')
        self.g("add", "-A"); self.g("commit", "-qm", "add")
        recs = S.scan_history(self.d, 3)
        self.assertEqual([(r["file"], r["format"]) for r in recs], [(name, "aws-access-key-id")])

    def test_secret_shaped_path_is_redacted(self):
        recs = S.scan_text(f"keys/{AWS}.txt", f'k = "{AWS}"\n')
        self.assertTrue(recs[0]["file"].startswith("<path redacted"))
        self.assertNotIn(AWS, json.dumps(recs))


if __name__ == "__main__":
    unittest.main()
