"""Independent review (maturity round): the patch digest binds added files (v2), and verify-repair binds the report's base/tip/branch to the
ledger's start record."""
import hashlib, json, os, shutil, subprocess, tempfile, unittest

from alharazin_security import repair as R, repairverify as V


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid"] + list(a), cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def ledger(path, entries):
    prev = "0" * 64
    with open(path, "w") as f:
        for e in entries:
            e = dict(e, prev_hash=prev); e["hash"] = hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest(); prev = e["hash"]
            f.write(json.dumps(e) + "\n")
    return prev


class Binding(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        git(self.d, "init", "-q"); open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")
        self.base = git(self.d, "rev-parse", "HEAD")

    def test_digest_v2_changes_when_only_an_added_file_differs(self):
        open(os.path.join(self.d, "new.py"), "w").write("x = 1\n")
        one = R.patch_digest(self.d)
        open(os.path.join(self.d, "new.py"), "w").write("x = 2  # different added content\n")
        self.assertNotEqual(one, R.patch_digest(self.d))
        os.remove(os.path.join(self.d, "new.py"))
        self.assertNotEqual(one, R.patch_digest(self.d))

    def test_report_commits_must_equal_the_ledger_start_record(self):
        git(self.d, "checkout", "-q", "-b", "fix"); open(os.path.join(self.d, "a.py"), "w").write("a = 2\n"); git(self.d, "commit", "-qam", "fix")
        tip = git(self.d, "rev-parse", "HEAD")
        led = os.path.join(self.d, "ledger.jsonl")
        last = ledger(led, [{"event": "fix_check_start", "base": self.base, "tip": "0" * 40, "branch": "other"},
                            {"event": "fix_check", "verdict": "accepted", "diff_sha256": "x"}])
        rep = os.path.join(self.d, "r.json")
        json.dump({"mode": "fix-check", "ledger": led, "hash": last, "accepted": True, "base": self.base, "tip": tip, "branch": "fix"}, open(rep, "w"))
        res = V.verify(self.d, rep)
        chk = {c["check"]: c["ok"] for c in res["checks"]}
        self.assertIn("report commits equal the ledger start record", chk); self.assertFalse(chk["report commits equal the ledger start record"])
        self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
