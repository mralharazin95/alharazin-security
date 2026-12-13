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


class CodexRound2Repair(unittest.TestCase):
    """MR2: digest reads, committed ignored files, branch/tag ambiguity, ledger symlink."""
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        git(self.d, "init", "-q"); open(os.path.join(self.d, ".gitignore"), "w").write("*.log\n")
        open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")
        self.base = git(self.d, "rev-parse", "HEAD")

    def test_digest_binds_a_dangling_symlink_and_a_quoted_name_without_failing(self):
        os.symlink("/nonexistent/target", os.path.join(self.d, "link"))
        open(os.path.join(self.d, "café \"q\".py"), "w").write("x = 1\n")
        one = R.patch_digest(self.d)
        os.remove(os.path.join(self.d, "link")); os.symlink("/other", os.path.join(self.d, "link"))
        self.assertNotEqual(one, R.patch_digest(self.d))

    def test_a_committed_file_matching_an_ignore_rule_is_reported(self):
        git(self.d, "checkout", "-q", "-b", "fix")
        open(os.path.join(self.d, "evil.log"), "w").write("payload\n"); git(self.d, "add", "-f", "evil.log"); git(self.d, "commit", "-qm", "x")
        self.assertEqual(R.ignored_additions(self.d, self.base, git(self.d, "rev-parse", "HEAD")), ["evil.log"])

    def test_branch_is_resolved_as_a_branch_not_a_same_named_tag(self):
        git(self.d, "checkout", "-q", "-b", "fix"); open(os.path.join(self.d, "a.py"), "w").write("a = 2\n"); git(self.d, "commit", "-qam", "fix")
        tip = git(self.d, "rev-parse", "HEAD")
        led = os.path.join(self.d, "ledger.jsonl")
        last = ledger(led, [{"event": "fix_check_start", "base": self.base, "tip": tip, "branch": "fix"},
                            {"event": "fix_check", "verdict": "accepted", "diff_sha256": "x", "diff_digest_version": 2}])
        git(self.d, "tag", "fix", tip)                                   # tag keeps the verified commit
        open(os.path.join(self.d, "a.py"), "w").write("a = 3\n"); git(self.d, "commit", "-qam", "moved")   # branch moves on
        rep = os.path.join(self.d, "r.json")
        json.dump({"mode": "fix-check", "hash": last, "accepted": True, "base": self.base, "tip": tip, "branch": "fix", "ledger": led}, open(rep, "w"))
        chk = {c["check"]: c["ok"] for c in V.verify(self.d, rep)["checks"]}
        self.assertFalse(chk["branch still points at the verified commit"])

    def test_symlinked_ledger_is_refused(self):
        real = os.path.join(self.d, "real.jsonl"); ledger(real, [{"event": "fix_check", "verdict": "accepted"}])
        os.symlink(real, os.path.join(self.d, "ledger.jsonl"))
        rep = os.path.join(self.d, "r.json"); json.dump({"mode": "fix-check", "ledger": os.path.join(self.d, "ledger.jsonl")}, open(rep, "w"))
        self.assertFalse(V.verify(self.d, rep)["ok"])
        self.assertIn("ledger is not a symlink", [c["check"] for c in V.verify(self.d, rep)["checks"]])


class CodexRound3Repair(unittest.TestCase):
    """MR3: round verification of ignored additions, typed digest, -z scope gates, SHA as --branch."""
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        git(self.d, "init", "-q"); open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")

    def test_digest_separates_exec_bit_and_file_vs_symlink(self):
        p = os.path.join(self.d, "n.sh"); open(p, "w").write("x\n")
        plain = R.patch_digest(self.d); os.chmod(p, 0o755)
        self.assertNotEqual(plain, R.patch_digest(self.d))
        os.remove(p); open(p, "wb").write(b"symlink\0target"); fake = R.patch_digest(self.d)
        os.remove(p); os.symlink("target", p)
        self.assertNotEqual(fake, R.patch_digest(self.d))

    def test_numstat_handles_names_git_would_quote(self):
        name = 'we"ird\tname.py'
        open(os.path.join(self.d, name), "w").write("x = 1\n")
        self.assertIn(name, R._numstat(self.d))

    def test_scope_gate_does_not_read_through_an_added_symlink(self):
        outside = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, outside, True)
        open(os.path.join(outside, "s.py"), "w").write("# nosec\n")
        os.symlink(os.path.join(outside, "s.py"), os.path.join(self.d, "l.py"))
        self.assertEqual(R._numstat(self.d)["l.py"], (0, 0))


class CodexRound4(unittest.TestCase):
    """MR4: versioned digest compatibility, CR-exact names, quoted headers in removed-check detection."""
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        git(self.d, "init", "-q"); open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")

    def test_v2_ledgers_keep_their_encoding(self):
        open(os.path.join(self.d, "n.py"), "w").write("x = 1\n")
        h = hashlib.sha256(); h.update(b""); h.update(b"\0added\0n.py\0" + hashlib.sha256(b"x = 1\n").hexdigest().encode())
        self.assertEqual(R.patch_digest(self.d, version=2), h.hexdigest())
        self.assertNotEqual(R.patch_digest(self.d, version=3), h.hexdigest())

    def test_carriage_return_in_a_name_is_kept_exactly(self):
        open(os.path.join(self.d, "x\r.py"), "w").write("y = 1\n")
        self.assertIn("x\r.py", R._numstat(self.d))

    def test_removed_check_in_a_quoted_file_name_is_detected(self):
        p = os.path.join(self.d, 'we"ird.py'); open(p, "w").write("def f(u):\n    assert u.is_admin\n    return 1\n")
        git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "w")
        open(p, "w").write("def f(u):\n    return 1\n")
        diff = subprocess.run(["git", "diff", "HEAD"], cwd=self.d, capture_output=True, text=True).stdout
        self.assertTrue(R._removed_checks(diff), diff)


class CodexRound5(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        git(self.d, "init", "-q"); open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")
        self.base = git(self.d, "rev-parse", "HEAD")

    def test_submodule_pointer_change_is_reported(self):
        git(self.d, "update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",vendor/lib"); git(self.d, "commit", "-qm", "sub")
        self.assertEqual(R.gitlink_changes(self.d, self.base, git(self.d, "rev-parse", "HEAD")), ["vendor/lib"])

    def test_missing_branch_does_not_fall_back_to_another_ref(self):
        git(self.d, "tag", "fixbranch", self.base)                       # only a tag of that name exists
        led = os.path.join(self.d, "ledger.jsonl")
        last = ledger(led, [{"event": "fix_check_start", "base": self.base, "tip": self.base, "branch": "fixbranch"},
                            {"event": "fix_check", "verdict": "accepted", "diff_sha256": "x", "diff_digest_version": 3}])
        rep = os.path.join(self.d, "r.json")
        json.dump({"mode": "fix-check", "hash": last, "accepted": True, "base": self.base, "tip": self.base, "branch": "fixbranch", "ledger": led}, open(rep, "w"))
        chk = {c["check"]: c["ok"] for c in V.verify(self.d, rep)["checks"]}
        self.assertFalse(chk["branch still points at the verified commit"])


class CodexRound6(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        git(self.d, "init", "-q"); open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")
        self.base = git(self.d, "rev-parse", "HEAD")

    def test_repository_config_cannot_hide_a_submodule_pointer_change(self):
        git(self.d, "update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",vendor/lib"); git(self.d, "commit", "-qm", "sub")
        one = git(self.d, "rev-parse", "HEAD")
        git(self.d, "config", "diff.ignoreSubmodules", "all")
        git(self.d, "update-index", "--cacheinfo", "160000," + "2" * 40 + ",vendor/lib"); git(self.d, "commit", "-qm", "moved pointer")
        R.no_repo_hooks()
        self.assertEqual(R.gitlink_changes(self.d, one, git(self.d, "rev-parse", "HEAD")), ["vendor/lib"])

    def test_replacement_refs_are_ignored(self):
        open(os.path.join(self.d, "a.py"), "w").write("a = 2\n"); git(self.d, "commit", "-qam", "good")
        good = git(self.d, "rev-parse", "HEAD")
        open(os.path.join(self.d, "a.py"), "w").write("a = 666\n"); git(self.d, "commit", "-qam", "evil")
        evil = git(self.d, "rev-parse", "HEAD")
        git(self.d, "replace", evil, good)                       # locally, evil now looks like good
        R.no_repo_hooks()
        shown = subprocess.run(["git", "show", evil + ":a.py"], cwd=self.d, capture_output=True, text=True).stdout
        self.assertEqual(shown, "a = 666\n")


class CodexRound7(unittest.TestCase):
    def test_repository_diff_external_is_never_run(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        git(d, "init", "-q"); open(os.path.join(d, "a.py"), "w").write("a = 1\n"); git(d, "add", "-A"); git(d, "commit", "-qm", "base")
        marker = os.path.join(d, "ran"); script = os.path.join(d, "ext.sh")
        open(script, "w").write(f"#!/bin/sh\ntouch {marker}\n"); os.chmod(script, 0o755)
        git(d, "config", "diff.external", script)
        open(os.path.join(d, "a.py"), "w").write("a = 2\n")
        out = R.git(["diff", "HEAD"], d)
        self.assertFalse(os.path.exists(marker), "diff.external ran")
        self.assertIn("+a = 2", out)
        self.assertEqual(R.safe_git_args(["-c", "x=y", "diff", "HEAD"])[:5], ["-c", "x=y", "diff", "--no-ext-diff", "--no-textconv"])
