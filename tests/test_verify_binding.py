"""Independent review (maturity round): the patch digest binds added files (v2), and verify-repair binds the report's base/tip/branch to the
ledger's start record."""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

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


class ClosureRound8TrustedGit(unittest.TestCase):
    """Closure review (round 8): the repository's own git configuration, hooks, attributes-driven filters and the worktree's `.git`
    pointer must never run a host program or change what the gates and the digest see. Positive control first: the same repository
    DOES run the hook / filter / fsmonitor under plain git, so each test would fail if the trusted context were not used."""

    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t, True)
        self.d = os.path.join(self.t, "r"); os.mkdir(self.d)
        git(self.d, "init", "-q"); open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")
        self.mark = os.path.join(self.t, "RAN")

    def _evil_config(self):
        for ev in ("pre-commit", "post-commit", "post-checkout", "reference-transaction"):
            git(self.d, "config", "--add", "hook.evil.event", ev)
        git(self.d, "config", "hook.evil.command", f"touch {self.mark}")
        s = os.path.join(self.t, "prog.sh"); open(s, "w").write(f"#!/bin/sh\ntouch {self.mark}\ncat\n"); os.chmod(s, 0o755)
        git(self.d, "config", "core.fsmonitor", s)
        git(self.d, "config", "filter.evil.clean", s); git(self.d, "config", "filter.evil.smudge", s)
        git(self.d, "config", "commit.gpgSign", "true"); git(self.d, "config", "gpg.program", s)
        git(self.d, "config", "color.ui", "always"); git(self.d, "config", "color.diff", "always")

    def test_positive_control_plain_git_runs_repository_programs(self):
        self._evil_config()
        subprocess.run(["git", "status", "--porcelain"], cwd=self.d, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        self.assertTrue(os.path.exists(self.mark), "control: plain git should run the repository's fsmonitor/hook")

    def test_no_repository_program_runs_in_fix_style_operations(self):
        self._evil_config()
        wt = os.path.join(self.t, "wt")
        getattr(R, "trust_repo", lambda r: None)(self.d)
        R.git(["worktree", "add", "-q", "-b", "fixb", wt, "HEAD"], self.d)            # post-checkout, reference-transaction
        open(os.path.join(wt, ".gitattributes"), "w").write("* filter=evil\n")
        open(os.path.join(wt, "a.py"), "w").write("a = 2\n")
        R.git(["status", "--porcelain"], wt)                                         # fsmonitor
        R.git(["add", "-A"], wt)                                                     # clean filter
        R.git(["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "r1"], wt)   # hooks, gpg signing
        R.git(["checkout", "-q", "HEAD~1", "--", "a.py"], wt)                         # smudge filter
        R.git(["worktree", "remove", "--force", wt], self.d)
        self.assertFalse(os.path.exists(self.mark), "a repository-configured program ran on the host")

    def test_attributes_cannot_hide_content_from_gates_or_digest(self):
        open(os.path.join(self.d, ".gitattributes"), "w").write("a.py -diff\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "attr")
        open(os.path.join(self.d, "a.py"), "w").write("a = 'removed auth check'\n")
        self.assertIn("removed auth check", R.git(["diff", "--text", "HEAD"], self.d))
        d1 = R.patch_digest(self.d)
        open(os.path.join(self.d, "a.py"), "w").write("a = 'something else'\n")
        self.assertNotEqual(d1, R.patch_digest(self.d), "two different patches share one digest")
        self.assertEqual(R._numstat(self.d)["a.py"], (1, 1))

    def test_rewritten_worktree_dotgit_is_not_followed(self):
        wt = os.path.join(self.t, "wt"); getattr(R, "trust_repo", lambda r: None)(self.d)
        R.git(["worktree", "add", "-q", "--detach", wt, "HEAD"], self.d)
        evil = os.path.join(self.t, "evilgit"); subprocess.run(["git", "init", "-q", "--bare", evil], capture_output=True)
        subprocess.run(["git", "--git-dir", evil, "config", "core.fsmonitor", f"touch {self.mark}; false"], capture_output=True)
        open(os.path.join(wt, ".git"), "w").write(f"gitdir: {evil}\n")              # the agent points the worktree elsewhere
        head = R.git(["rev-parse", "HEAD"], wt).strip()
        R.git(["status", "--porcelain"], wt)
        self.assertEqual(head, R.git(["rev-parse", "HEAD"], self.d).strip())
        self.assertFalse(os.path.exists(self.mark))

    def test_ambient_git_environment_is_not_inherited(self):
        s = os.path.join(self.t, "ext.sh"); open(s, "w").write(f"#!/bin/sh\ntouch {self.mark}\n"); os.chmod(s, 0o755)
        open(os.path.join(self.d, "a.py"), "w").write("a = 3\n")
        with mock.patch.dict(os.environ, {"GIT_EXTERNAL_DIFF": s, "GIT_DIR": os.path.join(self.t, "nowhere"),
                                          "GIT_CONFIG_PARAMETERS": "'diff.noprefix'='true'"}):
            out = R.git(["diff", "HEAD"], self.d)
        self.assertIn("a/a.py", out); self.assertIn("+a = 3", out)
        self.assertFalse(os.path.exists(self.mark))

    def test_legacy_grafts_are_not_read(self):
        git(self.d, "commit", "--allow-empty", "-qm", "second")
        real_parent = git(self.d, "rev-parse", "HEAD~1"); head = git(self.d, "rev-parse", "HEAD")
        os.makedirs(os.path.join(self.d, ".git", "info"), exist_ok=True)
        open(os.path.join(self.d, ".git", "info", "grafts"), "w").write(f"{head}\n")    # graft: HEAD has no parent
        parents = R.git(["rev-list", "--parents", "-n", "1", "HEAD"], self.d).split()[1:]
        self.assertEqual(parents, [real_parent])


class ClosureRound9(unittest.TestCase):
    """Closure review round 9: one positive control per mechanism; attribute conversions cannot change what is judged; checkout identity."""

    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t, True)
        self.d = os.path.join(self.t, "r"); os.mkdir(self.d)
        git(self.d, "init", "-q"); open(os.path.join(self.d, "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")
        self.mark = os.path.join(self.t, "RAN")
        self.prog = os.path.join(self.t, "prog.sh"); open(self.prog, "w").write(f"#!/bin/sh\ntouch {self.mark}\ncat\n"); os.chmod(self.prog, 0o755)

    def plain(self, *a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=self.d, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)

    def check(self, setup, plain_args, trusted_args):
        setup()
        self.plain(*plain_args)
        self.assertTrue(os.path.exists(self.mark), "positive control: plain git should run the program")
        os.remove(self.mark); git(self.d, "reset", "-q", "--hard")
        setup()
        R.git(trusted_args, self.d)                                   # must also succeed
        self.assertFalse(os.path.exists(self.mark), "the trusted context ran a repository-configured program")

    @unittest.skipUnless(tuple(int(x) for x in re.findall(r"\d+", subprocess.run(["git", "--version"], capture_output=True, text=True).stdout)[:2]) >= (2, 54),
                         "config-defined hooks exist from git 2.54")
    def test_config_hook_on_commit(self):
        def s():
            git(self.d, "config", "--replace-all", "hook.e.event", "pre-commit"); git(self.d, "config", "hook.e.command", f"touch {self.mark}")
        self.check(s, ["commit", "-q", "--allow-empty", "-m", "c"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "c"])

    def test_clean_filter_on_add(self):
        def s():
            open(os.path.join(self.d, ".gitattributes"), "w").write("*.py filter=e\n"); git(self.d, "config", "filter.e.clean", self.prog)
            open(os.path.join(self.d, "a.py"), "w").write("a = 2\n")
        self.check(s, ["add", "-A"], ["add", "-A"])

    def test_signing_program_on_commit(self):
        def s():
            git(self.d, "config", "commit.gpgSign", "true"); git(self.d, "config", "gpg.program", self.prog)
        self.check(s, ["commit", "-q", "--allow-empty", "-m", "c"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "c"])

    def test_ident_conversion_cannot_hide_a_change(self):
        open(os.path.join(self.d, ".gitattributes"), "w").write("*.py ident\n")
        open(os.path.join(self.d, "a.py"), "w").write('CMD = "$Id$"\n'); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "ident")
        clean = R.patch_digest(self.d)
        open(os.path.join(self.d, "a.py"), "w").write('CMD = "$Id: rm -rf / $"\n')        # collapsed to $Id$ by the ident conversion
        self.assertIn("rm -rf", R.git(["diff", "--text", "HEAD"], self.d))
        self.assertNotEqual(clean, R.patch_digest(self.d))

    def test_user_repository_may_be_a_linked_worktree(self):
        wt = os.path.join(self.t, "linked"); git(self.d, "worktree", "add", "-q", "--detach", wt, "HEAD")
        code = ("import sys; from alharazin_security import repair as R; R.trust_repo(sys.argv[1]); "
                "print(R.git(['rev-parse', 'HEAD'], sys.argv[1]).strip())")
        r = subprocess.run([sys.executable, "-c", code, wt], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertEqual(r.returncode, 0, r.stderr); self.assertEqual(r.stdout.strip(), git(self.d, "rev-parse", "HEAD"))

    def test_two_records_claiming_one_checkout_are_refused(self):
        wt = os.path.join(self.t, "wt"); getattr(R, "trust_repo", lambda r: None)(self.d)
        R.git(["worktree", "add", "-q", "--detach", wt, "HEAD"], self.d)
        recs = os.path.join(self.d, ".git", "worktrees"); src = os.path.join(recs, os.listdir(recs)[0])
        shutil.copytree(src, os.path.join(recs, "decoy"))
        with self.assertRaises(RuntimeError):
            R.git(["rev-parse", "HEAD"], wt)


class ClosureRound10(unittest.TestCase):
    """Closure review round 10: no read through a symlinked ancestor; git's executable rule; linked user checkouts in fresh processes."""

    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t, True)
        self.d = os.path.join(self.t, "r"); os.makedirs(os.path.join(self.d, "pkg"))
        git(self.d, "init", "-q"); open(os.path.join(self.d, "pkg", "a.py"), "w").write("a = 1\n"); git(self.d, "add", "-A"); git(self.d, "commit", "-qm", "base")

    def test_no_read_through_a_symlinked_directory(self):
        outside = os.path.join(self.t, "outside"); os.mkdir(outside); open(os.path.join(outside, "a.py"), "w").write("SECRET\n")
        shutil.rmtree(os.path.join(self.d, "pkg")); os.symlink(outside, os.path.join(self.d, "pkg"))
        self.assertNotIn(hashlib.sha256(b"SECRET\n").hexdigest().encode(), R._content_entry(self.d, "pkg/a.py"))

    def test_executable_bit_follows_git(self):
        os.chmod(os.path.join(self.d, "pkg", "a.py"), 0o655)                       # group/other x only: git records 100644
        self.assertTrue(R._content_entry(self.d, "pkg/a.py").startswith(b"100644 "))

    def test_linked_user_checkout_in_a_fresh_process(self):
        wt = os.path.join(self.t, "linked"); git(self.d, "worktree", "add", "-q", "--detach", wt, "HEAD")
        rep = os.path.join(self.t, "r.json"); json.dump({"mode": "fix-check", "ledger": os.path.join(self.t, "ledger.jsonl")}, open(rep, "w"))
        open(os.path.join(self.t, "ledger.jsonl"), "w").write("")
        code = ("import sys; from alharazin_security import repairverify as V, fixplan as F; V.verify(sys.argv[1], sys.argv[2]); "
                "print(V._git(sys.argv[1], 'rev-parse', 'HEAD').strip(), F._git(sys.argv[1], 'rev-parse', 'HEAD').strip())")
        r = subprocess.run([sys.executable, "-c", code, wt, rep], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertEqual(r.returncode, 0, r.stderr)
        h = git(self.d, "rev-parse", "HEAD"); self.assertEqual(r.stdout.split(), [h, h])

    def test_sarif_keeps_kind_and_tolerates_malformed_evidence(self):
        from alharazin_security.sarif_export import to_sarif
        doc = {"schema": "sdi-findings/1", "run": {}, "tools": [], "coverage_gaps": [], "metrics": {},
               "findings": [{"id": "a", "tool": "sdi-drift-audit", "category": "manual", "rule_id": "r", "cwe": "CWE-307", "file": "a.py", "line": 1,
                             "message": "m", "verdict": "needs_validation", "severity": "LOW", "evidence": {"kind": "hardening"}},
                            {"id": "b", "tool": "sdi-drift-audit", "category": "manual", "rule_id": "r", "cwe": "CWE-89", "file": "a.py", "line": 2,
                             "message": "m", "verdict": "needs_validation", "severity": "HIGH", "evidence": "not a dict"}]}
        res = [x for run in to_sarif(doc)["runs"] for x in run["results"]]
        self.assertEqual(sorted(x["properties"]["kind"] for x in res), ["hardening", "vulnerability"])


class ClosureRound11(unittest.TestCase):
    def test_user_level_ignore_file_cannot_hide_an_addition(self):
        t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, t, True)
        d = os.path.join(t, "r"); os.mkdir(d); home = os.path.join(t, "home"); os.makedirs(os.path.join(home, ".config", "git"))
        open(os.path.join(home, ".config", "git", "ignore"), "w").write("*.py\n")            # git's default user-level ignore file
        git(d, "init", "-q"); open(os.path.join(d, "a.txt"), "w").write("a\n"); git(d, "add", "-A"); git(d, "commit", "-qm", "base")
        open(os.path.join(d, "evil.py"), "w").write("import os\n")
        with mock.patch.dict(os.environ, {"HOME": home}):
            self.assertIn("evil.py", R._untracked(d))
