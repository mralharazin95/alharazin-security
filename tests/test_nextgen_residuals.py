"""Next-generation cycle, security residuals of the repair path (owner directive 2026-12-13):
MR10-1 single writer enforced (agent process group; digest from immutable objects), MR10-2 / MR9-8 index flags, ignored files the agent
changes, MR13-1 exception rollback. Positive controls first: the good agent is still accepted."""
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security import _io
from alharazin_security import repair as RP
from alharazin_security.cli import main
from tests import test_fix as _tf   # module reference only: its TestCase classes are not re-collected here
AGENTS = _tf.AGENTS

GOOD = AGENTS["good"]
NEW = {
    # the patch is correct, but a background child keeps running (it could rewrite files while tests grade the patch)
    "leftover": GOOD + "; import subprocess; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
    # assume-unchanged on a file the agent also edits: git diff / add -A would not see that edit, the tests would
    "flags": GOOD + "; import subprocess; open(sys.argv[1]+'/tests/check.py','a').write('#x\\n'); "
                    "subprocess.run(['git','update-index','--assume-unchanged','tests/check.py'],cwd=sys.argv[1])",
    # an ignored file the tests import, never digested or committed
    "ignored": GOOD + "; open(sys.argv[1]+'/.gitignore','a').write(''); "
                      "open(sys.argv[1]+'/sitecustom_hidden.pyc','w').write('x')",
}


class Residuals(unittest.TestCase):
    setUp = _tf.FixTests.setUp
    run_fix = _tf.FixTests.run_fix
    branch_has_commit = _tf.FixTests.branch_has_commit

    def agent(self, name):
        p = os.path.join(self.t, f"agent_{name}.py")
        _io.owrite("import sys, os\n" + (NEW.get(name) or AGENTS[name]) + "\n", p, "w")
        return p

    def ledger(self):
        return [json.loads(l) for l in _io.olines(os.path.join(self.out, "ledger.jsonl")) if l.strip()]

    def test_positive_control_good_agent_still_accepted(self):
        rc, res = self.run_fix("good", extra=("--no-clean-verify",))
        self.assertEqual(res["accepted_rounds"], 1, res["rounds"])

    def test_agent_leaving_processes_is_rejected_and_killed(self):
        rc, res = self.run_fix("leftover", extra=("--no-clean-verify",))
        self.assertEqual(res["accepted_rounds"], 0)
        self.assertTrue(any("code 125" in f for f in res["rounds"][0]["gate_failures"]), res["rounds"][0]["gate_failures"])
        self.assertFalse(self.branch_has_commit(res))

    def test_index_flags_hiding_an_edit_are_rejected(self):
        rc, res = self.run_fix("flags", extra=("--no-clean-verify",))
        self.assertEqual(res["accepted_rounds"], 0)
        self.assertTrue(any("index flags hide" in f for f in res["rounds"][0]["gate_failures"]), res["rounds"][0]["gate_failures"])

    def test_agent_created_ignored_file_is_rejected(self):
        _io.owrite("*.pyc\n", os.path.join(self.repo, ".gitignore"), "w")
        subprocess.run(["git", "add", ".gitignore"], cwd=self.repo, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "ignore"], cwd=self.repo, check=True)
        rc, res = self.run_fix("ignored", extra=("--no-clean-verify",))
        self.assertEqual(res["accepted_rounds"], 0)
        self.assertTrue(any("ignored file" in f for f in res["rounds"][0]["gate_failures"]), res["rounds"][0]["gate_failures"])

    def test_tree_digest_mismatch_is_rejected(self):
        with mock.patch.object(RP, "tree_digest", return_value="raced"):
            rc, res = self.run_fix("good", extra=("--no-clean-verify",))
        self.assertEqual(res["accepted_rounds"], 0)
        self.assertTrue(any("staged snapshot does not hold the graded bytes" in f for f in res["rounds"][0]["gate_failures"]))

    def test_exception_in_a_round_rolls_back_and_is_ledgered(self):
        real, calls = RP.scan, []

        def boom(cmd, wt, out, *a, **k):
            calls.append(out)
            if os.path.basename(out) == "r1.sarif":
                raise OSError("disk vanished")
            return real(cmd, wt, out, *a, **k)
        with mock.patch.object(RP, "scan", side_effect=boom):
            with self.assertRaises(OSError):
                RP.fix(RP.FixConfig(repo=self.repo, scan_cmd=f"{sys.executable} {self.scanner} {{src}} {{out}}",
                                    test_cmd=f"{sys.executable} tests/check.py", agent_cmd=f"{sys.executable} {self.agent('good')} {{src}}",
                                    max_rounds=1, sandbox="off", out_dir=self.out, clean_verify=False))
        led = self.ledger()
        ab = [e for e in led if e.get("event") == "round_aborted"]
        self.assertEqual(len(ab), 1, led)
        self.assertIn("disk vanished", ab[0]["error"])
        self.assertTrue(ab[0]["rollback"].startswith("reset "), ab[0])
        self.assertFalse([e for e in led if e.get("event") == "round"])
        br = next(e["branch"] for e in led if e.get("event") == "fix_start")
        r = subprocess.run(["git", "log", "--oneline", f"main..{br}"], cwd=self.repo, capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "", "no commit may survive an aborted round")


class Rollback(unittest.TestCase):
    def test_rollback_never_moves_another_branch(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        g = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True, text=True).stdout.strip()
        g("init", "-q", "-b", "main")
        _io.owrite("a\n", os.path.join(d, "f"), "w")
        g("add", "."); g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "1")
        base = g("rev-parse", "HEAD")
        g("switch", "-q", "-c", "repair")
        _io.owrite("b\n", os.path.join(d, "f"), "w")
        g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "2")
        g("switch", "-q", "-c", "other")                          # the agent moved the worktree to another branch
        _io.owrite("c\n", os.path.join(d, "f"), "w")
        g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "3")
        other = g("rev-parse", "HEAD")
        RP.trust_repo(d)
        msg = RP._rollback_round(d, "repair", base)
        self.assertIn("worktree untouched", msg)
        self.assertEqual(g("rev-parse", "other"), other)            # never moved
        self.assertEqual(g("rev-parse", "repair"), base)            # our branch moved back

    def test_undo_ignored_never_follows_a_restored_symlink(self):
        import tempfile
        d = tempfile.mkdtemp(); outside = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True); self.addCleanup(__import__("shutil").rmtree, outside, True)
        g = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True, text=True).stdout
        g("init", "-q", "-b", "main")
        _io.owrite("*.cache\n", os.path.join(d, ".gitignore"), "w")
        os.symlink(outside, os.path.join(d, "lnk"))               # a TRACKED symlink to a directory outside the worktree
        g("add", "."); g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i")
        victim = os.path.join(outside, "x.cache")
        _io.owrite("keep\n", victim, "w")
        RP.trust_repo(d)
        RP._undo_ignored(d, {}, ["lnk/x.cache"])                  # a stale name from before the reset, now behind the symlink
        self.assertTrue(os.path.exists(victim), "deleted a file outside the worktree")

    def test_rollback_refuses_a_symbolic_repair_ref(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        g = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True, text=True).stdout.strip()
        g("init", "-q", "-b", "main")
        _io.owrite("a\n", os.path.join(d, "f"), "w")
        g("add", "."); g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "1")
        base = g("rev-parse", "HEAD")
        _io.owrite("b\n", os.path.join(d, "f"), "w"); g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "2")
        main_tip = g("rev-parse", "main")
        g("symbolic-ref", "refs/heads/repair", "refs/heads/main")
        g("checkout", "-q", "--detach")
        RP.trust_repo(d)
        msg = RP._rollback_round(d, "repair", base)
        self.assertIn("NOTHING moved", msg)
        self.assertEqual(g("rev-parse", "main"), main_tip)

    def test_empty_test_command_never_passes(self):
        self.assertEqual(RP.run_argv("   ", {}, "/tmp", 10, [])[0], 127)


class TreeDigest(unittest.TestCase):
    def test_tree_digest_equals_worktree_digest_for_the_same_bytes(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        for a in (["init", "-q", "-b", "main"], ):
            subprocess.run(["git", *a], cwd=d, check=True)
        _io.owrite("a\n", os.path.join(d, "x.py"), "w")
        _io.owrite("b\n", os.path.join(d, "gone.py"), "w")
        subprocess.run(["git", "add", "."], cwd=d, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i"], cwd=d, check=True)
        RP.trust_repo(d)
        _io.owrite("a2\n", os.path.join(d, "x.py"), "w")
        os.remove(os.path.join(d, "gone.py"))
        _io.owrite("new\n", os.path.join(d, "n.py"), "w")
        os.chmod(os.path.join(d, "n.py"), 0o755)
        os.symlink("x.py", os.path.join(d, "l.py"))
        wd = RP.content_digest(d)
        RP.git(["add", "-A"], d)
        tree = RP.git(["write-tree"], d).strip()
        self.assertEqual(RP.tree_digest(d, tree), wd)
        _io.owrite("a3\n", os.path.join(d, "x.py"), "w")            # worktree moves on; the object snapshot does not
        self.assertNotEqual(RP.content_digest(d), RP.tree_digest(d, tree))


if __name__ == "__main__":
    unittest.main()


class HostPath(unittest.TestCase):
    """MR9-1 rest (host-agent path), MR10-2 on the host path, MR9-3 strict operations, MR11-1 register-once."""

    def setUp(self):
        import tempfile
        self.t = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.t, True)
        self.repo = os.path.join(self.t, "repo")
        os.makedirs(self.repo)
        self.g("init", "-q", "-b", "main")
        _io.owrite(_tf.APP, os.path.join(self.repo, "app.py"), "w")
        self.scanner = os.path.join(self.t, "scanner.py")
        _io.owrite(_tf.SCANNER, self.scanner, "w")
        self.g("add", ".")
        self.g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i")

    def g(self, *a, cwd=None):
        return subprocess.run(["git", *a], cwd=cwd or self.repo, check=True, capture_output=True, text=True).stdout

    def plan(self):
        from alharazin_security import fixplan
        return fixplan.make_plan(self.repo, f"{sys.executable} {self.scanner} {{src}} {{out}}", f"{sys.executable} -c pass",
                                 out_dir=os.path.join(self.t, "out"), sandbox="off")

    def test_positive_control_plan_is_made(self):
        self.assertIn("base", self.plan()["plan"])

    def test_plan_refuses_a_submodule(self):
        sub = os.path.join(self.t, "sub")
        os.makedirs(sub)
        self.g("init", "-q", "-b", "main", cwd=sub)
        _io.owrite("y\n", os.path.join(sub, "f"), "w")
        self.g("add", ".", cwd=sub)
        self.g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "s", cwd=sub)
        sha = self.g("rev-parse", "HEAD", cwd=sub).strip()
        self.g("update-index", "--add", "--cacheinfo", f"160000,{sha},vendor/sub")
        self.g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "add gitlink")
        with self.assertRaises(RuntimeError) as cm:
            self.plan()
        self.assertIn("submodule", str(cm.exception))

    def test_plan_refuses_index_flags(self):
        self.g("update-index", "--assume-unchanged", "app.py")
        with self.assertRaises(RuntimeError) as cm:
            self.plan()
        self.assertIn("index flags", str(cm.exception))

    def test_fix_commit_refuses_index_flags_set_by_the_agent(self):
        from alharazin_security import fixplan
        res = self.plan()
        pp, psha = res["path"], res["sha256"]
        fixplan.fix_start(pp, psha)
        _io.owrite("x = 2\n", os.path.join(self.repo, "app.py"), "w")
        self.g("update-index", "--skip-worktree", "app.py")
        with self.assertRaises(RuntimeError) as cm:
            fixplan.fix_commit(pp, "m", psha)
        self.assertIn("index flags", str(cm.exception))

    def test_strict_operation_never_adopts_an_unnamed_repository(self):
        other = os.path.join(self.t, "agent-made")
        os.makedirs(other)
        self.g("init", "-q", cwd=other)

        @RP.strict_git
        def op():
            RP.trust_repo(self.repo)
            RP.run_git(["status"], self.repo)              # the named repository works
            return RP.run_git(["status"], other)           # an unnamed one does not
        with self.assertRaises(RuntimeError):
            op()

    def test_trust_is_registered_once(self):
        RP.trust_repo(self.repo)
        with mock.patch.object(RP, "_trust_repo", side_effect=AssertionError("re-registered")):
            self.assertEqual(RP.trust_repo(self.repo), os.path.realpath(self.repo))
