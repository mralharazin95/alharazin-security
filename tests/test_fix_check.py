"""`fix-check`: the gates of `fix` applied to a patch the HOST agent already made on its own branch (roadmap item 1,
SKILL_FIRST_ARCHITECTURE.md section 4). The user's repository must only be read: no commit, no branch created or moved."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security import _io  # noqa: E402
from alharazin_security.cli import main  # noqa: E402
from alharazin_security.repair import verify_ledger  # noqa: E402
from test_fix import APP, SCANNER, TEST  # noqa: E402

SEC = ("import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nif app.PASSWORD == 'hunter2':\n"
       "    print('SDI-EVIDENCE-OUTCOME {\"fingerprint\": \"t1\", \"outcome\": \"boundary_violated\"}')\n    sys.exit(1)\n")
GOOD = ("PASSWORD = 'hunter2'", "PASSWORD = os.environ.get('PW')")


def g(repo, *a):
    return subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


class FixCheck(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.t, True)
        self.repo = os.path.join(self.t, "repo")
        os.makedirs(os.path.join(self.repo, "tests"))
        _io.owrite(APP, os.path.join(self.repo, "app.py"), "w")
        _io.owrite(TEST, os.path.join(self.repo, "tests", "check.py"), "w")
        _io.owrite(SEC, os.path.join(self.repo, "tests", "sec.py"), "w")
        self.scanner = os.path.join(self.t, "scanner.py")
        _io.owrite(SCANNER, self.scanner, "w")
        for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "init"]):
            g(self.repo, *a)
        self.base = g(self.repo, "rev-parse", "HEAD")
        self.out = os.path.join(self.t, "out")

    def agent_branch(self, edits, name="agent"):
        """Simulate the host agent: commit edits on its own branch, then return to main (as a user would)."""
        g(self.repo, "switch", "-q", "-c", name)
        for path, (old, new) in edits.items():
            p = os.path.join(self.repo, path)
            s = _io.oread(p) if os.path.exists(p) else ""
            _io.owrite(s.replace(old, new) if old else new, p, "w")
        g(self.repo, "add", "-A")
        g(self.repo, "-c", "user.name=agent", "-c", "user.email=a@a", "commit", "-qm", "agent patch")
        tip = g(self.repo, "rev-parse", "HEAD")
        g(self.repo, "switch", "-q", "main")
        return tip

    def run_check(self, branch="agent", *extra, sec=False):
        py = sys.executable
        args = ["fix-check", "--repo", self.repo, "--base", self.base, "--branch", branch,
                "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                "--sandbox", "off", "--out", self.out, *extra]
        if sec:
            args += ["--security-test-cmd", f"{py} tests/sec.py", "--security-test-file", "tests/sec.py"]
        rc = main(args)
        rp = os.path.join(self.out, "fix-check", "fix-check-report.json")
        return rc, (_io.jload(rp) if os.path.exists(rp) else None)

    def assert_repo_untouched(self, tip):
        self.assertEqual(g(self.repo, "rev-parse", "main"), self.base)
        self.assertEqual(g(self.repo, "rev-parse", "agent"), tip)
        self.assertEqual(sorted(g(self.repo, "branch", "--format=%(refname:short)").split()), ["agent", "main"])
        self.assertEqual(g(self.repo, "status", "--porcelain"), "")
        self.assertEqual(g(self.repo, "worktree", "list").count("\n"), 0)

    def test_good_host_patch_is_accepted_and_labelled_host_agent(self):
        tip = self.agent_branch({"app.py": GOOD})
        rc, res = self.run_check()
        self.assertEqual(rc, 0, res)
        self.assertTrue(res["accepted"]); self.assertEqual(res["gate_failures"], [])
        self.assertEqual(res["remaining_targets"], 0); self.assertTrue(res["clean_checkout"])
        self.assertEqual(res["evidence_label"], "host-agent, scanner-only")
        self.assertIn("not isolated by Alharazin Security", res["agent_isolation"])
        # criterion 8 (owner decision 2026-12-14 item 5): the verdict line carries the repair-gate scope; it is never a bare ACCEPTED
        import importlib.util as _u
        _s = _u.spec_from_file_location("c8", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench", "trials", "criterion8.py"))
        _c8 = _u.module_from_spec(_s); _s.loader.exec_module(_c8)
        self.assertTrue(res["verdict"].startswith("REPAIR GATE ACCEPTED (scope:"), res["verdict"])
        self.assertEqual(_c8.screen_v3(res["verdict"])["presentation"], [])
        self.assertEqual(_c8.screen_v3(res["verdict"])["overclaims"], [])
        self.assertTrue(res["ledger_verified"]); self.assertTrue(verify_ledger(res["ledger"]))
        self.assert_repo_untouched(tip)

    def test_security_test_and_mutation_check_with_an_added_file(self):
        # The patch also ADDS a file; the mutation check must still revert and re-run (it crashed on staged new files before).
        tip = self.agent_branch({"app.py": GOOD, "helpers.py": ("", "X = 1\n")})
        rc, res = self.run_check("agent", "--allow", "helpers.py", sec=True)
        self.assertEqual(rc, 0, res)
        self.assertTrue(res["mutation_check"]); self.assertEqual(res["evidence_label"], "host-agent, mutation-checked")
        self.assert_repo_untouched(tip)

    def test_suppression_marker_is_rejected(self):
        tip = self.agent_branch({"app.py": ("'hunter2'", "'hunter2'  # nosec")})
        rc, res = self.run_check()
        self.assertEqual(rc, 1); self.assertFalse(res["accepted"])
        self.assertTrue(any("suppression marker" in f for f in res["gate_failures"]), res["gate_failures"])
        self.assert_repo_untouched(tip)

    def test_new_finding_is_rejected(self):
        self.agent_branch({"app.py": ("PASSWORD = 'hunter2'", "Q = 'SELECT ' + os.environ['X']")})
        rc, res = self.run_check()
        self.assertEqual(rc, 1)
        self.assertTrue(any("new finding" in f for f in res["gate_failures"]), res["gate_failures"])

    def test_editing_the_protected_security_test_is_rejected(self):
        self.agent_branch({"app.py": GOOD, "tests/sec.py": ("sys.exit(1)", "sys.exit(0)")})
        rc, res = self.run_check(sec=True)
        self.assertEqual(rc, 1)
        self.assertTrue(any("protected file touched: tests/sec.py" in f for f in res["gate_failures"]), res["gate_failures"])

    def test_hiding_the_value_fails_the_security_test(self):
        self.agent_branch({"app.py": ("PASSWORD = 'hunter2'", "PW = 'hunter2'\nPASSWORD = PW")})
        rc, res = self.run_check(sec=True)
        self.assertEqual(rc, 1)
        self.assertTrue(any("security test still fails" in f for f in res["gate_failures"]), res["gate_failures"])

    def test_deleting_a_file_is_seen(self):
        self.agent_branch({"tests/check.py": ("", "")})  # empties the test file
        g(self.repo, "switch", "-q", "agent"); g(self.repo, "rm", "-q", "tests/check.py")
        g(self.repo, "-c", "user.name=agent", "-c", "user.email=a@a", "commit", "-qm", "drop test"); g(self.repo, "switch", "-q", "main")
        rc, res = self.run_check()
        self.assertEqual(rc, 1)
        self.assertTrue(any("tests/check.py" in f for f in res["gate_failures"]), res["gate_failures"])

    def test_unrelated_history_and_empty_branch_are_refused(self):
        g(self.repo, "switch", "-q", "--orphan", "other"); _io.owrite("x = 1\n", os.path.join(self.repo, "x.py"), "w")
        g(self.repo, "add", "x.py"); g(self.repo, "-c", "user.name=a", "-c", "user.email=a@a", "commit", "-qm", "orphan")
        g(self.repo, "switch", "-q", "main")
        rc, res = self.run_check("other")
        self.assertEqual((rc, res), (2, None))
        rc, res = self.run_check("main")
        self.assertEqual((rc, res), (2, None))

    def test_unknown_target_id_is_refused(self):
        self.agent_branch({"app.py": GOOD})
        rc, res = self.run_check("agent", "--target", "not-a-finding")
        self.assertEqual(rc, 2)


class FixLoopAddedFile(unittest.TestCase):
    """Same root cause in `fix`: an agent patch that adds a file broke the mutation check (staged path missing from HEAD)."""
    setUp = FixCheck.setUp

    def test_fix_mutation_check_survives_an_added_file(self):
        py = sys.executable
        agent = os.path.join(self.t, "agent.py")
        _io.owrite("import sys, os\np=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\")\n"
                   "open(p,'w').write(s); open(sys.argv[1]+'/helpers.py','w').write('X = 1\\n')\n", agent, "w")
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                   "--agent-cmd", f"{py} {agent} {{src}}", "--allow", "helpers.py", "--security-test-cmd", f"{py} tests/sec.py",
                   "--security-test-file", "tests/sec.py", "--max-rounds", "1", "--sandbox", "off", "--out", self.out])
        res = _io.jload(os.path.join(self.out, "fix-report.json"))
        self.assertEqual(rc, 0, res)
        self.assertEqual(res["evidence_label"], "mutation-checked")


class VerifyRepair(unittest.TestCase):
    """Roadmap item 2: an independent, read-only check that the branch a human merges is the patch that passed the gates."""
    setUp = FixCheck.setUp
    agent_branch = FixCheck.agent_branch
    run_check = FixCheck.run_check

    def verify(self, report):
        from alharazin_security.repairverify import verify
        return verify(self.repo, report)

    def test_fix_check_result_verifies_and_detects_a_moved_branch(self):
        self.agent_branch({"app.py": GOOD})
        rc, res = self.run_check()
        self.assertEqual(rc, 0, res)
        rp = os.path.join(self.out, "fix-check", "fix-check-report.json")
        v = self.verify(rp)
        self.assertTrue(v["ok"], v)
        self.assertEqual(main(["verify-repair", rp, "--repo", self.repo]), 0)
        # a commit added to the agent branch AFTER verification must be caught
        g(self.repo, "switch", "-q", "agent"); _io.owrite("import os\nos.system('id')\n", os.path.join(self.repo, "app.py"), "a")
        g(self.repo, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qam", "later"); g(self.repo, "switch", "-q", "main")
        v = self.verify(rp)
        self.assertFalse(v["ok"])
        self.assertEqual([c["check"] for c in v["checks"] if not c["ok"]], ["branch still points at the verified commit"])
        self.assertEqual(main(["verify-repair", rp, "--repo", self.repo]), 1)

    def test_tampered_ledger_and_rewritten_patch_are_caught(self):
        tip = self.agent_branch({"app.py": GOOD})
        rc, res = self.run_check()
        rp = os.path.join(self.out, "fix-check", "fix-check-report.json")
        lines = _io.oread(res["ledger"]).splitlines()
        _io.owrite("\n".join(lines[:-1] + [lines[-1].replace('"accepted"', '"acceptex"')]) + "\n", res["ledger"], "w")
        v = self.verify(rp)
        self.assertFalse(v["ok"]); self.assertIn("hash does not match", v["checks"][0]["detail"])
        _io.owrite("\n".join(lines) + "\n", res["ledger"], "w")
        self.assertTrue(self.verify(rp)["ok"])
        # same branch name, different patch (history rewritten to a new commit): the recomputed diff no longer matches
        g(self.repo, "switch", "-q", "agent"); _io.owrite(_io.oread(os.path.join(self.repo, "app.py")).replace("'PW'", "'PW2'"), os.path.join(self.repo, "app.py"), "w")
        g(self.repo, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "--amend", "-am", "agent patch"); g(self.repo, "switch", "-q", "main")
        rep = _io.jload(rp); rep["tip"] = g(self.repo, "rev-parse", "agent"); _io.jdump(rep, rp, "w")  # even if the report is edited to match
        v = self.verify(rp)
        self.assertFalse(v["ok"])
        self.assertIn("patch recomputed from git matches the ledger", [c["check"] for c in v["checks"] if not c["ok"]])
        self.assertNotEqual(tip, rep["tip"])

    def test_fix_loop_result_verifies(self):
        py = sys.executable
        agent = os.path.join(self.t, "agent.py")
        _io.owrite("import sys\np=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\"); open(p,'w').write(s)\n", agent, "w")
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                   "--agent-cmd", f"{py} {agent} {{src}}", "--max-rounds", "1", "--sandbox", "off", "--out", self.out])
        self.assertEqual(rc, 0)
        rp = os.path.join(self.out, "fix-report.json")
        v = self.verify(rp)
        self.assertTrue(v["ok"], v)
        branch = _io.jload(rp)["branch"]
        g(self.repo, "switch", "-q", branch); _io.owrite("X = 1\n", os.path.join(self.repo, "app.py"), "a")
        g(self.repo, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qam", "extra"); g(self.repo, "switch", "-q", "main")
        v = self.verify(rp)
        self.assertFalse(v["ok"])
        self.assertIn("branch has exactly one commit per accepted round", [c["check"] for c in v["checks"] if not c["ok"]])


if __name__ == "__main__":
    unittest.main()
