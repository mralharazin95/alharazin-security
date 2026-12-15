"""Phase A: native remediation hardening.

1. Fake-fix gates (shared by `fix` and `fix-check`): a disabled test, a removed security check and a concealed sink are rejected; a reworded
   check is not (negative control).
2. Frozen plan: `fix-plan` freezes base, scope, scanner/tests and strict gates before any patch; `fix-check --plan` refuses relaxed flags,
   an edited plan, an edited rule file and a changed verifier; `verify-repair --plan-sha256` binds the verdict to the authorized plan;
   `fix-commit` commits only on the plan branch and never the output dir."""
import hashlib
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from alharazin_security import _io  # noqa: E402
from alharazin_security.cli import main  # noqa: E402
import test_fix_check as TFC  # noqa: E402  (module import: importing the class would re-run its tests here)

GOOD, g = TFC.GOOD, TFC.g


class _Fixture(unittest.TestCase):
    setUp = TFC.FixCheck.setUp
    run_check = TFC.FixCheck.run_check

CHECKED = "\n\ndef d(user):\n    if not user:\n        raise PermissionError('no user')\n    return 4\n"


def quiet(argv):
    o, e = io.StringIO(), io.StringIO()
    with redirect_stdout(o), redirect_stderr(e):
        rc = main(argv)
    return rc, o.getvalue(), e.getvalue()


class FakeFixGates(_Fixture):
    """Each fake fix clears the scanner finding and keeps the tests green, so only the new gates can stop it."""

    def setUp(self):
        super().setUp()
        p = os.path.join(self.repo, "app.py")
        _io.owrite(_io.oread(p) + CHECKED, p, "w")
        g(self.repo, "commit", "-qam", "add a checked function")
        self.base = g(self.repo, "rev-parse", "HEAD")

    def check(self, new_app_tail_old, new_app_tail_new, fix=GOOD):
        def edit(s):
            return s.replace(*fix).replace(new_app_tail_old, new_app_tail_new)
        g(self.repo, "switch", "-q", "-c", "agent")
        p = os.path.join(self.repo, "app.py")
        _io.owrite(edit(_io.oread(p)), p, "w")
        g(self.repo, "-c", "user.name=agent", "-c", "user.email=a@a", "commit", "-qam", "agent patch")
        g(self.repo, "switch", "-q", "main")
        with redirect_stdout(io.StringIO()):
            return self.run_check()

    def test_disabled_test_is_rejected(self):
        rc, res = self.check("def d(user):", "import unittest\n\n\n@unittest.skip('flaky')\ndef test_d():\n    pass\n\n\ndef d(user):")
        self.assertEqual(rc, 1, res)
        self.assertTrue(any(x.startswith("test disabled or skipped") for x in res["gate_failures"]), res["gate_failures"])

    def test_removed_security_check_is_rejected(self):
        rc, res = self.check("    if not user:\n        raise PermissionError('no user')\n", "")
        self.assertEqual(rc, 1, res)
        self.assertTrue(any(x.startswith("security check removed in app.py") for x in res["gate_failures"]), res["gate_failures"])

    def test_concealed_secret_is_rejected(self):
        rc, res = self.check("", "", fix=("PASSWORD = 'hunter2'", "import base64\nPASSWORD = base64.b64decode('aHVudGVyMg==').decode()"))
        self.assertEqual(rc, 1, res)
        self.assertTrue(any(x.startswith("concealment pattern added") for x in res["gate_failures"]), res["gate_failures"])

    def test_reworded_check_is_not_a_removed_check(self):
        rc, res = self.check("raise PermissionError('no user')", "raise PermissionError('authentication required')")
        self.assertEqual(rc, 0, res)
        self.assertEqual(res["gate_failures"], [])


class FrozenPlan(_Fixture):
    def plan(self, *extra):
        py = sys.executable
        rc, out, err = quiet(["fix-plan", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                              "--security-test-cmd", f"{py} tests/sec.py", "--security-test-file", "tests/sec.py", "--config-file", self.scanner,
                              "--sandbox", "off", "--out", self.out, "--json", *extra])
        self.assertEqual(rc, 0, err)
        return json.loads(out)

    def patch_on_plan_branch(self, plan_path, sha, edits=None):
        p = os.path.join(self.repo, "app.py")
        _io.owrite(_io.oread(p).replace(*(edits or GOOD)), p, "w")
        rc, out, err = quiet(["fix-commit", "--plan", plan_path, "--plan-sha256", sha])
        self.assertEqual(rc, 0, err)
        return g(self.repo, "rev-parse", "HEAD")

    def fixcheck(self, plan_path, sha=None, *extra):
        args = ["fix-check", "--plan", plan_path] + (["--plan-sha256", sha] if sha else []) + list(extra)
        rc, out, err = quiet(args)
        rp = os.path.join(self.out, "fix-check", "fix-check-report.json")
        return rc, out, err, (_io.jload(rp) if os.path.exists(rp) else None)

    def test_plan_freezes_scope_and_good_patch_is_accepted_and_verified(self):
        r = self.plan("--create-branch")
        plan, sha, path = r["plan"], r["sha256"], r["path"]
        self.assertEqual(plan["base"], self.base)
        self.assertEqual(len(plan["targets"]), 1)
        self.assertEqual(plan["targets"][0]["cwe"], "CWE-798")
        self.assertTrue(all(plan["gates"][k] for k in ("noise_check", "clean_verify", "revert_check", "playbook_gate")))
        self.assertEqual(g(self.repo, "rev-parse", "--abbrev-ref", "HEAD"), plan["branch"])
        tip = self.patch_on_plan_branch(path, sha)
        self.assertNotIn("sdi-drift-out", g(self.repo, "show", "--name-only", "--format=", tip))
        rc, out, err, rep = self.fixcheck(path, sha)
        self.assertEqual(rc, 0, (out, err, rep))
        self.assertTrue(rep["accepted"]); self.assertEqual(rep["plan_sha256"], sha)
        self.assertEqual(rep["evidence_label"], "host-agent, mutation-checked")
        rc, out, err = quiet(["verify-repair", os.path.join(self.out, "fix-check", "fix-check-report.json"), "--repo", self.repo, "--plan-sha256", sha])
        self.assertEqual(rc, 0, out)
        self.assertIn("graded under the authorized plan", out)
        rc, out, err = quiet(["verify-repair", os.path.join(self.out, "fix-check", "fix-check-report.json"), "--repo", self.repo, "--plan-sha256", "0" * 64])
        self.assertEqual(rc, 1, out)

    def test_fix_start_opens_the_branch_only_for_the_authorized_fingerprint(self):
        r = self.plan()
        self.assertEqual(g(self.repo, "rev-parse", "--abbrev-ref", "HEAD"), "main")  # planning alone changes nothing
        rc, out, err = quiet(["fix-start", "--plan", r["path"], "--plan-sha256", "f" * 64])
        self.assertEqual(rc, 2); self.assertIn("plan fingerprint mismatch", err)
        self.assertEqual(g(self.repo, "rev-parse", "--abbrev-ref", "HEAD"), "main")
        rc, out, err = quiet(["fix-start", "--plan", r["path"], "--plan-sha256", r["sha256"]])
        self.assertEqual(rc, 0, err)
        self.assertEqual(g(self.repo, "rev-parse", "--abbrev-ref", "HEAD"), r["plan"]["branch"])
        self.assertEqual(g(self.repo, "rev-parse", "HEAD"), self.base)

    def test_output_dir_inside_the_repo_is_never_committed_ignored_or_not(self):
        for ignored in (True, False):
            with self.subTest(ignored=ignored):
                self.setUp()
                if ignored:
                    _io.owrite("sdi-drift-out/\n", os.path.join(self.repo, ".gitignore"), "w")
                    g(self.repo, "add", ".gitignore"); g(self.repo, "commit", "-qm", "ignore out"); self.base = g(self.repo, "rev-parse", "HEAD")
                self.out = os.path.join(self.repo, "sdi-drift-out")
                r = self.plan("--create-branch")
                tip = self.patch_on_plan_branch(r["path"], r["sha256"])
                self.assertEqual(g(self.repo, "show", "--name-only", "--format=", tip).split(), ["app.py"])
                rc, out, err, rep = self.fixcheck(r["path"], r["sha256"])
                self.assertEqual(rc, 0, (out, err, rep and rep.get("gate_failures")))

    def test_relaxing_flags_are_refused_with_a_plan(self):
        r = self.plan("--create-branch")
        self.patch_on_plan_branch(r["path"], r["sha256"])
        for flag in (["--no-revert-check"], ["--no-clean-verify"], ["--allow", "*"], ["--test-cmd", "true"], ["--max-lines", "99999"], ["--sandbox", "off"]):
            rc, out, err, rep = self.fixcheck(r["path"], r["sha256"], *flag)
            self.assertEqual(rc, 2, flag); self.assertIn("comes from the authorized plan", err); self.assertIsNone(rep)

    def test_edited_plan_is_refused(self):
        r = self.plan("--create-branch")
        self.patch_on_plan_branch(r["path"], r["sha256"])
        doc = _io.jload(r["path"]); doc["gates"]["revert_check"] = False
        _io.owrite(json.dumps(doc, indent=1, sort_keys=True) + "\n", r["path"], "w")
        rc, out, err, rep = self.fixcheck(r["path"], r["sha256"])
        self.assertEqual(rc, 2); self.assertIn("plan fingerprint mismatch", err)
        rc, out, err, rep = self.fixcheck(r["path"])  # G2: a plan is never used without the authorized fingerprint
        self.assertEqual(rc, 2); self.assertIn("--plan-sha256 is required", err)
        rc, out, err, rep = self.fixcheck(r["path"], hashlib.sha256(_io.oread(r["path"], "rb")).hexdigest())   # the edited plan's own hash:
        self.assertEqual(rc, 2); self.assertIn("relaxes a gate", err)                                              # a relaxed plan is refused

    def test_rule_file_edited_after_plan_is_refused(self):
        r = self.plan("--create-branch")
        self.patch_on_plan_branch(r["path"], r["sha256"])
        _io.owrite(_io.oread(self.scanner) + "\n# weakened\n", self.scanner, "w")
        rc, out, err, rep = self.fixcheck(r["path"], r["sha256"])
        self.assertEqual(rc, 2); self.assertIn("rule file changed since the plan", err)

    def test_plan_requires_a_clean_tree_and_fix_commit_requires_the_plan_branch(self):
        _io.owrite("x = 1\n", os.path.join(self.repo, "dirty.py"), "w")
        py = sys.executable
        rc, out, err = quiet(["fix-plan", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", "true",
                              "--sandbox", "off", "--out", self.out])
        self.assertEqual(rc, 2); self.assertIn("uncommitted changes", err)
        os.remove(os.path.join(self.repo, "dirty.py"))
        r = self.plan()  # no --create-branch: still on main
        p = os.path.join(self.repo, "app.py")
        _io.owrite(_io.oread(p).replace(*GOOD), p, "w")
        rc, out, err = quiet(["fix-commit", "--plan", r["path"]])
        self.assertEqual(rc, 2); self.assertIn("--plan-sha256 is required", err)                       # G2
        rc, out, err = quiet(["fix-commit", "--plan", r["path"], "--plan-sha256", r["sha256"]])
        self.assertEqual(rc, 2); self.assertIn("refusing to commit", err)
        self.assertEqual(g(self.repo, "rev-parse", "main"), self.base)


if __name__ == "__main__":
    unittest.main()


class PhaseATrialDefects(unittest.TestCase):
    """Defects observed in the genuine Claude Code trials (acceptance/phaseA/genuine/runs/en-x1, ar-x1)."""

    def test_relative_semgrep_rule_path_is_resolved_against_the_caller_not_the_scanned_dir(self):
        import tempfile
        from alharazin_security.adapters import Semgrep
        with tempfile.TemporaryDirectory() as t:
            old = os.getcwd(); os.chdir(t)
            try:
                _io.owrite("rules: []\n", ".semgrep.yml", "w"); os.makedirs("app")
                argv = Semgrep({"semgrep_config": [".semgrep.yml", "p/security-audit"]}).argv(os.path.join(t, "app"), "o.sarif")
                cfgs = [argv[i + 1] for i, x in enumerate(argv) if x == "--config"]
                self.assertTrue(os.path.isabs(cfgs[0]), cfgs)
                self.assertTrue(os.path.samefile(cfgs[0], os.path.join(t, ".semgrep.yml")))
                self.assertEqual(cfgs[1], "p/security-audit")  # registry ids are left alone
            finally:
                os.chdir(old)

    def test_fix_check_output_says_where_each_stage_ran(self):
        fx = FrozenPlan("test_relaxing_flags_are_refused_with_a_plan"); fx.setUp()
        try:
            r = fx.plan("--create-branch"); fx.patch_on_plan_branch(r["path"], r["sha256"])
            rc, out, err, rep = fx.fixcheck(r["path"], r["sha256"])
            self.assertEqual(rc, 0, err)
            self.assertIn("where it ran: tests on the host (not boxed); scanner on the host (not boxed); agent on the host (not boxed)", out)
        finally:
            fx.doCleanups()
