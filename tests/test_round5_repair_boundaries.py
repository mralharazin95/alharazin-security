"""Round 5 regression tests (R5-01..R5-04). Docker is NOT used: boxing is checked with a recording fake docker binary, which proves
the argv the engine builds, not that a real container enforces it. Real-container checks live in scripts/r5_owner_docker_check.sh."""
import hashlib, json, os, stat, subprocess, sys, tempfile, unittest, warnings

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security import repair, sandbox, _io
from alharazin_security.cli import main
import tests.test_fix as tf

OUT = 'print(\'SDI-EVIDENCE-OUTCOME {"fingerprint": "%s", "outcome": "boundary_violated"}\')'
VIOL = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nif app.PASSWORD == 'hunter2':\n    " + OUT + "\n    sys.exit(1)\n"


class BaselineProofTests(unittest.TestCase):
    """R5-02: a security test must fail for the intended reason, not merely fail. Reuses the FixTests fixture by composition."""
    def setUp(self):
        self.h = tf.FixTests("run_fix_rc"); self.h.setUp()
        self.repo, self.t, self.out, self.scanner, self.agent = self.h.repo, self.h.t, self.h.out, self.h.scanner, self.h.agent

    def run_with(self, body, name="good", review=None, extra_args=()):
        py = sys.executable
        _io.owrite(body, os.path.join(self.repo, "tests", "sec.py"), "w")
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "sec"], cwd=self.repo, check=False, capture_output=True)
        args = ["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                "--agent-cmd", f"{py} {self.agent(name)} {{src}}", "--max-rounds", "1", "--sandbox", "off", "--out", self.out,
                "--security-test-cmd", f"{py} tests/sec.py"] + list(extra_args)
        if review:
            args += ["--security-test-review", review]
        import io, contextlib
        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc = main(args)
        return rc, err.getvalue()

    def test_syntax_error_is_not_accepted_as_baseline_failure(self):
        rc, _ = self.run_with("def (:\n"); self.assertEqual(rc, 2)

    def test_import_error_is_rejected(self):
        rc, _ = self.run_with("import no_such_module_r5\n"); self.assertEqual(rc, 2)

    def test_unrelated_assertion_is_rejected(self):
        rc, _ = self.run_with("assert 1 == 2\n"); self.assertEqual(rc, 2)

    def test_exit_zero_with_violation_line_is_inconsistent(self):
        rc, _ = self.run_with(OUT % "t1" + "\n"); self.assertEqual(rc, 2)

    def test_proven_test_is_accepted_and_fingerprint_recorded(self):
        rc, _ = self.run_with(VIOL % "t1"); self.assertEqual(rc, 0)
        led = [json.loads(l) for l in _io.olines(os.path.join(self.out, "ledger.jsonl"))]
        base = [e for e in led if e["event"] == "security_tests_baseline"][0]
        self.assertIn("t1", sum(base["assertion_proven_by_outcome_line"].values(), []))

    def test_mutation_check_requires_same_fingerprint_on_revert(self):
        # After the patch the test passes; once reverted it fails with a DIFFERENT fingerprint, so the revert re-fail is not proof.
        sec = ("import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\n"
               "if app.PASSWORD == 'hunter2':\n    " + OUT + "\n    sys.exit(1)\n")
        flip = os.path.join(self.t, "flip.py")
        # fingerprint depends on a marker file that exists only after the first (baseline) run
        marker = os.path.join(self.t, "seen")
        body = ("import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nm = %r\nfp = 't2' if os.path.exists(m) else 't1'\nopen(m, 'w').write('x')\n"
                "if app.PASSWORD == 'hunter2':\n    print('SDI-EVIDENCE-OUTCOME ' + __import__('json').dumps({'fingerprint': fp, 'outcome': 'boundary_violated'}))\n    sys.exit(1)\n") % marker
        rc, _ = self.run_with(body)
        res = _io.jload(os.path.join(self.out, "fix-report.json"))
        self.assertNotEqual(res.get("evidence_label"), "mutation-checked", res)

    def test_review_pin_mismatch_rejected_and_match_accepted(self):
        review = os.path.join(self.t, "review.json")
        _io.jdump({"reviewer": "someone", "tests": {"tests/sec.py": "0" * 64}}, review, "w")
        rc, _ = self.run_with(VIOL % "t1", review=review); self.assertEqual(rc, 2)
        _io.jdump({"reviewer": "someone", "tests": {"tests/sec.py": hashlib.sha256((VIOL % "t1").encode()).hexdigest()}}, review, "w")
        import shutil; shutil.rmtree(self.out, ignore_errors=True)
        rc, _ = self.run_with(VIOL % "t1", review=review); self.assertEqual(rc, 0)

    def test_review_record_without_reviewer_rejected(self):
        review = os.path.join(self.t, "review.json")
        _io.jdump({"reviewer": " ", "tests": {"tests/sec.py": "0" * 64}}, review, "w")
        rc, _ = self.run_with(VIOL % "t1", review=review); self.assertEqual(rc, 2)


class FakeDockerTests(unittest.TestCase):
    """R5-01: scanner and agent run through the sandbox wrapper. Recording fake docker; NOT a container."""
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.log = os.path.join(self.t, "log.json")
        fake = os.path.join(self.t, "docker")
        _io.owrite("#!%s\nimport json, sys\njson.dump(sys.argv[1:], open(%r, 'w'))\nprint('ok')\n" % (sys.executable, self.log), fake, "w")
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        self.sb = sandbox.Sandbox(effective="docker", binary=fake, image="img:1")
        self.src = os.path.join(self.t, "src"); self.out = os.path.join(self.t, "o"); self.brief = os.path.join(self.t, "b")
        for d in (self.src, self.out, self.brief): os.makedirs(d)

    def argv(self): return _io.jload(self.log)

    def test_scanner_is_boxed_source_readonly_out_rw_no_network(self):
        rc, _ = repair.run_argv("scan {src} {out}", {"src": self.src, "out": os.path.join(self.out, "s.sarif")}, self.src, 20, [], self.sb, role="scanner")
        a = self.argv(); self.assertEqual(rc, 0)
        self.assertEqual(a[a.index("--network") + 1], "none")
        self.assertIn(f"{self.src}:/work:ro", a); self.assertIn(f"{self.out}:/out:rw", a)
        self.assertEqual(a[-2:], ["/work", "/out/s.sarif"])

    def test_agent_is_boxed_worktree_rw_brief_ro_no_network(self):
        rc, _ = repair.run_argv("agent {src} {brief}", {"src": self.src, "brief": os.path.join(self.brief, "b.md")}, self.src, 20, [], self.sb, role="agent")
        a = self.argv()
        self.assertEqual(a[a.index("--network") + 1], "none")
        self.assertIn(f"{self.src}:/work:rw", a); self.assertIn(f"{self.brief}:/brief:ro", a)
        self.assertIn("--cap-drop", a); self.assertIn("--read-only", a)

    def test_agent_network_bridge_only_when_asked(self):
        repair.run_argv("agent {src}", {"src": self.src}, self.src, 20, [], self.sb, role="agent", network="bridge")
        a = self.argv(); self.assertEqual(a[a.index("--network") + 1], "bridge")

    def test_unboxed_sandbox_runs_command_directly(self):
        rc, o = repair.run_argv(f"{sys.executable} -c print(5)", {}, self.t, 20, [], sandbox.Sandbox(effective="none"))
        self.assertEqual((rc, o.strip()), (0, "5"))
        self.assertFalse(os.path.exists(self.log))

    def test_sandbox_scope_and_network_flags_are_validated(self):
        with self.assertRaises(SystemExit):
            main(["fix", "--repo", ".", "--scan-cmd", "x", "--test-cmd", "x", "--agent-cmd", "x", "--sandbox-scope", "bogus"])
        with self.assertRaises(ValueError):
            self.sb.wrap(["x"], self.t, network="host")


class ResourceWarningGuard(unittest.TestCase):
    """R5-04: production modules must not leak file handles. Runs core paths under -W error::ResourceWarning in a subprocess."""
    def test_package_import_and_io_helpers_leak_nothing(self):
        code = ("import warnings, gc, tempfile, os, sys\nwarnings.simplefilter('error', ResourceWarning)\n"
                "sys.path.insert(0, %r)\n"
                "from alharazin_security import _io, repair, attest, coverage, orchestrate, scan, core, lifecycle, adapters\n"
                "d = tempfile.mkdtemp(); p = os.path.join(d, 'x.json')\n"
                "_io.jdump({'a': 1}, p); assert _io.jload(p) == {'a': 1}\n"
                "_io.owrite('a\\nb\\n', p); assert list(_io.olines(p)) == ['a\\n', 'b\\n']\n"
                "gc.collect()\nprint('clean')\n") % os.path.join(os.path.dirname(__file__), "..")
        p = subprocess.run([sys.executable, "-X", "dev", "-c", code], capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "clean"), p.stderr[-800:])

    def test_fix_engine_run_is_resourcewarning_free(self):
        code = ("import warnings, sys, unittest\nwarnings.simplefilter('error', ResourceWarning)\n"
                "sys.path.insert(0, %r)\n"
                "import tests.test_fix as tf\n"
                "s = unittest.TestSuite([tf.FixTests('test_good_fix_accepted'), tf.FixTests('test_ledger_tamper_detected')])\n"
                "r = unittest.TextTestRunner(verbosity=0, warnings='error').run(s)\nsys.exit(0 if r.wasSuccessful() else 1)\n") % os.path.join(os.path.dirname(__file__), "..")
        p = subprocess.run([sys.executable, "-X", "dev", "-W", "always::ResourceWarning", "-c", code], capture_output=True, text=True,
                           cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertNotIn("ResourceWarning", p.stderr, p.stderr[-1500:])
        self.assertEqual(p.returncode, 0, p.stderr[-800:])


if __name__ == "__main__":
    unittest.main()
