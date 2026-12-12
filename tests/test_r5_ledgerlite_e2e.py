"""End-to-end LedgerLite verified-repair test (Round 5). The repair agent is SYNTHETIC and the default scanner is a SIMULATED stand-in.
This is an integration test of the gates, not evidence of real AI-agent repair. Docker and Semgrep variants skip when unavailable."""
import json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "scripts"))
from alharazin_security import _io, sandbox
from alharazin_security.repair import verify_ledger
import r5_ledgerlite_e2e as E


class LedgerLiteE2E(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="r5e2e-"); self.addCleanup(shutil.rmtree, self.out, True)

    def test_synthetic_agent_full_chain_unboxed(self):
        res, ev = E.run(self.out, sandbox="off")
        self.assertEqual((res["accepted_rounds"], res["remaining_targets"]), (1, 0))
        self.assertEqual(ev["evidence_label"], "mutation-checked")
        self.assertIn("SYNTHETIC", ev["agent"]); self.assertIn("SIMULATED", ev["scanner"])
        for f in ("ledger.jsonl", "fix-report.json", "E2E_EVIDENCE.json"):
            self.assertTrue(os.path.exists(os.path.join(self.out, f)), f)
        self.assertTrue(verify_ledger(os.path.join(self.out, "ledger.jsonl")))
        events = [json.loads(l) for l in _io.olines(os.path.join(self.out, "ledger.jsonl"))]
        names = [e["event"] for e in events]
        for need in ("sandbox", "security_tests_baseline", "round"):
            self.assertIn(need, names)
        base = [e for e in events if e["event"] == "security_tests_baseline"][0]
        self.assertTrue(base["reviewed"]); self.assertTrue(base["all_fail_on_baseline"])
        self.assertIn(E.FP, sum(base["assertion_proven_by_outcome_line"].values(), []))
        self.assertFalse(any(v for k, v in ev["sandbox"]["scope"].items() if k in ("tests", "scanner", "agent")))
        rep = _io.jload(os.path.join(self.out, "fix-report.json"))
        self.assertTrue(rep["test_backed"])

    def test_fixture_is_not_modified(self):
        before = subprocess.run(["git", "status", "--porcelain", "bench/fixtures"], cwd=ROOT, capture_output=True, text=True).stdout
        E.run(self.out, sandbox="off")
        after = subprocess.run(["git", "status", "--porcelain", "bench/fixtures"], cwd=ROOT, capture_output=True, text=True).stdout
        self.assertEqual(before, after)

    def test_rule_file_is_pinned_and_present(self):
        self.assertTrue(os.path.isfile(E.RULES)); self.assertIn("CWE-78", _io.oread(E.RULES))

    @unittest.skipUnless(sandbox.docker_works() is None, "NOT EXECUTED: Docker not usable here; run scripts/r5_owner_docker_check.sh on the Mac")
    def test_docker_all_scope(self):
        res, ev = E.run(self.out, sandbox="docker", scope="all")
        self.assertTrue(all(ev["sandbox"]["scope"][k] for k in ("tests", "scanner", "agent")))

    @unittest.skipUnless(shutil.which("semgrep"), "NOT EXECUTED: semgrep not installed here")
    def test_real_semgrep_pinned_rules(self):
        res, ev = E.run(self.out, sandbox="off", scanner="semgrep")
        self.assertEqual(res["accepted_rounds"], 1)


if __name__ == "__main__":
    unittest.main()
