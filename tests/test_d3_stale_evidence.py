"""D3 (RISK_REGISTER MAC-D4): a failed r5 E2E run must never leave a previous run's PASS E2E_EVIDENCE.json in a reused --out dir.
Mac acceptance 2026-12-11: a failing real-semgrep run kept the old PASS summary next to its own ledger. No Docker needed: the run
fails before any container starts (semgrep in Docker without --scanner-image)."""
import os, shutil, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "scripts"))
from alharazin_security import _io
import r5_ledgerlite_e2e as E

STALE = {"accepted_rounds": 1, "remaining_targets": 0, "ledger_verified": True, "evidence_label": "mutation-checked"}


class StaleEvidence(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="d3-out-"); self.addCleanup(shutil.rmtree, self.out, True)
        self.tmp = tempfile.mkdtemp(prefix="d3-tmp-"); self.addCleanup(shutil.rmtree, self.tmp, True)
        _io.jdump(STALE, os.path.join(self.out, "E2E_EVIDENCE.json"))
        old, tempfile.tempdir = tempfile.tempdir, self.tmp       # observe the run's work dir
        self.addCleanup(setattr, tempfile, "tempdir", old)

    def fail_run(self):
        with self.assertRaises(SystemExit):
            E.run(self.out, sandbox="docker", scope="all", scanner="semgrep")   # no scanner_image: fails before fix()

    def test_failed_run_replaces_stale_pass_with_failed_evidence(self):
        self.fail_run()
        ev = _io.jload(os.path.join(self.out, "E2E_EVIDENCE.json"))
        self.assertEqual(ev.get("status"), "FAILED")
        self.assertIn("--scanner-image is required", ev.get("error", ""))
        self.assertNotIn("accepted_rounds", ev)

    def test_stale_evidence_is_kept_only_under_a_non_evidence_name(self):
        self.fail_run()
        self.assertEqual(_io.jload(os.path.join(self.out, "E2E_EVIDENCE.json.stale")), STALE)

    def test_failed_run_does_not_leak_its_work_dir(self):
        self.fail_run()
        self.assertEqual([d for d in os.listdir(self.tmp) if d.startswith("sdi-e2e-")], [])


if __name__ == "__main__":
    unittest.main()
