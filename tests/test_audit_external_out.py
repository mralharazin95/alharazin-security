"""Audit artifacts OUTSIDE the repository (found in the gates-round benchmark: with "write artifacts outside the repo" the agent could not use
audit-submit/audit-report, wrote reports by hand and never produced findings.json). Rules under test: external dir must be outside the repo, new or
empty or created by this tool (marker), never a symlink; report reads recon/scan output from the external dir's parent; the repo stays untouched."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_audit_native_io import CAND, Base, cli, j  # noqa: E402
from alharazin_security import auditio as A  # noqa: E402


class ExternalOut(Base):
    def setUp(self):
        super().setUp()
        self.run_dir = os.path.join(self.d, "out")       # outside the repo, like --add-dir <OUT>
        os.mkdir(self.run_dir)
        self.audit = os.path.join(self.run_dir, "audit")

    def test_full_external_flow_writes_findings_outside_and_leaves_the_repo_untouched(self):
        before = self.tree()
        r = cli(["recon", "--repo", self.repo, "--out", self.run_dir])
        self.assertEqual(r.returncode, 0, r.stderr)
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--out-dir", self.audit], j(CAND))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("next: submit notes", r.stdout.decode()); self.assertIn("audit-report --repo", r.stdout.decode())
        self.assertIn(f"--out-dir {self.audit}", r.stdout.decode())
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "notes", "--out-dir", self.audit], b"read a.py")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = cli(["audit-report", "--repo", self.repo, "--out-dir", self.audit])
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout.decode()
        self.assertIn("input run inputs read from: " + self.run_dir + "/", out)
        self.assertIn("input architecture.json (from `alharazin-security recon`): present", out)
        doc = json.load(open(os.path.join(self.audit, "findings.json")))
        self.assertEqual([f["file"] for f in doc["findings"] if f["tool"] == "sdi-drift-audit"], ["a.py"])
        for name in ("REPORT.md", "NEEDS-VALIDATION.md", "coverage-ledger.json", A.EXTERNAL_MARKER):
            self.assertTrue(os.path.isfile(os.path.join(self.audit, name)), name)
        self.assertEqual(self.tree(), before)                      # nothing written into the audited repository
        self.assertFalse(os.path.exists(os.path.join(self.repo, "sdi-drift-out")))

    def test_existing_non_empty_foreign_directory_is_refused_and_untouched(self):
        os.mkdir(self.audit)
        with open(os.path.join(self.audit, "keep.txt"), "w") as fh:
            fh.write("user data")
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--out-dir", self.audit], j(CAND))
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(os.listdir(self.audit), ["keep.txt"])

    def test_empty_existing_directory_and_our_own_directory_are_accepted(self):
        os.mkdir(self.audit)
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--out-dir", self.audit], j(CAND))
        self.assertEqual(r.returncode, 0, r.stderr)
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "notes", "--out-dir", self.audit], b"n")
        self.assertEqual(r.returncode, 0, r.stderr)               # marker present: our own directory, reused
        self.assertIn(A.EXTERNAL_MARKER, os.listdir(self.audit))

    def test_symlinked_external_directory_is_refused(self):
        target = os.path.join(self.d, "elsewhere"); os.mkdir(target)
        os.symlink(target, self.audit)
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--out-dir", self.audit], j(CAND))
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(os.listdir(target), [])

    def test_absolute_path_inside_the_repo_is_refused(self):
        for od in (os.path.join(self.repo, "out"), os.path.join(self.repo, "sdi-drift-out", "audit"), self.repo):
            with self.subTest(od):
                r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--out-dir", od], j(CAND))
                self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(sorted(self.tree()), ["a.py"])

    def test_missing_parent_is_refused_and_report_needs_existing_dir(self):
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--out-dir", os.path.join(self.d, "no", "such")], j(CAND))
        self.assertEqual(r.returncode, 3, r.stderr)
        r = cli(["audit-report", "--repo", self.repo, "--out-dir", self.audit])
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.audit))               # report never creates the directory


if __name__ == "__main__":
    unittest.main()
