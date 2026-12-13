"""Closure step 2 (MC-1): the native skill path carries the vulnerability/hardening distinction the orchestrated path already enforces
(audit.validate_candidate). A missing recommended control is kept and listed as hardening, never confirmed, never dropped."""
import copy
import json
import os
import unittest

from tests.test_audit_native_io import CAND, Base, cli, j
from alharazin_security import _io


def two():
    c = copy.deepcopy(CAND)
    h = dict(copy.deepcopy(CAND["candidates"][0]), line=2, cwe="CWE-307", rule_id="no-login-throttle", title="Login has no rate limiting", kind="hardening")
    c["candidates"][0]["kind"] = "vulnerability"
    c["candidates"].append(h)
    return c


class FindingKind(Base):
    def report(self, cand):
        self.assertEqual(cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(cand)).returncode, 0)
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 0, r.stderr)
        return _io.jload(os.path.join(self.audit_dir(), "findings.json")), _io.oread(os.path.join(self.audit_dir(), "REPORT.md"))

    def test_hardening_is_kept_and_listed_separately(self):
        doc, rep = self.report(two())
        kinds = {f["rule_id"]: f["evidence"].get("kind") for f in doc["findings"]}
        self.assertEqual(kinds, {"missing-authz": "vulnerability", "no-login-throttle": "hardening"})
        self.assertIn("## Hardening notes, not vulnerabilities (1)", rep)
        vuln_part, hard_part = rep.split("## Hardening notes, not vulnerabilities (1)")
        self.assertIn("a.py:2", hard_part)                        # listed, not hidden
        self.assertNotIn("a.py:2", vuln_part.split("## Findings", 1)[1])
        self.assertIn("a.py:1", vuln_part.split("## Findings", 1)[1])
        self.assertEqual(cli(["validate", os.path.join(self.audit_dir(), "findings.json")]).returncode, 0)

    def test_default_is_vulnerability_and_no_hardening_section(self):
        doc, rep = self.report(CAND)                              # submissions without kind keep working
        self.assertEqual(doc["findings"][0]["evidence"]["kind"], "vulnerability")
        self.assertNotIn("Hardening notes", rep)

    def test_unknown_kind_and_confirmed_hardening_are_refused(self):
        bad = two(); bad["candidates"][1]["kind"] = "informational"
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(bad))
        self.assertNotEqual(r.returncode, 0); self.assertIn(b"kind", r.stderr)
        conf = two(); conf["candidates"][1]["verifier"] = {"verdict": "confirmed"}
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(conf))
        self.assertNotEqual(r.returncode, 0); self.assertIn(b"cannot be confirmed", r.stderr)

    def test_agent_evidence_cannot_set_kind(self):
        c = copy.deepcopy(CAND); c["candidates"][0]["evidence"]["kind"] = "hardening"
        doc, rep = self.report(c)                                 # only the validated top-level field decides
        self.assertEqual(doc["findings"][0]["evidence"]["kind"], "vulnerability")
        self.assertNotIn("Hardening notes", rep)

    def test_text_format(self):
        txt = ("audit.target: .\naudit.started-at: 2026-12-13T10:00:00Z\n== candidate\nfile: a.py\nline: 2\ncwe: CWE-614\nseverity: LOW\nkind: hardening\n"
               "rule-id: cookie-secure\ntitle: Session cookie lacks Secure\nevidence.reasoning: r\nevidence.reproduction-evidence: none\n"
               "evidence.validation-limitations: code reading only\n")
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--format", "text"], txt.encode())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(_io.oread(os.path.join(self.audit_dir(), "candidates.json")))["candidates"][0]["kind"], "hardening")


if __name__ == "__main__":
    unittest.main()


class Round9Kind(unittest.TestCase):
    """Closure review round 9 (part B): a hardening note never absorbs a scanner finding; a merged document cannot confirm hardening."""

    def test_hardening_note_does_not_absorb_a_scanner_finding(self):
        import shutil, tempfile
        from alharazin_security import triage as TR
        repo = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, repo, True)
        open(os.path.join(repo, "e.js"), "w").write("x\n" * 12)
        scan = {"id": "scan", "tool": "semgrep", "rule_id": "r", "cwe": "CWE-614", "file": "e.js", "line": 10, "verdict": "needs_validation",
                "severity": "HIGH", "message": "m", "corroborated_by": []}
        note = dict(scan, id="note", tool="sdi-drift-audit", rule_id="cookie", severity="LOW", evidence={"kind": "hardening"})
        doc = {"findings": [scan, note]}
        TR.triage(doc, repo)
        self.assertEqual(sorted(f["id"] for f in doc["findings"]), ["note", "scan"])     # the HIGH scanner finding stays a finding
        self.assertEqual(doc.get("raw_signals") or [], [])

    def test_merged_document_cannot_confirm_hardening(self):
        from alharazin_security.findings import validate
        doc = {"schema": "sdi-findings/1", "run": {}, "tools": [], "coverage_gaps": [], "metrics": {},
               "findings": [{"id": "x", "tool": "sdi-drift-audit", "category": "manual", "rule_id": "r", "cwe": "CWE-307", "file": "a.py", "line": 1, "message": "m",
                             "verdict": "confirmed", "severity": "LOW", "evidence": {"kind": "hardening", "evidence_status": "verified", "evidence_id": "e"}}]}
        self.assertTrue(any("hardening" in e for e in validate(doc)), validate(doc))
