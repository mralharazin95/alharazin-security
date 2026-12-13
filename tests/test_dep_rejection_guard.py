"""Maturity round: a review may reject a dependency advisory only with an applicability reason (bench4 go-a2); round 2 of the independent
review showed "unpatched" matched "patched" and manual dependency-CWE findings bypassed the category check."""
import unittest

from alharazin_security.auditio import dep_rejection_blocked as B


class Guard(unittest.TestCase):
    def test_applicability_reasons_allow_rejection(self):
        for r in ("version 2.4.1 is not affected", "package not used anywhere", "dev-only dependency", "wrong package: different ecosystem"):
            self.assertFalse(B({"category": "dependencies"}, r), r)

    def test_no_reason_or_unknown_reachability_keeps_it_open(self):
        for r in ("", "low severity", "Unpatched, reachability unknown", "not yet patched upstream", "reachability is unknown",
                  "version 1.0 is not fixed", "Installed 1.0 is affected, fixed in 2.0",
                  "Vulnerable at runtime, not dev-only"):
            self.assertTrue(B({"category": "dependencies"}, r), r)

    def test_manual_finding_with_a_dependency_cwe_is_guarded_too(self):
        self.assertTrue(B({"category": "manual", "cwe": "CWE-1395"}, "looks fine"))
        self.assertFalse(B({"category": "sast", "cwe": "CWE-89"}, "looks fine"))


    def test_a_submitted_rejected_candidate_with_a_dependency_cwe_stays_open(self):
        # MR3 (Codex R3): the guard applied to reviews only, not to candidates submitted as rejected
        from alharazin_security import auditemit as E
        doc, _, _ = E.build_document({"audit": {"target": "."}, "candidates": [{"file": "go.mod", "line": 3, "cwe": "CWE-1395", "severity": "HIGH", "title": "old jwt",
                                                    "rule_id": "dep", "verifier": {"verdict": "rejected", "reject_reason": "unpatched"}}]})
        self.assertEqual(doc["findings"][0]["verdict"], "needs_validation")


    def test_the_standalone_skill_emitter_applies_the_same_guard(self):
        import importlib.util, os
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills", "alharazin-security-audit", "scripts", "emit_findings.py")
        spec = importlib.util.spec_from_file_location("emit_findings_sa", p); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        self.assertTrue(m._DEP_NO.search("unpatched") and not m._DEP_OK.search("low severity"))
        self.assertTrue(m._DEP_OK.search("version 2.4.1 is not affected") and not m._DEP_NO.search("version 2.4.1 is not affected"))


if __name__ == "__main__":
    unittest.main()
