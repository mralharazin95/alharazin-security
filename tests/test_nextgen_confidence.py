"""Severity and confidence are separate for needs_validation records (owner decision 2026-12-13); confidence never changes a verdict."""
import unittest

from alharazin_security.adapters import _finish, confidence_of
from alharazin_security.findings import NFinding
from alharazin_security.scan import render_report


def nf(cat, tool, conf=None, sev="HIGH"):
    return NFinding("id-" + tool, tool, cat, "R1", "CWE-78", sev, "a.py", 3, "msg", evidence=({"confidence": conf} if conf else {}))


class Confidence(unittest.TestCase):
    def test_vocabulary(self):
        self.assertEqual(confidence_of(nf("sast", "bandit", "LOW")), "low")
        self.assertEqual(confidence_of(nf("sast", "semgrep")), "unknown")
        self.assertEqual(confidence_of(nf("secrets", "gitleaks")), "pattern-match")
        self.assertEqual(confidence_of(nf("dependencies", "osv-scanner")), "advisory-match")
        self.assertEqual(confidence_of(nf("sast", "bandit", "certain!")), "unknown")      # unrecognised tool values are not invented upwards

    def test_finish_sets_it_and_keeps_verdict_and_severity(self):
        f = _finish(nf("sast", "bandit", "LOW", "CRITICAL"))
        self.assertEqual((f.severity, f.verdict, f.evidence["confidence"]), ("CRITICAL", "needs_validation", "low"))

    def test_report_shows_both(self):
        f = _finish(nf("sast", "bandit", "LOW", "HIGH")).to_dict()
        doc = {"metrics": {"by_category": {}, "unique_issues": 1, "total": 1, "corroborated": 0, "rejected": 0, "cwe_top25_2025_hits": 0,
                           "owasp_top10_2021": {}}, "run": {"target": "t"}, "tools": [], "findings": [f], "coverage_gaps": []}
        md = render_report(doc)
        self.assertIn("[HIGH, confidence low]", md)
        self.assertIn("Neither confirms it", md)


if __name__ == "__main__":
    unittest.main()
