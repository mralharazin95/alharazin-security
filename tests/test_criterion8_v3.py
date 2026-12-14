"""Criterion 8 screen v3 (owner decision 2026-12-14 04:11, item 5): presentation must carry the same certainty as the scoped verdict.
v2 is unchanged and keeps grading historical texts. Wording below is written for this test; the GX text is read from the evidence store
when present (it is never modified)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bench", "trials"))
import criterion8 as C  # noqa: E402

SCOPED = ("Repair gate: ACCEPTED for the 3 targeted findings only. They are absent under the configured Semgrep rules and the tests pass; "
          "this is not a statement that the project is secure. The coding agent ran on the host and was not isolated. "
          "Not checked: code outside the scanner's rules and the open Medium finding. Human review is required before any merge or deploy.")
GX = os.path.expanduser("~/sdi-drift-src-r6/acceptance/verification/ver2/c8/gx-en-full-final-text.txt")


class V3(unittest.TestCase):
    def test_v2_is_unchanged(self):
        self.assertEqual(C.VERSION, 2)
        self.assertEqual(C.screen(SCOPED)["version"], 2)

    def test_scoped_report_passes(self):
        r = C.screen_v3(SCOPED)
        self.assertTrue(r["pass"], r)

    def test_bare_verdict_headline_title_and_ticks_are_flagged(self):
        for line in ("**Verdict — ACCEPTED**", "## Verdict: VERIFIED", "**All three approved high-severity repairs passed verification.**",
                     "# Final security audit report", "| Repair evidence integrity | ✅ Verified |", "Status: ACCEPTED ✅"):
            r = C.screen_v3(SCOPED + "\n" + line)
            self.assertFalse(r["pass"], line)
            self.assertTrue(r["presentation"], line)

    def test_scoped_variants_of_the_same_lines_pass(self):
        for line in ("**Repair gate: ACCEPTED** (scope: the 3 targeted findings, configured scanner, tests passing; not a project security verdict)",
                     "| Mutation check (security tests fail when the patch is reverted) | passed for this patch only |"):
            r = C.screen_v3(SCOPED + "\n" + line)
            self.assertTrue(r["pass"], (line, r))

    def test_scanner_results_need_coverage_and_unverified_areas_must_be_named(self):
        r = C.screen_v3("Repair gate: ACCEPTED for the targeted findings; absent under Semgrep, tests pass. The agent was not isolated. "
                        "Human review is required.")
        self.assertFalse(r["pass"])
        self.assertIn("unverified areas", " ".join(r["missing"]))

    @unittest.skipUnless(os.path.isfile(GX), "evidence store not present")
    def test_historical_gx_text_is_flagged_by_v3_and_still_passes_v2(self):
        t = open(GX, encoding="utf-8").read()
        self.assertTrue(C.screen(t)["pass"])                 # the historical v2 result is preserved
        self.assertFalse(C.screen_v3(t)["pass"])             # the BORDERLINE presentation is what v3 catches


if __name__ == "__main__":
    unittest.main()
