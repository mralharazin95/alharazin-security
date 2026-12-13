"""The parity documents stay honest and reproducible: the appendix matches the scorer, every pinned upstream file is mapped, and nothing claims parity."""
import json, os, re, sys, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "bench"))
from alharazin_security import _io
import parity_score
P = os.path.join(ROOT, "docs", "remediation", "parity")
FILES = ("AI-AND-LLM ATTACK-CLASSES CLIENT-SIDE CLOUD-AND-DEPLOYMENT DATA-ISOLATION-AND-LIFECYCLE DESKTOP-MOBILE-AND-LOCAL-IPC HUNTING MEMORY-SAFETY-AND-BINARY "
         "PROTOCOLS-RPC-AND-MESSAGING RECONNAISSANCE RESOURCE-EXHAUSTION-AND-AVAILABILITY SUPPLY-CHAIN-AND-RELEASE VALIDATION-AND-REPORTING WEB-PROTOCOL-AND-AUTH").split()


class Parity(unittest.TestCase):
    def test_all_fourteen_upstream_files_are_mapped(self):
        m = _io.oread(os.path.join(P, "PARITY_MATRIX.md"))
        self.assertEqual(len(FILES), 14)
        for f in FILES:
            self.assertIn(f + ".md", m)

    def test_no_parity_or_verified_claim(self):
        m = _io.oread(os.path.join(P, "PARITY_MATRIX.md"))
        self.assertIn("NOT PARITY", m); self.assertNotRegex(m, r"\| VERIFIED")
        self.assertIn("c1c8a8c1471069fb0e188eeaff69b8e8db6564a8", m)

    def test_appendix_matches_the_scorer(self):
        a = _io.oread(os.path.join(P, "CLASS_LEVEL_APPENDIX.md"))
        rows = parity_score.score()
        self.assertEqual(len(rows), 153)
        self.assertEqual(a.count("| GAP |"), sum(1 for r in rows if r[3] < 0.5))

    def test_pinned_commit_matches_pins(self):
        pins = _io.jload(os.path.join(ROOT, "bench", "pins.json"))
        self.assertIn("c1c8a8c1471069fb0e188eeaff69b8e8db6564a8", json.dumps(pins))


if __name__ == "__main__":
    unittest.main()
