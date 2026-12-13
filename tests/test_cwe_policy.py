"""Independent positive/negative cases for the CWE policy (exact vs related vs different) and for annotate's compatibility promises."""
import unittest
from alharazin_security import cwe as C


class Relation(unittest.TestCase):
    def test_exact(self):
        for a, b in (("CWE-89", "CWE-89"), ("cwe-79", "CWE-79"), ("CWE-1336", "1336")):
            self.assertEqual(C.relation(a, b), "exact", (a, b))

    def test_related_pairs(self):
        for a, b in (("CWE-1336", "CWE-96"), ("CWE-639", "CWE-862"), ("CWE-78", "CWE-88"), ("CWE-22", "CWE-23"), ("CWE-611", "CWE-776"),
                     ("CWE-798", "CWE-259"), ("CWE-915", "CWE-1321")):
            self.assertEqual(C.relation(a, b), "related", (a, b))

    def test_different_pairs(self):
        for a, b in (("CWE-89", "CWE-79"), ("CWE-22", "CWE-918"), ("CWE-502", "CWE-78"), ("CWE-639", "CWE-89"), ("CWE-400", "CWE-918"),
                     ("", "CWE-79"), (None, None), ("CWE-89", "")):
            self.assertEqual(C.relation(a, b), "different", (a, b))

    def test_every_group_member_is_well_formed(self):
        for g, ms in C._GROUPS.items():
            for m in ms:
                self.assertRegex(m, r"^CWE-\d+$", g)


class Annotate(unittest.TestCase):
    def test_never_changes_cwe_or_id(self):
        f = {"id": "abc", "tool": "bandit", "rule_id": "B607", "cwe": "CWE-78"}
        C.annotate(f)
        self.assertEqual((f["id"], f["cwe"]), ("abc", "CWE-78"))
        info = f["evidence"]["cwe_classification"]
        self.assertEqual(info["policy_reading"]["cwe"], "CWE-426"); self.assertTrue(info["policy_reading"]["uncertain"])
        self.assertTrue(info["basis"].startswith("tool-published"))

    def test_agent_cwe_is_marked_inferred(self):
        f = C.annotate({"id": "x", "tool": "sdi-drift-audit", "rule_id": "r", "cwe": "CWE-639"})
        self.assertTrue(f["evidence"]["cwe_classification"]["basis"].startswith("agent-asserted"))
        self.assertIn("authz", f["evidence"]["cwe_classification"]["groups"])


if __name__ == "__main__":
    unittest.main()
