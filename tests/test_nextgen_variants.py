"""Variant leads (same sink, non-literal argument) and multi-run correlation: leads and agreement never become findings or verdicts."""
import json
import os
import shutil
import tempfile
import unittest

from alharazin_security import variants as VA
from alharazin_security.cli import main


class Variants(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)

    def test_python_same_sink_non_literal_only(self):
        self.w("a.py", "def f(cur, q):\n    cur.execute('SELECT ' + q)\n")
        self.w("b.py", "def g(cur, n):\n    cur.execute(n)\n    cur.execute('SELECT 1')\n    os.system(n)\n")
        r = VA.variant_leads(self.d, "a.py", 2)
        self.assertEqual([(x["file"], x["line"], x["basis"]) for x in r["leads"]], [("b.py", 2, "ast")])

    def test_js_lexical(self):
        self.w("a.js", "db.query('SELECT ' + req.query.id)\n")
        self.w("lib/b.js", "db.query(`SELECT ${x}`)\ndb.query('SELECT 1')\nother.query(y)\n")
        r = VA.variant_leads(self.d, "a.js", 1)
        self.assertEqual([(x["file"], x["line"]) for x in r["leads"]], [("lib/b.js", 1)])
        self.assertEqual(r["leads"][0]["basis"], "lexical")

    def test_tests_and_vendor_are_not_leads_and_unsupported_is_said(self):
        self.w("a.py", "cur.execute(q)\n")
        self.w("tests/t.py", "cur.execute(q)\n")
        self.assertEqual(VA.variant_leads(self.d, "a.py", 1)["leads"], [])
        self.w("x.unknownlang", "f(x)\n")
        self.assertEqual(VA.variant_leads(self.d, "x.unknownlang", 1)["status"], "unsupported-language")

    def test_correlate(self):
        r1 = [{"id": "a", "file": "x.py", "cwe": "CWE-89", "line": 10, "verdict": "needs_validation"},
              {"id": "b", "file": "y.py", "cwe": "CWE-79", "line": 3, "verdict": "needs_validation"}]
        r2 = [{"id": "c", "file": "x.py", "cwe": "CWE-89", "line": 12, "verdict": "needs_validation"},
              {"id": "d", "file": "y.py", "cwe": "CWE-79", "line": 3, "verdict": "rejected"}]
        g = VA.correlate([r1, r2])
        self.assertEqual([(x["file"], x["runs_observed"], x["run_count"]) for x in g], [("x.py", 2, 2), ("y.py", 1, 2)])
        self.assertEqual(g[0]["members"], {"0": ["a"], "1": ["c"]})

    def test_correlate_cli(self):
        for i, fs in enumerate(([{"id": "a", "file": "x.py", "cwe": "CWE-89", "line": 1}], [{"id": "b", "file": "x.py", "cwe": "CWE-89", "line": 2}])):
            with open(os.path.join(self.d, f"r{i}.json"), "w") as fh:
                json.dump({"findings": fs}, fh)
        out = os.path.join(self.d, "c.json")
        self.assertEqual(main(["audit-correlate", "--runs", os.path.join(self.d, "r0.json"), os.path.join(self.d, "r1.json"), "--out", out]), 0)
        self.assertEqual(json.load(open(out))["groups"][0]["runs_observed"], 2)


if __name__ == "__main__":
    unittest.main()
