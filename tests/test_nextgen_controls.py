"""Control existence and framework defaults: a hardening note for a control already in place is marked (never removed); exemptions,
disabled controls and vulnerabilities are never treated as covered."""
import os
import shutil
import tempfile
import unittest

from alharazin_security import controls as CT
from alharazin_security.scan import render_report


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)


class Detection(Base):
    def test_django_defaults_and_exemption(self):
        self.w("proj/settings.py", "MIDDLEWARE = [\n  'django.middleware.security.SecurityMiddleware',\n  'django.middleware.csrf.CsrfViewMiddleware',\n]\n")
        self.w("app/views.py", "from django.views.decorators.csrf import csrf_exempt\n\n@csrf_exempt\ndef hook(request):\n    pass\n")
        c = CT.scan_controls(self.d)
        self.assertEqual(c["csrf"]["state"], "framework-default")
        self.assertEqual(c["csrf"]["exemptions"][0]["file"], "app/views.py")
        self.assertEqual(c["security-headers"]["state"], "framework-default")
        self.assertEqual(c["rate-limit"]["state"], "not-found")

    def test_commented_out_middleware_is_disabled_not_present(self):
        self.w("settings.py", "MIDDLEWARE = [\n  # 'django.middleware.csrf.CsrfViewMiddleware',\n]\n")
        self.assertEqual(CT.scan_controls(self.d)["csrf"]["state"], "disabled")

    def test_spring_csrf_disabled_wins_over_default(self):
        self.w("pom.xml", "<artifactId>spring-boot-starter-security</artifactId>\n")
        self.w("src/Sec.java", "http.csrf(AbstractHttpConfigurer::disable);\n")
        self.assertEqual(CT.scan_controls(self.d)["csrf"]["state"], "disabled")

    def test_express_helmet_and_rate_limit(self):
        self.w("server.js", "const helmet = require('helmet');\napp.use(helmet());\nconst rateLimit = require('express-rate-limit');\n")
        c = CT.scan_controls(self.d)
        self.assertEqual((c["security-headers"]["state"], c["rate-limit"]["state"]), ("present", "not-found"))   # an import is not protection
        self.w("server.js", "const helmet = require('helmet');\napp.use(helmet());\nconst rateLimit = require('express-rate-limit');\n"
                            "app.use(rateLimit({ windowMs: 60000 }));\n")
        c = CT.scan_controls(self.d)
        self.assertEqual((c["security-headers"]["state"], c["rate-limit"]["state"]), ("present", "present"))


class Redundancy(Base):
    def setUp(self):
        super().setUp()
        self.w("settings.py", "MIDDLEWARE = ['django.middleware.csrf.CsrfViewMiddleware']\n")
        self.w("app/hooks.py", "@csrf_exempt\ndef hook(r):\n    pass\n")
        self.c = CT.scan_controls(self.d)

    def test_redundant_hardening_is_marked(self):
        r = CT.redundancy({"kind": "hardening", "cwe": "CWE-352", "file": "app/views.py"}, self.c)
        self.assertTrue(r["redundant"])
        self.assertEqual(r["control_evidence"][0]["file"], "settings.py")

    def test_exempt_function_is_not_redundant_but_its_neighbour_is(self):
        self.assertFalse(CT.redundancy({"kind": "hardening", "cwe": "CWE-352", "file": "app/hooks.py", "line": 2}, self.c)["redundant"])
        self.assertFalse(CT.redundancy({"kind": "hardening", "cwe": "CWE-352", "file": "app/hooks.py"}, self.c)["redundant"])  # line unknown
        self.w("app/hooks.py", "@csrf_exempt\ndef hook(r):\n    pass\n\n\n\n\n\n\ndef other(r):\n    pass\n")
        c = CT.scan_controls(self.d)
        self.assertTrue(CT.redundancy({"kind": "hardening", "cwe": "CWE-352", "file": "app/hooks.py", "line": 10}, c)["redundant"])

    def test_vulnerabilities_are_never_touched(self):
        self.assertEqual(CT.redundancy({"kind": "vulnerability", "cwe": "CWE-352", "file": "app/views.py"}, self.c), {})

    def test_not_found_control_is_not_redundant(self):
        self.assertFalse(CT.redundancy({"kind": "hardening", "cwe": "CWE-307", "file": "a.py"}, self.c)["redundant"])

    def test_report_lists_redundant_notes_separately_and_keeps_them(self):
        def f(i, red):
            ev = {"kind": "hardening"}
            if red:
                ev["redundancy"] = CT.redundancy({"kind": "hardening", "cwe": "CWE-352", "file": "app/views.py"}, self.c)
            return {"id": i, "tool": "manual", "category": "manual", "rule_id": "r", "cwe": "CWE-352" if red else "CWE-307",
                    "severity": "LOW", "file": "app/views.py", "line": 1, "message": "m" + i, "verdict": "needs_validation",
                    "corroborated_by": [], "evidence": ev}
        doc = {"metrics": {"by_category": {}, "unique_issues": 2, "total": 2, "corroborated": 0, "rejected": 0, "cwe_top25_2025_hits": 0,
                           "owasp_top10_2021": {}}, "run": {"target": "t"}, "tools": [], "findings": [f("a", True), f("b", False)],
               "coverage_gaps": []}
        md = render_report(doc)
        self.assertIn("## Hardening notes, not vulnerabilities (1)", md)
        self.assertIn("## Hardening notes the existing control appears to cover (1)", md)
        self.assertIn("csrf framework-default at `settings.py:1`", md)
        self.assertIn("ma", md)


if __name__ == "__main__":
    unittest.main()
