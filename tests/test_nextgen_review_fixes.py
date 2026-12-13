"""Regression tests for the Codex orchestrator review: dependency graphs (DP-01..05), resolver trees, framework installed-vs-applied (FW-01),
byte-safe differential selection (DF-01) and parser worst-case runtime (DP-06)."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from alharazin_security import deps as D
from alharazin_security import frameworks as F
from alharazin_security import passes as P
from alharazin_security import unitreview as U

CARGO_TWO = '''[[package]]
name = "app"
version = "1.0.0"
dependencies = [
 "parent",
]

[[package]]
name = "parent"
version = "1.0.0"
source = "registry+x"
dependencies = [
 "leaf 2.0.0",
]

[[package]]
name = "leaf"
version = "1.0.0"
source = "registry+x"

[[package]]
name = "leaf"
version = "2.0.0"
source = "registry+x"
'''


class Deps(unittest.TestCase):
    def test_versioned_nodes_never_fabricate_a_path(self):
        g = D._lock_graph(CARGO_TWO, "cargo")
        self.assertEqual(D.graph_paths(g, ["app@1.0.0"], "leaf", "2.0.0"), [["app@1.0.0", "parent@1.0.0", "leaf@2.0.0"]])
        self.assertEqual(D.graph_paths(g, ["app@1.0.0"], "leaf", "1.0.0"), [])

    def test_unqualified_edge_to_a_name_with_several_versions_is_ambiguous(self):
        g = D._lock_graph(CARGO_TWO.replace('"leaf 2.0.0"', '"leaf"'), "cargo")
        self.assertIn("_ambiguous", g)
        self.assertEqual(D.graph_paths(g, ["app@1.0.0"], "leaf", "2.0.0"), [])

    def test_malformed_cargo_entry_does_not_raise(self):
        g = D._lock_graph('[[package]]\nname = "a"\nversion = "1"\ndependencies = [" "]\n', "cargo")
        self.assertEqual(g["a@1"][1], [])

    def test_gradle_project_lines_and_constraints(self):
        tree = ("runtimeClasspath\n"
                "+--- org.a:sib:1.0\n"
                "+--- project :lib\n"
                "|    \\--- org.b:child:2.0\n"
                "\\--- org.b:child:2.0 (c)\n")
        self.assertEqual(D.tree_paths(tree, "org.b:child", "2.0"), [["project :lib", "org.b:child@2.0"]])
        self.assertEqual(D.tree_paths("x\n\\--- org.c:only:1.0 (c)\n", "org.c:only", "1.0"), [])

    def test_remediation_does_not_say_blocked_when_fixes_exist_or_or_later(self):
        r = D.remediation({"upgrade_to": None, "fixed_versions": ["2.0"], "relationship": "direct"})
        self.assertEqual(r["remediation_feasibility"], "needs-review")
        self.assertNotIn("or later", D.remediation({"upgrade_to": "2.0", "relationship": "direct"})["remediation"])

    def test_advisory_units_one_per_observation(self):
        recs = [{"category": "dependencies", "id": "g", "file": "f", "evidence": {"package": "p", "observations": [{"ids": ["CVE-1", "GHSA-x"]}]}}]
        u = D.advisory_units(recs)
        self.assertEqual(len(u), 1)
        self.assertEqual((u[0]["advisory"], u[0]["aliases"]), ("GHSA-x", ["CVE-1", "GHSA-x"]))


class Frameworks(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_declared_package_is_installed_not_present(self):
        with open(os.path.join(self.d, "package.json"), "w") as fh:
            fh.write('{"dependencies": {"express": "4", "express-rate-limit": "7"}}')
        self.assertEqual(F.scan(self.d)["matrix"]["express"]["rate-limit"]["state"], "installed")
        with open(os.path.join(self.d, "server.js"), "w") as fh:
            fh.write("app.use(rateLimit({ windowMs: 60000 }));\n")
        self.assertEqual(F.scan(self.d)["matrix"]["express"]["rate-limit"]["state"], "present")


class Differential(unittest.TestCase):
    def test_subdirectory_review_root_and_byte_exact_names(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=d, check=True, capture_output=True)
        g("init", "-q")
        os.makedirs(os.path.join(d, "sub"))
        for f in ("sub/a.py", "top.py", "sub/cr\rname.py"):
            with open(os.path.join(d, f), "w") as fh:
                fh.write("x = 1\n")
        g("add", "-A"); g("commit", "-qm", "base")
        for f in ("sub/a.py", "top.py", "sub/cr\rname.py"):
            with open(os.path.join(d, f), "a") as fh:
                fh.write("y = 2\n")
        g("commit", "-qam", "head")
        self.assertEqual(U.changed_files(os.path.join(d, "sub"), "HEAD~1", "HEAD"), ["a.py", "cr\rname.py"])


class Runtime(unittest.TestCase):
    """DP-06: inputs that were superlinear stay fast (generous bounds; the old code needed ~80 ms for 400 characters and grew 8x per doubling)."""
    def timed(self, fn):
        t0 = time.perf_counter()
        fn()
        return time.perf_counter() - t0

    def test_parsers_on_adversarial_text(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "a.js"), "w") as fh:
            fh.write("public " + " " * 20000 + "x\n")
        with open(os.path.join(d, "requirements.txt"), "w") as fh:
            fh.write("django\n" + "\n" * 50000)
        self.assertLess(self.timed(lambda: P.lifecycle(d, {"source_paths": ["a.js"], "entry_points_ast": []})), 2.0)
        self.assertLess(self.timed(lambda: F.scan(d)), 2.0)
        self.assertLess(self.timed(lambda: D.tree_paths("a" * 50000 + "\n" + ("+--- " + "b" * 2000 + "\n") * 200, "g:a", "1")), 2.0)


if __name__ == "__main__":
    unittest.main()
