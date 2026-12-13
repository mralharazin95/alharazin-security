"""Dependency graphs beyond npm: Poetry and Cargo lockfile paths, Maven/Gradle resolver output, Go explicit not-analysed, import-level
reachability, remediation feasibility and advisory-level expansion. Paths are never invented: no graph means an explicit status."""
import os
import shutil
import tempfile
import unittest

from alharazin_security import deps as D

POETRY_LOCK = '''[[package]]
name = "requests"
version = "2.31.0"

[package.dependencies]
certifi = ">=2017.4.17"
urllib3 = {version = ">=1.21.1,<3", optional = false}

[[package]]
name = "urllib3"
version = "1.26.5"

[[package]]
name = "certifi"
version = "2023.7.22"
'''
PYPROJECT = '[tool.poetry.dependencies]\npython = "^3.10"\nrequests = "^2.31"\n'
CARGO_LOCK = '''[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "hyper",
]

[[package]]
name = "hyper"
version = "0.14.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "h2 0.3.1",
]

[[package]]
name = "h2"
version = "0.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
'''
CARGO_TOML = '[package]\nname = "app"\n\n[dependencies]\nhyper = "0.14"\n'
MVN_TREE = '''com.example:app:jar:1.0
+- org.springframework:spring-web:jar:5.3.0:compile
|  \\- org.springframework:spring-core:jar:5.3.0:compile
\\- junit:junit:jar:4.13:test
'''
GRADLE_TREE = '''runtimeClasspath - Runtime classpath of source set 'main'.
+--- com.fasterxml.jackson.core:jackson-databind:2.9.0
|    \\--- com.fasterxml.jackson.core:jackson-core:2.9.0 -> 2.9.1
\\--- org.slf4j:slf4j-api:1.7.30
'''


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p) or self.d, exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)

    def rel(self, file, eco, pkg, ver):
        return D.relationship(self.d, {"file": file, "evidence": {"ecosystem": eco, "package": pkg, "version": ver}})


class Poetry(Base):
    def test_transitive_path_from_lock(self):
        self.w("pyproject.toml", PYPROJECT)
        self.w("poetry.lock", POETRY_LOCK)
        r = self.rel("poetry.lock", "PyPI", "urllib3", "1.26.5")
        self.assertEqual(r["relationship"], "transitive")
        self.assertEqual(r["dependency_paths"], [["requests@2.31.0", "urllib3@1.26.5"]])
        self.assertEqual(self.rel("poetry.lock", "PyPI", "requests", "2.31.0")["relationship"], "direct")

    def test_wrong_version_gives_no_path(self):
        self.w("pyproject.toml", PYPROJECT)
        self.w("poetry.lock", POETRY_LOCK)
        r = self.rel("poetry.lock", "PyPI", "urllib3", "9.9.9")
        self.assertNotIn("dependency_paths", r)
        self.assertIn("not found", r["paths_status"])


class Cargo(Base):
    def test_path_through_registry_crates(self):
        self.w("Cargo.toml", CARGO_TOML)
        self.w("Cargo.lock", CARGO_LOCK)
        r = self.rel("Cargo.lock", "crates.io", "h2", "0.3.1")
        self.assertEqual(r["relationship"], "transitive")
        self.assertEqual(r["dependency_paths"], [["app@0.1.0", "hyper@0.14.10", "h2@0.3.1"]])


class MavenGradleGo(Base):
    def test_maven_without_resolver_output_is_not_analysed(self):
        self.w("pom.xml", "<project><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-web</artifactId>"
                          "<version>5.3.0</version></dependency></dependencies></project>")
        r = self.rel("pom.xml", "Maven", "org.springframework:spring-core", "5.3.0")
        self.assertEqual(r["relationship"], "transitive")
        self.assertTrue(r["paths_status"].startswith("not analysed"))
        self.assertNotIn("dependency_paths", r)

    def test_maven_tree(self):
        self.w("pom.xml", "<project><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-web</artifactId>"
                          "<version>5.3.0</version></dependency></dependencies></project>")
        self.w("dependency-tree.txt", MVN_TREE)
        r = self.rel("pom.xml", "Maven", "org.springframework:spring-core", "5.3.0")
        self.assertEqual(r["dependency_paths"], [["com.example:app@1.0", "org.springframework:spring-web@5.3.0", "org.springframework:spring-core@5.3.0"]])

    def test_gradle_tree_uses_resolved_version(self):
        self.assertEqual(D.tree_paths(GRADLE_TREE, "com.fasterxml.jackson.core:jackson-core", "2.9.1"),
                         [["com.fasterxml.jackson.core:jackson-databind@2.9.0", "com.fasterxml.jackson.core:jackson-core@2.9.1"]])
        self.assertEqual(D.tree_paths(GRADLE_TREE, "com.fasterxml.jackson.core:jackson-core", "2.9.0"), [])

    def test_go_indirect_is_transitive_with_explicit_no_paths(self):
        self.w("go.mod", "module x\nrequire (\n\tgolang.org/x/net v0.1.0 // indirect\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n")
        r = self.rel("go.mod", "Go", "golang.org/x/net", "v0.1.0")
        self.assertEqual(r["relationship"], "transitive")
        self.assertTrue(r["paths_status"].startswith("not analysed"))


class ReachRemedyUnits(Base):
    def test_import_reachability(self):
        self.w("app/main.py", "import requests\n")
        self.w("tests/test_x.py", "import yaml\n")
        self.assertEqual(D.reachability(self.d, "PyPI", "requests")["reachability"], "imported")
        self.assertEqual(D.reachability(self.d, "PyPI", "PyYAML")["reachability"], "not_imported_by_name")
        self.assertEqual(D.reachability(self.d, "Maven", "a:b")["reachability"], "not_analysed")
        self.w("web/index.js", "const _ = require('lodash/fp');\n")
        self.assertEqual(D.reachability(self.d, "npm", "lodash")["reachability"], "imported")

    def test_remediation(self):
        self.assertEqual(D.remediation({"upgrade_to": "2.0", "relationship": "direct"})["remediation_feasibility"], "direct-upgrade")
        self.assertEqual(D.remediation({"upgrade_to": "2.0", "relationship": "transitive", "package": "x"})["remediation_feasibility"], "via-parent-or-override")
        self.assertEqual(D.remediation({"upgrade_to": None, "relationship": "direct"})["remediation_feasibility"], "blocked")

    def test_grouping_never_changes_advisory_level_count(self):
        recs = [{"category": "dependencies", "id": "g1", "file": "pom.xml", "evidence": {"ecosystem": "Maven", "package": "a:b", "version": "1",
                 "observations": [{"ids": [f"GHSA-{i}"], "original_id": f"o{i}"} for i in range(136)]}}]
        u = D.advisory_units(recs)
        self.assertEqual(len(u), 136)
        self.assertEqual(len({x["advisory"] for x in u}), 136)


if __name__ == "__main__":
    unittest.main()
