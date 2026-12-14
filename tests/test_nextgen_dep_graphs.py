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

    def test_unrelated_resolver_output_is_rejected(self):
        self.w("pom.xml", "<project><groupId>org.other</groupId><artifactId>svc</artifactId><dependencies><dependency><groupId>org.springframework</groupId>"
                          "<artifactId>spring-web</artifactId><version>5.3.0</version></dependency></dependencies></project>")
        self.w("dependency-tree.txt", MVN_TREE)
        r = self.rel("pom.xml", "Maven", "org.springframework:spring-core", "5.3.0")
        self.assertNotIn("dependency_paths", r)
        self.assertIn("resolver_output_rejected", r)

    def test_maven_tree(self):
        self.w("pom.xml", "<project><groupId>com.example</groupId><artifactId>app</artifactId><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-web</artifactId>"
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


class GoGraphAndSymbols(Base):
    def test_go_paths_from_saved_graph(self):
        self.w("go.mod", "module example.com/app\nrequire (\n\tgithub.com/a/b v1.0.0\n\tgolang.org/x/net v0.1.0 // indirect\n)\n")
        self.w("go-mod-graph.txt", "example.com/app github.com/a/b@v1.0.0\ngithub.com/a/b@v1.0.0 golang.org/x/net@v0.1.0\n")
        r = self.rel("go.mod", "Go", "golang.org/x/net", "v0.1.0")
        self.assertEqual(r["dependency_paths"], [["example.com/app", "github.com/a/b@v1.0.0", "golang.org/x/net@v0.1.0"]])
        self.assertEqual(self.rel("go.mod", "Go", "golang.org/x/net", "v9.9.9").get("dependency_paths"), None)

    def test_symbol_level_reachability(self):
        self.w("app/main.py", "import yaml\nyaml.safe_dump({})\n")
        r = D.symbol_reachability(self.d, ["yaml.load"], ["app/main.py"])
        self.assertEqual(r["reachability"], "imported-symbol-not-referenced")
        self.w("app/main.py", "import yaml\nyaml.load(data)\n")
        self.assertEqual(D.symbol_reachability(self.d, ["yaml.load"], ["app/main.py"])["reachability"], "symbol-referenced")
        self.assertEqual(D.symbol_reachability(self.d, [], ["app/main.py"]), {})

    def test_comparator_support_is_explicit(self):
        self.assertIn("semver", D.comparator("npm", "1.2.3"))
        self.assertTrue(D.comparator("Maven", "1.0.RELEASE").startswith("unverified"))
        self.assertTrue(D.comparator("Debian", "1:2.3-4").startswith("unverified"))
        vuln = {"affected": [{"package": {"name": "golang.org/x/net"}, "ecosystem_specific": {"imports": [{"symbols": ["Parse", "Tokenizer.Next"]}]}}]}
        self.assertEqual(D.observation(["GO-1"], [], "HIGH", "", [vuln], "golang.org/x/net")["symbols"], ["Parse", "Tokenizer.Next"])


class ReachRemedyUnits(Base):
    def test_import_reachability(self):
        self.w("app/main.py", "import requests\n")
        self.w("tests/test_x.py", "import yaml\n")
        self.assertEqual(D.reachability(self.d, "PyPI", "requests")["reachability"], "imported")
        self.assertEqual(D.reachability(self.d, "PyPI", "PyYAML")["reachability"], "not_imported_by_name")   # only in tests/: ignored
        self.w("app/cfg.py", "import yaml\n")
        self.assertEqual(D.reachability(self.d, "PyPI", "PyYAML")["reachability"], "imported")           # known import name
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



class IndependentReviewM14toM19(Base):
    """Independent review of 8dec0f0, findings M-14..M-19: each test reproduces the reviewer's counterexample and failed before the fix."""

    # M-14: a saved `go mod graph` must belong to THIS module; paths are minimum-version requirement edges, not selected versions
    GO_MOD = "module example.com/app\nrequire (\n\tgithub.com/a/b v1.0.0\n\tgolang.org/x/net v0.1.0 // indirect\n)\n"

    def test_m14_go_graph_of_another_module_is_rejected(self):
        self.w("go.mod", self.GO_MOD)
        self.w("go-mod-graph.txt", "example.com/other github.com/a/b@v1.0.0\ngithub.com/a/b@v1.0.0 golang.org/x/net@v0.1.0\n")
        r = self.rel("go.mod", "Go", "golang.org/x/net", "v0.1.0")
        self.assertNotIn("dependency_paths", r)
        self.assertIn("resolver_output_rejected", r)

    def test_m14_go_graph_with_a_second_main_module_is_rejected(self):
        self.w("go.mod", self.GO_MOD)
        self.w("go-mod-graph.txt", "example.com/app github.com/a/b@v1.0.0\nexample.com/other golang.org/x/net@v0.1.0\n")
        r = self.rel("go.mod", "Go", "golang.org/x/net", "v0.1.0")
        self.assertNotIn("dependency_paths", r)
        self.assertIn("resolver_output_rejected", r)

    def test_m14_go_paths_are_labelled_minimum_version_edges(self):
        self.w("go.mod", self.GO_MOD)
        self.w("go-mod-graph.txt", "example.com/app github.com/a/b@v1.0.0\ngithub.com/a/b@v1.0.0 golang.org/x/net@v0.1.0\n")
        r = self.rel("go.mod", "Go", "golang.org/x/net", "v0.1.0")
        self.assertEqual(r["dependency_paths"], [["example.com/app", "github.com/a/b@v1.0.0", "golang.org/x/net@v0.1.0"]])
        self.assertIn("minimum-version", r["paths_status"])

    # M-15: every project section of the Maven tree must be this pom; groupId is inherited only from <parent>
    POM_APP = ("<project><groupId>com.example</groupId><artifactId>app</artifactId><dependencies><dependency><groupId>org.springframework</groupId>"
               "<artifactId>spring-web</artifactId><version>5.3.0</version></dependency></dependencies></project>")

    def test_m15_tree_with_an_unrelated_second_project_is_rejected(self):
        self.w("pom.xml", self.POM_APP)
        self.w("dependency-tree.txt", MVN_TREE + "org.other:svc:jar:2.0\n\\- org.evil:bad:jar:1.0:compile\n")
        r = self.rel("pom.xml", "Maven", "org.evil:bad", "1.0")
        self.assertNotIn("dependency_paths", r)
        self.assertIn("resolver_output_rejected", r)

    def test_m15_group_id_is_inherited_from_parent_never_from_a_dependency(self):
        self.w("pom.xml", '<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>com.example</groupId><artifactId>parent</artifactId>'
                          "<version>1</version></parent><artifactId>app</artifactId><dependencies><dependency><groupId>org.springframework</groupId>"
                          "<artifactId>spring-web</artifactId><version>5.3.0</version></dependency></dependencies></project>")
        self.w("dependency-tree.txt", MVN_TREE)
        r = self.rel("pom.xml", "Maven", "org.springframework:spring-core", "5.3.0")
        self.assertEqual(r.get("dependency_paths"), [["com.example:app@1.0", "org.springframework:spring-web@5.3.0", "org.springframework:spring-core@5.3.0"]])
        self.w("dependency-tree.txt", "org.springframework:app:jar:1.0\n\\- org.evil:bad:jar:1.0:compile\n")
        r = self.rel("pom.xml", "Maven", "org.evil:bad", "1.0")
        self.assertNotIn("dependency_paths", r)
        self.assertIn("resolver_output_rejected", r)

    # M-16: Cargo source identity; Poetry directness only when the declared constraint admits the locked version
    CARGO_DUP = ('[[package]]\nname = "app"\nversion = "1"\ndependencies = [\n "%s",\n]\n\n'
                 '[[package]]\nname = "x"\nversion = "1.0"\nsource = "registry+a"\n\n[[package]]\nname = "x"\nversion = "1.0"\nsource = "registry+b"\n')

    def test_m16_cargo_unqualified_edge_to_duplicate_sources_is_ambiguous(self):
        g = D._lock_graph(self.CARGO_DUP % "x", "cargo")
        self.assertIn("_ambiguous", g)
        self.assertEqual(D.graph_paths(g, ["app@1"], "x", "1.0"), [])

    def test_m16_cargo_source_qualified_edge_keeps_source_identity(self):
        g = D._lock_graph(self.CARGO_DUP % "x 1.0 (registry+b)", "cargo")
        self.assertEqual(D.graph_paths(g, ["app@1"], "x", "1.0"), [["app@1", "x@1.0 (registry+b)"]])

    def test_m16_poetry_direct_only_when_the_constraint_admits_the_locked_version(self):
        self.w("poetry.lock", '[[package]]\nname = "a"\nversion = "2.0"\n')
        self.w("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.10"\na = "1.0"\n')
        self.assertNotEqual(self.rel("poetry.lock", "PyPI", "a", "2.0")["relationship"], "direct")
        self.w("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.10"\na = "^2.0"\n')
        r = self.rel("poetry.lock", "PyPI", "a", "2.0")
        self.assertEqual(r["relationship"], "direct")
        self.assertTrue(r["direct_version_check"].startswith("admitted"))
        self.w("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.10"\na = {git = "https://example.invalid/a.git"}\n')
        r = self.rel("poetry.lock", "PyPI", "a", "2.0")
        self.assertEqual(r["relationship"], "direct")
        self.assertTrue(r["direct_version_check"].startswith("not checked"))

    # M-17: only a recognised `# via` block names parents, and only packages present in the file (or -r/-c refs)
    def test_m17_unrelated_indented_comment_is_not_a_parent(self):
        got = D.pip_compile("flask==2.0.1\n    # note\nwerkzeug==2.0.1\n    # via flask\n")
        self.assertEqual(got["flask"], ("direct", []))
        self.assertEqual(got["werkzeug"], ("transitive", ["flask"]))
        # round-2 review N-07: inside a `# via` annotation every name is a parent, also one not pinned in this file (an editable project);
        # the earlier expectation ("direct" for `# via nothere`) produced direct-upgrade advice for a transitive dependency
        got = D.pip_compile("werkzeug==2.0.1\n    # via\n    #   flask\n    #   myproj\nflask==2.0.1\nitsdangerous==2.0\n    # via nothere\n")
        self.assertEqual(got["werkzeug"], ("transitive", ["flask", "myproj"]))
        self.assertEqual(got["itsdangerous"], ("transitive", ["nothere"]))
        got = D.pip_compile("-e file:///src/myproj\nrequests==2.31.0\n    # via myproj\n")
        self.assertEqual(got["requests"], ("transitive", ["myproj"]))
        self.w("requirements.txt", "flask==2.0.1\n    # note\n")
        self.assertNotIn("dependency_paths", self.rel("requirements.txt", "PyPI", "flask", "2.0.1"))

    # M-18: PEP 440 and SemVer ordering; an unparseable version is unevaluated and never yields an upgrade
    def _grouped(self, eco, ver, events):
        from alharazin_security.findings import NFinding, make_id
        f = NFinding("1", "osv-scanner", "dependencies", "A", "CWE-1", "HIGH", "x.lock", 0, "m",
                     evidence={"package": "x", "version": ver, "ecosystem": eco,
                               "observations": [{"ids": ["A"], "affected_ranges": [{"type": "ECOSYSTEM", "events": events}]}]})
        return D.group([f], make_id)[0].evidence

    def test_m18_pep440_order(self):
        want = ["1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2", "1.0b2.post345.dev456",
                "1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0+abc.7", "1.0+5", "1.0.post456.dev34", "1.0.post456", "1.1.dev1"]
        self.assertEqual(sorted(reversed(want), key=D._vkey), want)
        rng = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}]
        self.assertFalse(D.affected("1.0.post1", rng))

    def test_m18_semver_precedence_and_build_metadata(self):
        ev = self._grouped("npm", "1.2.3+build.7", [{"introduced": "0"}, {"fixed": "1.2.3"}])
        self.assertIsNone(ev["upgrade_to"])                          # 1.2.3+build.7 IS 1.2.3: nothing to upgrade to
        ev = self._grouped("npm", "1.0.0-alpha.beta", [{"introduced": "0"}, {"fixed": "1.0.0-alpha.1"}])
        self.assertIsNone(ev["upgrade_to"])                          # alpha.1 < alpha.beta: that would be a downgrade
        ev = self._grouped("npm", "1.0.0-alpha.1", [{"introduced": "0"}, {"fixed": "1.0.0-alpha.beta"}])
        self.assertEqual(ev["upgrade_to"], "1.0.0-alpha.beta")

    def test_m18_unparseable_version_is_unevaluated(self):
        ev = self._grouped("PyPI", "1.0-SNAPSHOT", [{"introduced": "0"}, {"fixed": "2.0"}])
        self.assertIsNone(ev["upgrade_to"])
        self.assertTrue(ev["version_comparison"].startswith("unverified"))
        self.assertNotEqual(D.remediation(dict(ev, relationship="direct"))["remediation_feasibility"], "direct-upgrade")
        ev = self._grouped("PyPI", "1.0", [{"introduced": "0"}, {"fixed": "2.0.foo"}])
        self.assertIsNone(ev["upgrade_to"])

    # M-19: symbols are searched in every importing file (bounded); an incomplete search is unknown, never "not referenced"
    def test_m19_symbol_search_covers_every_importing_file(self):
        import types
        for i in range(12):
            self.w(f"app/m{i:02d}.py", "import yaml\n" + ("yaml.load(data)\n" if i == 11 else ""))
        f = types.SimpleNamespace(category="dependencies", file="requirements.txt",
                                  evidence={"ecosystem": "PyPI", "package": "PyYAML", "version": "5.3", "observations": [{"symbols": ["yaml.load"]}]})
        D.enrich([f], self.d)
        self.assertEqual(f.evidence["reachability"], "symbol-referenced")
        self.assertIn("app/m11.py", f.evidence["symbol_referenced_in"])
        self.assertIn("name match", f.evidence["symbol_match"])

    def test_m19_incomplete_symbol_search_is_unknown(self):
        self.assertEqual(D.symbol_reachability(self.d, ["yaml.load"], [f"app/m{i}.py" for i in range(501)])["reachability"], "unknown")
        self.assertEqual(D.symbol_reachability(self.d, ["yaml.load"], ["app/unreadable.py"])["reachability"], "unknown")


class Round2ReviewDeps(unittest.TestCase):
    def test_m16_poetry_copy_with_a_package_source_table_is_kept_apart(self):
        lock = ('[[package]]\nname = "a"\nversion = "1.0"\n\n[package.dependencies]\nb = "*"\n\n'
                '[[package]]\nname = "a"\nversion = "1.0"\n\n[package.dependencies]\nc = "*"\n\n[package.source]\ntype = "legacy"\n'
                'url = "https://mirror.example/simple"\nreference = "mirror"\n\n'
                '[[package]]\nname = "b"\nversion = "1"\n\n[[package]]\nname = "c"\nversion = "1"\n')
        g = D._lock_graph(lock, "poetry")
        copies = sorted(k for k in g if k.startswith("a@1.0"))
        self.assertEqual(len(copies), 2, g)                               # never collapsed into the first copy
        self.assertEqual(sorted(sum((g[k][1] for k in copies), [])), ["b@1", "c@1"])

    def test_n08_local_version_is_admitted_by_a_constraint_without_local(self):
        self.assertIs(D._admits("2.0.0", "2.0.0+cpu"), True)
        self.assertIs(D._admits("==2.0.0+cpu", "2.0.0+cu118"), False)
        self.assertIs(D._admits("<2.0.0", "2.0.0+cpu"), False)

    def test_n09_numeric_versions_of_other_ecosystems_are_labelled_as_evaluated_and_qualified_ones_get_no_upgrade(self):
        self.assertFalse(D.comparator("Maven", "2.9.0").startswith("unverified"))
        self.assertTrue(D.comparator("Maven", "2.9.0-SNAPSHOT").startswith("unverified"))
        self.assertFalse(D.comparator("NuGet", "4.0.1").startswith("unverified"))

    def test_n06_pom_reader_is_linear_on_unclosed_tags(self):
        import time
        t = time.monotonic()
        self.assertIsNone(D._pom_coords("<project>" + "<a " * 200_000))
        self.assertLess(time.monotonic() - t, 2.0)



if __name__ == "__main__":
    unittest.main()
