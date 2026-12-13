"""Structured dependency reporting (owner decision 2026-12-13): direct AND transitive, paths, grouping with every advisory preserved,
applicability != reachability != exploitability, never confirmed on an advisory match alone."""
import json
import sys
import os
import tempfile
import unittest

from alharazin_security import deps
from alharazin_security.adapters import OsvScanner
from alharazin_security.findings import NFinding, make_id
from alharazin_security.scan import render_dependencies

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.2.5</version></parent>
<dependencyManagement><dependencies><dependency><groupId>x.managed</groupId><artifactId>only-managed</artifactId><version>1</version></dependency></dependencies></dependencyManagement>
<dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
<dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.6</version></dependency></dependencies>
<build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-surefire-plugin</artifactId></plugin></plugins></build></project>"""

LOCK = {"name": "app", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "dependencies": {"express": "4.17.1"}, "devDependencies": {"jest": "1"}},
    "node_modules/express": {"version": "4.17.1", "dependencies": {"qs": "6.7.0", "body-parser": "1.19.0"}},
    "node_modules/body-parser": {"version": "1.19.0", "dependencies": {"qs": "6.7.0"}},
    "node_modules/qs": {"version": "6.7.0"},
    "node_modules/jest": {"version": "1.0.0", "dependencies": {"qs": "6.5.0"}},
    "node_modules/jest/node_modules/qs": {"version": "6.5.0"}}}

PIPC = """flask==2.0.1
    # via -r requirements.in
werkzeug==2.0.1
    # via flask
click==8.0.0
    # via
    #   -r requirements.in
    #   flask
"""


def _osv(path, pkgs):
    """A synthetic osv-scanner v2 JSON document (same shape as osv-scanner 2.7.0 output)."""
    res = {"results": [{"source": {"path": path, "type": "lockfile"}, "packages": []}]}
    for name, ver, eco, vulns in pkgs:
        vs = [{"id": i, "aliases": [i.replace("GHSA", "CVE")], "summary": "s " + i, "database_specific": {"severity": sev},
               "affected": [{"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fx}]}]}]}
              for i, sev, fx in vulns]
        res["results"][0]["packages"].append({"package": {"name": name, "version": ver, "ecosystem": eco},
                                              "vulnerabilities": vs, "groups": [{"ids": [v["id"]]} for v in vs]})
    return res


class Declarations(unittest.TestCase):
    def test_pom_direct_parent_not_managed_or_plugins(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "pom.xml"); open(p, "w").write(POM)
            got = deps.declared(p)
        self.assertEqual(set(got), {"org.springframework.boot:spring-boot-starter-parent", "org.springframework.boot:spring-boot-starter-web",
                                    "commons-io:commons-io"})

    def test_pom_with_doctype_is_unknown_not_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "pom.xml"); open(p, "w").write('<!DOCTYPE x [<!ENTITY a "b">]>' + POM)
            self.assertIsNone(deps.declared(p))
            f = NFinding("i", "osv-scanner", "dependencies", "G", "CWE-1", "HIGH", "pom.xml", 0, "m",
                         evidence={"package": "commons-io:commons-io", "version": "2.6", "ecosystem": "Maven"})
            self.assertEqual(deps.relationship(d, f)["relationship"], "unknown")

    def test_go_mod_indirect(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "go.mod")
            open(p, "w").write("module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/a/b v1.0.0\n\tgolang.org/x/net v0.1.0 // indirect\n)\nrequire github.com/c/d v2.0.0\n")
            self.assertEqual(deps.declared(p), {"github.com/a/b": "direct", "golang.org/x/net": "indirect", "github.com/c/d": "direct"})

    def test_pip_compile_via(self):
        got = deps.pip_compile(PIPC)
        self.assertEqual(got["flask"][0], "direct")
        self.assertEqual(got["werkzeug"], ("transitive", ["flask"]))
        self.assertEqual(got["click"][0], "direct")          # declared by -r and also pulled by flask: direct wins

    def test_pyproject_pep621_and_poetry(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "pyproject.toml")
            open(p, "w").write('[project]\nname = "x"\ndependencies = [\n  "Django>=4",\n  "requests[socks]==2.31.0",\n]\n\n'
                               '[tool.poetry.dependencies]\npython = "^3.11"\nPyYAML = "6.0"\n')
            self.assertEqual(set(deps.declared(p)), {"django", "requests", "pyyaml"})


class PathsAndRelationship(unittest.TestCase):
    def test_npm_lock_shortest_paths_and_version_specific(self):
        t = json.dumps(LOCK)
        self.assertEqual(deps.npm_paths(t, "qs", "6.7.0"), [["express@4.17.1", "qs@6.7.0"]])   # one shortest path per installed copy
        self.assertEqual(deps.npm_paths(t, "qs", "6.5.0"), [["jest@1.0.0", "qs@6.5.0"]])
        self.assertIsNone(deps.npm_paths(json.dumps({"lockfileVersion": 1, "dependencies": {}}), "qs", "6.7.0"))

    def test_relationship_from_sibling_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "web"))
            open(os.path.join(d, "web", "package.json"), "w").write(json.dumps({"dependencies": {"express": "4.17.1"}}))
            open(os.path.join(d, "web", "package-lock.json"), "w").write(json.dumps(LOCK))
            mk = lambda n, v: NFinding("i", "osv-scanner", "dependencies", "G", "CWE-1", "HIGH", "web/package-lock.json", 0, "m",
                                       evidence={"package": n, "version": v, "ecosystem": "npm"})
            e = deps.relationship(d, mk("express", "4.17.1"))
            self.assertEqual((e["relationship"], e["dependency_paths"]), ("direct", [["express@4.17.1"]]))
            q = deps.relationship(d, mk("qs", "6.7.0"))
            self.assertEqual(q["relationship"], "transitive")
            self.assertEqual(q["dependency_paths"][0], ["express@4.17.1", "qs@6.7.0"])
            self.assertEqual(q["paths_status"], "from lockfile graph")

    def test_no_manifest_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "Cargo.lock"), "w").write("")
            f = NFinding("i", "osv-scanner", "dependencies", "G", "CWE-1", "HIGH", "Cargo.lock", 0, "m",
                         evidence={"package": "x", "version": "1", "ecosystem": "crates.io"})
            self.assertEqual(deps.relationship(d, f)["relationship"], "unknown")

    def test_fix_for_resolved_version(self):
        r = [{"type": "ECOSYSTEM", "events": [{"introduced": "6.1.0"}, {"fixed": "6.1.14"}]},
             {"type": "ECOSYSTEM", "events": [{"introduced": "6.0.0"}, {"fixed": "6.0.14"}]},
             {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "5.3.40"}]}]
        self.assertEqual(deps.fix_for("6.0.9", r), "6.0.14")
        self.assertEqual(deps.fix_for("6.1.2", r), "6.1.14")
        self.assertIsNone(deps.fix_for("5.3.1", r))           # last_affected only: no fix in the data, never invented
        self.assertTrue(deps._vkey("1.2.10") > deps._vkey("1.2.9"))


class GroupingPreservesEverything(unittest.TestCase):
    def _scan(self, d):
        doc = _osv(os.path.join(d, "pom.xml"), [
            ("org.apache.tomcat.embed:tomcat-embed-core", "10.1.8", "Maven", [("GHSA-a", "HIGH", "10.1.9"), ("GHSA-b", "CRITICAL", "10.1.20"), ("GHSA-c", "LOW", "10.1.10")]),
            ("commons-io:commons-io", "2.6", "Maven", [("GHSA-d", "HIGH", "2.14.0")])])
        out = os.path.join(d, "osv.json"); json.dump(doc, open(out, "w"))
        open(os.path.join(d, "pom.xml"), "w").write(POM)
        fs, _ = OsvScanner().parse(out, d)
        return fs

    def test_one_record_per_package_every_advisory_kept(self):
        with tempfile.TemporaryDirectory() as d:
            raw = self._scan(d)
            self.assertEqual(len(raw), 4)                              # the adapter still reports one record per advisory
            g = deps.enrich(deps.group(raw, make_id), d)
            self.assertEqual(len(g), 2)
            tom = next(f for f in g if "tomcat" in f.evidence["package"])
            self.assertEqual(tom.evidence["advisory_count"], 3)
            self.assertEqual({o["original_id"] for o in tom.evidence["observations"]}, {f.id for f in raw if "tomcat" in f.evidence["package"]})
            self.assertEqual(sorted(i for o in tom.evidence["observations"] for i in o["ids"]), ["GHSA-a", "GHSA-b", "GHSA-c"])
            self.assertEqual((tom.severity, tom.rule_id), ("CRITICAL", "GHSA-b"))
            self.assertEqual(tom.evidence["upgrade_to"], "10.1.20")
            self.assertEqual(tom.evidence["relationship"], "transitive")
            cio = next(f for f in g if "commons" in f.evidence["package"])
            self.assertEqual(cio.evidence["relationship"], "direct")
            self.assertEqual(sum(f.evidence["advisory_count"] for f in g), len(raw))   # nothing dropped

    def test_never_confirmed_and_assessment_stated(self):
        with tempfile.TemporaryDirectory() as d:
            g = deps.enrich(deps.group(self._scan(d), make_id), d)
            for f in g:
                self.assertEqual(f.verdict, "needs_validation")
                self.assertEqual(f.evidence["reachability"], "not_analysed")
                self.assertEqual(f.evidence["confidence"], "advisory-match")
                self.assertIn("never confirms", f.evidence["exploitability"])

    def test_non_dependency_records_untouched_and_ordered(self):
        a = NFinding("a", "bandit", "sast", "B1", "CWE-78", "HIGH", "x.py", 1, "m")
        b = NFinding("b", "semgrep", "sast", "S1", "CWE-89", "LOW", "y.py", 2, "m")
        self.assertEqual(deps.group([a, b], make_id), [a, b])

    def test_report_separates_direct_and_transitive(self):
        with tempfile.TemporaryDirectory() as d:
            g = deps.enrich(deps.group(self._scan(d), make_id), d)
            md = render_dependencies([f.to_dict() for f in g])
        self.assertIn("### Direct dependencies (1)", md)
        self.assertIn("### Transitive dependencies (1)", md)
        self.assertIn("2 package records, 4 advisory observations", md)
        self.assertLess(md.index("Direct"), md.index("Transitive"))

    def test_summary_counts(self):
        with tempfile.TemporaryDirectory() as d:
            g = deps.enrich(deps.group(self._scan(d), make_id), d)
            s = deps.summary([f.to_dict() for f in g])
        self.assertEqual(s, {"package_records": 2, "advisory_observations": 4, "by_relationship": {"direct": 1, "transitive": 1, "unknown": 0}})


if __name__ == "__main__":
    unittest.main()


class ReviewFixes(unittest.TestCase):
    """Independent review (codex-ng1) findings on deps.py: each test failed or crashed before the fix."""

    def test_upgrade_target_clears_every_advisory(self):        # H6
        obs = lambda rng: {"ids": ["X"], "affected_ranges": rng}
        a = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "1.2.0"}, {"fixed": "1.4.0"}]}]
        b = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]
        f1 = NFinding("1", "osv-scanner", "dependencies", "A", "CWE-1", "HIGH", "p.json", 0, "m",
                      evidence={"package": "x", "version": "1.0.0", "ecosystem": "npm", "observations": [obs(a)]})
        f2 = NFinding("2", "osv-scanner", "dependencies", "B", "CWE-1", "HIGH", "p.json", 0, "m",
                      evidence={"package": "x", "version": "1.0.0", "ecosystem": "npm", "observations": [obs(b)]})
        g = deps.group([f1, f2], make_id)[0]
        self.assertEqual(g.evidence["upgrade_to"], "1.4.0")         # 1.3.0 is still inside advisory A's second range
        self.assertFalse(deps.affected("1.4.0", a) or deps.affected("1.4.0", b))

    def test_version_order(self):                                   # M11
        self.assertTrue(deps._vkey("1.2") < deps._vkey("1.2.1"))
        self.assertEqual(deps._vkey("1.2"), deps._vkey("1.2.0"))
        self.assertTrue(deps._vkey("1.2rc1") < deps._vkey("1.2"))
        self.assertTrue(deps.affected("1.2", [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.1"}]}]))

    def test_malformed_manifests_never_crash(self):                 # M10, L1
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "package.json"), "w").write("[1, 2]")
            open(os.path.join(d, "package-lock.json"), "w").write("3")
            self.assertIsNone(deps.declared(os.path.join(d, "package.json")))
            self.assertIsNone(deps.npm_paths("3", "x", "1"))
            f = NFinding("i", "osv-scanner", "dependencies", "G", "CWE-1", "HIGH", "package-lock.json", 0, "m",
                         evidence={"package": "x", "version": "1", "ecosystem": "npm"})
            deps.enrich([f], d)
            self.assertEqual(f.evidence["relationship"], "unknown")
            open(os.path.join(d, "pyproject.toml"), "w").write("[project\nbroken = = =")
            if sys.version_info >= (3, 11):
                self.assertIsNone(deps.declared(os.path.join(d, "pyproject.toml")))

    def test_manifest_lookup_stays_inside_the_tree(self):           # M9
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(deps.owning_manifests(d, "../../etc/packages.lock.json"), [])
            self.assertEqual(deps.owning_manifests(d, "/etc/pom.xml"), [])

    def test_single_line_via_with_requirements_file(self):          # L2
        got = deps.pip_compile("flask==2.0.1\n    # via -r requirements.in\n")
        self.assertEqual(got["flask"], ("direct", []))

    def test_pom_reader_has_no_xml_parser(self):                    # M12: Bandit B314 in the dogfood gate
        import inspect
        self.assertNotIn("ElementTree", inspect.getsource(deps))
        self.assertEqual(deps._pom("<project><!-- <dependency><groupId>c</groupId><artifactId>d</artifactId></dependency> -->"
                                   "<dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><scope>test</scope>"
                                   "</dependency></dependencies></project>"), {"a:b": "test"})
