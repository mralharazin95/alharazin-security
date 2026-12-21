"""WP-H (0.6.0): per-package registry privacy, caret-rule update size, dependency-check errors as gaps, parser-library review units.
Fixtures are synthetic (tests/fixtures/v060/wp-h); scanner binaries are project-owned stubs that only record what they were given."""
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

from alharazin_security import deps as D
from alharazin_security import passes as P
from alharazin_security import reportmodel as RM
from alharazin_security.scan import scan, render_report

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "v060", "wp-h")


def priv_map(d):
    return {(e["ecosystem"], e["name"]): e["private"] for e in D.privacy(os.path.join(FIX, d) if not os.path.isabs(d) else d)["packages"]}


class PackagePrivacy(unittest.TestCase):
    def test_public_only_is_not_restricted(self):
        p = D.privacy(os.path.join(FIX, "public_only"))
        self.assertFalse(p["restricted"])
        self.assertTrue(all(e["private"] is None for e in p["packages"]))
        self.assertEqual(D.privacy_gaps(p), [])

    def test_npm_scope_source_and_lookalike_host(self):
        m = priv_map("npm_mixed")
        for name in ("@corp/internal-ui", "gitdep", "fakepublic", "yarn-private", "pnpm-private", "local-thing"):
            self.assertTrue(m[("npm", name)], name)
        for name in ("pubpkg-b", "pubpkg-c", "pubpkg-d"):
            self.assertIsNone(m[("npm", name)], name)

    def test_yarn_berry_scopes(self):
        m = priv_map("yarn_berry")
        self.assertIn("@corp", m[("npm", "@corp/berry-lib")])
        self.assertIsNone(m[("npm", "@pubscope/ok")])
        self.assertTrue(m[("npm", "workspace-app")])

    def test_uv_lockfile_index_decides_each_copy(self):
        m = priv_map("py_uv")
        self.assertEqual(m[("PyPI", "accel-lib")], "from a package index that is not PyPI")
        self.assertIsNone(m[("PyPI", "pub-py-b")])         # an explicit index serves only its pinned package
        self.assertTrue(m[("PyPI", "demo")])               # the editable project itself is never sent

    def test_poetry_source_and_normalized_name_propagation(self):
        m = priv_map("py_poetry")
        self.assertTrue(m[("PyPI", "corp-lib")])
        self.assertIn("another copy", m[("PyPI", "Corp.Lib")])  # requirements copy, other version, PEP 503 normalized
        self.assertIsNone(m[("PyPI", "pub-py-c")])

    def test_pipfile_and_pdm(self):
        m = priv_map("py_pipfile")
        self.assertIsNone(m[("PyPI", "pub-py-d")])
        self.assertTrue(m[("PyPI", "pipfile-private")])
        self.assertTrue(m[("PyPI", "unknown-index")])       # an index name the lockfile does not define: private
        self.assertTrue(m[("PyPI", "gitpkg")])
        m = priv_map("py_pdm")
        self.assertTrue(m[("PyPI", "pdm-git")])
        self.assertIsNone(m[("PyPI", "pdm-pub")])

    def test_requirements_and_uv_toml_index(self):
        for d, n in (("py_requirements", "req-a"), ("py_requirements", "req-b"), ("py_tables", "tbl-a")):
            self.assertTrue(priv_map(d)[("PyPI", n)], (d, n))

    def test_cargo_registry_anchoring(self):
        m = priv_map("cargo")
        self.assertEqual(m[("crates.io", "evil-anchor")], "not from crates.io")
        self.assertTrue(m[("crates.io", "app")])
        self.assertIsNone(m[("crates.io", "pubcrate")])
        self.assertIsNone(priv_map("public_only")[("crates.io", "sparsecrate")])

    def test_unparsed_lockfile_fails_closed(self):
        p = D.privacy(os.path.join(FIX, "error"))
        self.assertTrue(p["restricted"])
        self.assertEqual(p["errors"][0]["file"], "package-lock.json")
        self.assertTrue(D.ecosystem_private(p, "npm"))
        self.assertIn("dependency_privacy_unread", {g["kind"] for g in D.privacy_gaps(p)})


class RegistryConfigs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)

    def put(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_npm_values(self):
        out = {"all": None, "scopes": {}}
        D._npm_config(".yarnrc", '"@a:registry" "https://npm.a.example/"\n@b:registry: "https://registry.npmjs.org/"\n', out)
        self.assertEqual(sorted(out["scopes"]), ["@a"])
        for bad in ("registry=${NPM_REG}", "registry=http://registry.npmjs.org/", "registry=https://u:p@registry.npmjs.org/",
                    "registry=https://registry.npmjs.org:8443/", "registry=https://registry.npmjs.org/sub/"):
            out = {"all": None, "scopes": {}}
            D._npm_config(".npmrc", bad + "\n", out)
            self.assertTrue(out["all"], bad)                # no environment expansion; anything but the exact public root is private
        out = {"all": None, "scopes": {}}
        D._npm_config(".npmrc", "registry=https://registry.npmjs.org/\n", out)
        self.assertIsNone(out["all"])
        out = {"all": None, "scopes": {}}
        D._npm_config(".yarnrc.yml", 'npmRegistryServer: "https://artifactory.example/api/npm"\n', out)
        self.assertTrue(out["all"])

    def test_python_configs(self):
        self.assertTrue(D._pip_options("pip.conf", ["[global]", "index-url = https://pypi.org/simple", "extra-index-url =",
                                                    "    https://pypi.org/simple", "    https://mirror.example/simple"]))
        self.assertIsNone(D._pip_options("pip.conf", ["[global]", "index-url = https://pypi.org/simple"]))
        self.assertTrue(D._pip_options("requirements.txt", ["--find-links /wheels", "a==1"]))
        self.assertIsNone(D._pip_options("requirements.txt", ["--index-url=https://pypi.org/simple", "-e .", "a==1"]))
        self.assertTrue(D._toml_indexes("pdm.toml", "pdm.toml", ["[pypi]", 'url = "https://mirror.example/simple"'], {}))
        self.assertTrue(D._toml_indexes("Pipfile", "Pipfile", ["[[source]]", 'url = "https://pypi.org/simple"', 'name = "pypi"',
                                                               "[[source]]", 'url = "https://corp.example/simple"', 'name = "corp"'], {}))
        self.assertIsNone(D._toml_indexes("pyproject.toml", "pyproject.toml", ["[[tool.poetry.source]]", 'name = "corp"',
                                                                              'url = "https://corp.example/simple"', 'priority = "explicit"'], {}))
        self.assertTrue(D._toml_indexes("pyproject.toml", "pyproject.toml", ["[tool.uv]", "extra-index-url = [",
                                                                            '  "https://pypi.org/simple",', '  "https://x.example/simple",', "]"], {}))

    def test_symlinked_or_oversized_config_fails_closed(self):
        self.put("real.npmrc", "registry=https://registry.npmjs.org/\n")
        os.symlink(os.path.join(self.d, "real.npmrc"), os.path.join(self.d, ".npmrc"))
        self.put("package-lock.json", json.dumps({"packages": {"": {}, "node_modules/x": {"version": "1.0.0",
                                                                                       "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz"}}}))
        p = D.privacy(self.d)
        self.assertTrue(p["packages"][0]["private"])
        self.put("pip.conf", "#" * (D.CONFIG_MAX + 10))
        self.assertTrue(D.privacy(self.d)["pypi"]["index"])

    def test_manifest_pin_privacy(self):
        p = D.privacy(os.path.join(FIX, "npm_mixed"))
        self.assertTrue(D.is_private(p, "npm", "@corp/other"))
        self.assertFalse(D.is_private(p, "npm", "left-pad-demo"))
        self.assertTrue(D.is_private(p, "RubyGems", "rails"))     # not decided here: never sent in restricted mode
        self.assertFalse(D.is_private(D.privacy(os.path.join(FIX, "public_only")), "RubyGems", "rails"))


class CaretRule(unittest.TestCase):
    def test_update_kind(self):
        self.assertEqual(D.update_kind("npm", "0.12.0", "0.18.1"), "major")
        self.assertEqual(D.update_kind("crates.io", "0.0.3", "0.0.4"), "major")
        self.assertEqual(D.update_kind("Packagist", "0.2.0", "0.3.0"), "major")
        self.assertEqual(D.update_kind("pub", "0.1.2", "0.2.0"), "major")
        self.assertEqual(D.update_kind("pub", "0.0.1", "0.0.2"), "patch")
        self.assertEqual(D.update_kind("PyPI", "0.12", "0.18"), "minor")
        self.assertEqual(D.update_kind("npm", "1.2.0", "1.3.0"), "minor")
        self.assertEqual(D.update_kind("npm", "1.2.3", "1.2.4"), "patch")
        self.assertEqual(D.update_kind("Maven", "1.9", "2.0"), "major")
        self.assertEqual(D.update_kind("npm", "2.0.0", "1.0.0"), "unknown")

    def test_remediation_says_major(self):
        r = D.remediation({"upgrade_to": "0.18.1", "relationship": "direct", "ecosystem": "npm", "version": "0.12.0"})
        self.assertEqual(r["upgrade_kind"], "major")
        self.assertIn("major update", r["remediation"])
        r = D.remediation({"upgrade_to": "0.18.0", "relationship": "direct", "ecosystem": "PyPI", "version": "0.12.0"})
        self.assertEqual(r["upgrade_kind"], "minor")
        self.assertNotIn("major update", r["remediation"])


STUB = r'''#!{py}
import json, os, sys
log = os.environ["WPH_LOG"]
args = sys.argv[1:]
rec = {{"tool": os.path.basename(sys.argv[0]), "argv": args}}
if "-L" in args:
    with open(args[args.index("-L") + 1]) as fh:
        rec["sbom"] = json.load(fh)
with open(log, "a") as fh:
    fh.write(json.dumps(rec) + "\n")
if args[:1] == ["--version"]:
    print("stub 0.0.0"); sys.exit(0)
mode = os.environ.get("WPH_MODE", "ok")
if mode == "unreachable":
    sys.stderr.write("could not query api.osv.dev: connection refused\n"); sys.exit(127)
out = args[args.index("--output-file") + 1] if "--output-file" in args else None
results = []
if "-L" in args and os.environ.get("WPH_VULN"):
    name, ver = os.environ["WPH_VULN"].split("@")
    results = [{{"source": {{"path": os.path.abspath(args[args.index("-L") + 1])}}, "packages": [{{"package": {{"name": name, "version": ver, "ecosystem": "npm"}},
               "vulnerabilities": [{{"id": "GHSA-demo-0001", "affected": [{{"package": {{"name": name}}, "ranges": [{{"type": "SEMVER",
               "events": [{{"introduced": "0"}}, {{"fixed": "1.3.0"}}]}}]}}]}}], "groups": [{{"ids": ["GHSA-demo-0001"]}}]}}]}}]
if out:
    with open(out, "w") as fh:
        json.dump({{"results": results}}, fh)
if mode == "partial":
    sys.stderr.write("failed to extract sub/package-lock.json: unexpected token\n")
sys.exit(1 if results else 0)
'''


class ScannerPrivacyMode(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        for name in ("osv-scanner", "npm", "pip-audit"):
            p = os.path.join(self.bin, name)
            with open(p, "w") as fh:
                fh.write(STUB.format(py=sys.executable))
            os.chmod(p, stat.S_IRWXU)
        self.log = os.path.join(self.d, "log.jsonl")

    def run_scan(self, fixture, tools, **env):
        src = os.path.join(self.d, "src")
        shutil.copytree(os.path.join(FIX, fixture), src)
        e = {"PATH": self.bin + os.pathsep + os.environ.get("PATH", ""), "WPH_LOG": self.log}
        e.update(env)
        with mock.patch.dict(os.environ, e):
            doc = scan(src, tools=tools)
        calls = []
        if os.path.exists(self.log):
            with open(self.log, encoding="utf-8") as fh:
                calls = [json.loads(x) for x in fh]
        return doc, [c for c in calls if c["argv"][:1] != ["--version"]]

    def test_private_packages_never_sent(self):
        doc, calls = self.run_scan("npm_mixed", ["osv-scanner", "npm-audit"], WPH_VULN="pubpkg-b@1.2.3")
        self.assertEqual([c["tool"] for c in calls], ["osv-scanner"])           # npm audit withheld, never invoked
        a = calls[0]["argv"]
        self.assertNotIn("-r", a)
        self.assertNotIn(".", a)
        sent = json.dumps(calls[0]["sbom"])
        for private in ("internal-ui", "gitdep", "fakepublic", "yarn-private", "pnpm-private", "local-thing", "corp"):
            self.assertNotIn(private, sent)
        self.assertEqual(sorted(c["name"] for c in calls[0]["sbom"]["components"]), ["pubpkg-b", "pubpkg-c", "pubpkg-d"])
        f = [x for x in doc["findings"] if x["category"] == "dependencies"]
        self.assertEqual([(x["file"], x["evidence"]["package"]) for x in f], [("package-lock.json", "pubpkg-b")])
        kinds = {g["kind"]: g for g in doc["coverage_gaps"]}
        self.assertIn("not checked: private registry", kinds["dependency_not_checked_private"]["reason"])
        npm = next(t for t in doc["tools"] if t["tool"] == "npm-audit")
        self.assertTrue(npm["status"] == "skipped" and npm["note"].startswith("withheld for privacy"))
        chk = doc["metrics"]["dependencies"]["check"]
        self.assertEqual((chk["status"], chk["privacy_mode"]), ("incomplete", "restricted"))
        self.assertIn("Dependency check incomplete", render_report(doc))
        ar = RM.gap_text("ar", kinds["dependency_not_checked_private"])
        self.assertIn("لم تُفحص: سجل خاص", ar)

    def test_public_tree_unchanged(self):
        doc, calls = self.run_scan("public_only", ["osv-scanner"])
        self.assertIn("-r", calls[0]["argv"])
        self.assertEqual(calls[0]["argv"][-1], ".")
        self.assertFalse([g for g in doc["coverage_gaps"] if g["kind"].startswith("dependency_")])
        self.assertEqual(doc["metrics"]["dependencies"]["check"]["status"], "complete")
        self.assertNotIn("Dependency check incomplete", render_report(doc))

    def test_pip_audit_withheld_for_private_index(self):
        doc, calls = self.run_scan("py_requirements", ["pip-audit"])
        self.assertEqual(calls, [])
        t = doc["tools"][0]
        self.assertTrue(t["status"] == "skipped" and "withheld for privacy" in t["note"])
        self.assertEqual(doc["metrics"]["dependencies"]["check"]["status"], "incomplete")

    def test_unreachable_service_is_a_gap_not_zero(self):
        doc, _ = self.run_scan("public_only", ["osv-scanner"], WPH_MODE="unreachable")
        self.assertEqual(doc["tools"][0]["status"], "failed")
        self.assertIn("tool_failed", {g["kind"] for g in doc["coverage_gaps"]})
        self.assertEqual(doc["metrics"]["dependencies"]["check"]["status"], "incomplete")
        rep = render_report(doc)
        self.assertIn("Dependency check incomplete", rep)
        self.assertIn("connection refused", rep)

    def test_partial_parse_error_is_a_gap(self):
        doc, _ = self.run_scan("public_only", ["osv-scanner"], WPH_MODE="partial")
        g = [x for x in doc["coverage_gaps"] if x["kind"] == "dependency_check_partial"]
        self.assertTrue(g and "failed to extract" in g[0]["reason"])
        self.assertEqual(doc["metrics"]["dependencies"]["check"]["status"], "incomplete")

    def test_error_fixture_lockfile_not_sent(self):
        doc, calls = self.run_scan("error", ["osv-scanner"])
        sent = json.dumps(calls[0]["sbom"]) if calls else ""
        self.assertIn("err-pub", sent)                                         # the readable public copy is still checked
        self.assertNotIn("broken", sent)
        self.assertIn("dependency_privacy_unread", {g["kind"] for g in doc["coverage_gaps"]})


class ParserLibraryUnits(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo)
        self.marker = os.path.join(self.repo, "EXECUTED")

    def put(self, rel, text, root=None):
        p = os.path.join(root or self.repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def units(self, paths, sources=None):
        return {u["entry_point"]: u for u in P.parser_misuse(self.repo, {"source_paths": paths}, sources)}

    def test_pairs_call_site_with_installed_library(self):
        boom = f"open({self.marker!r}, 'w').write('x')\n"          # would run if the library were ever imported or executed
        self.put("app.py", "import yaml\nfrom flask import request\n\ndef h():\n    return yaml.load(request.data)\n")
        self.put("safe.py", "import yaml\n\ndef h(x):\n    a = yaml.safe_load(x)\n    return yaml.load(x, Loader=yaml.SafeLoader)\n")
        sp = ".venv/lib/python3.12/site-packages/"
        self.put(sp + "yaml/__init__.py", boom + "def load(stream, Loader=None):\n    loader = Loader(stream)\n    return loader.get_single_data()\n\n"
                 "def safe_load(stream):\n    return load(stream, SafeLoader)\n")
        os.makedirs(os.path.join(self.repo, sp, "PyYAML-6.0.1.dist-info"))
        self.put("web/up.js", "const yaml = require('js-yaml');\nmodule.exports = (b) => yaml.load(b);\n")
        self.put("node_modules/js-yaml/package.json", '{"name": "js-yaml", "version": "3.13.0"}')
        self.put("node_modules/js-yaml/lib/loader.js", "function load(input, options) {\n  var documents = loadDocuments(input, options);\n  return documents[0];\n}\n")
        u = self.units(["app.py", "safe.py", "web/up.js"])
        self.assertNotIn("safe.py", u)                                        # safe loaders: no unit
        lib = u["app.py"]["pass_context"]["library_sources"][0]
        self.assertEqual((lib["package"], lib["version"]), ("pyyaml", "6.0.1"))
        fn = lib["functions"][0]
        self.assertEqual(fn["function"], "load")
        self.assertIn("def load(", fn["source"])
        self.assertNotIn("def safe_load", fn["source"])
        self.assertTrue(fn["file"].startswith(".venv/"))
        js = u["web/up.js"]["pass_context"]["library_sources"][0]
        self.assertEqual((js["package"], js["version"]), ("js-yaml", "3.13.0"))
        self.assertIn("function load(", js["functions"][0]["source"])
        self.assertEqual(u["app.py"]["pass_context"]["locations"][0]["parser"], "yaml-load")   # the lexical hit stays the basis
        self.assertFalse(os.path.exists(self.marker))

    def test_stdlib_tarfile_and_size_cap(self):
        self.put("x.py", "import tarfile\n\ndef f(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d)\n")
        lib = self.units(["x.py"])["x.py"]["pass_context"]["library_sources"][0]
        self.assertEqual(lib["package"], "tarfile")
        self.assertTrue(lib["version"].startswith("Python "))
        self.assertIn("extractall", [f["function"] for f in lib["functions"]])
        self.assertTrue(all(len(f["source"]) <= P.FN_BYTES for f in lib["functions"]))
        self.assertLessEqual(sum(len(f["source"]) for f in lib["functions"]), P.UNIT_BYTES)

    def test_missing_source_then_approved_dep_source_tree(self):
        self.put("render.py", "import markdown\n\ndef page(t):\n    return markdown.markdown(t)\n")
        ctx = self.units(["render.py"])["render.py"]["pass_context"]
        self.assertNotIn("library_sources", ctx)
        self.assertIn("dep-source", ctx["library_source_missing"][0]["reason"])
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out)
        tree = os.path.join(out, "dependency-sources", "PyPI-markdown-3.5")
        self.put("src/Markdown-3.5/markdown/core.py", "def markdown(text, **kwargs):\n    md = Markdown(**kwargs)\n    return md.convert(text)\n", tree)
        self.put("provenance.json", json.dumps({"ecosystem": "PyPI", "name": "markdown", "version": "3.5", "sha256": "a" * 64, "executed": False}), tree)
        lib = self.units(["render.py"], [out])["render.py"]["pass_context"]["library_sources"][0]
        self.assertEqual(lib["version"], "3.5")
        self.assertIn("approved dep-source tree", lib["origin"])
        self.assertTrue(lib["functions"][0]["file"].startswith("dep-source:PyPI-markdown-3.5/"))
        with open(os.path.join(tree, "provenance.json"), "w") as fh:          # a tree without the never-executed provenance is not used
            json.dump({"ecosystem": "PyPI", "name": "markdown", "version": "3.5"}, fh)
        self.assertNotIn("library_sources", self.units(["render.py"], [out])["render.py"]["pass_context"])

    def test_symlinked_library_not_followed(self):
        real = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, real)
        self.put("lib/loader.js", "function load(input) {\n  return input;\n}\n", real)
        os.makedirs(os.path.join(self.repo, "node_modules"))
        os.symlink(real, os.path.join(self.repo, "node_modules", "js-yaml"))
        self.put("a.js", "import yaml from 'js-yaml';\nyaml.load(req.body);\n")
        ctx = self.units(["a.js"])["a.js"]["pass_context"]
        self.assertNotIn("library_sources", ctx)
        self.assertIn("symlink", ctx["library_source_missing"][0]["reason"])

    def test_new_lexical_patterns_and_negatives(self):
        self.put("h.py", "import json\nimport bleach\n\ndef f(b):\n    o = json.loads(b, object_hook=mk)\n    return bleach.clean(o['x'])\n")
        self.put("n.py", "import json\n\ndef f(b):\n    return json.loads(b)\n")
        self.put("s.js", "const sanitizeHtml = require('sanitize-html');\nexport const c = (x) => sanitizeHtml(x, {allowedTags: false});\n")
        u = self.units(["h.py", "n.py", "s.js"])
        self.assertNotIn("n.py", u)
        self.assertEqual({h["parser"] for h in u["h.py"]["pass_context"]["locations"]}, {"json-hook", "html-sanitize"})
        self.assertEqual(u["s.js"]["pass_context"]["locations"][0]["parser"], "js-sanitize")
        self.assertEqual(u["s.js"]["pass_context"]["library_source_missing"][0]["package"], "sanitize-html")


if __name__ == "__main__":
    unittest.main()
