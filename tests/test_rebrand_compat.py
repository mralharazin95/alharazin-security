"""Rebrand (Alharazin Security, formerly SDI-Drift) backward compatibility. Pinned values were computed with the pre-rebrand code at
af1f3f4 (tag checkpoint/pre-rebrand-af1f3f4); they must not change: they are finding ids, fingerprints and the hash of a committed ledger."""
import hashlib
import importlib
import os
import subprocess
import sys
import tempfile
import unittest
import warnings

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from alharazin_security import _io, audit, auditemit, cli, doctor, findings, repair, sarif  # noqa: E402


def _py(*args, **kw):
    return subprocess.run([sys.executable, "-W", "ignore", *args], capture_output=True, text=True, cwd=ROOT, timeout=60,
                          env=dict(os.environ, PYTHONPATH=ROOT), **kw)


class LegacyImport(unittest.TestCase):
    def test_old_module_names_are_the_same_objects(self):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            sys.modules.pop("sdi_drift", None)
            old = importlib.import_module("sdi_drift")
        self.assertTrue(any(issubclass(x.category, DeprecationWarning) for x in w))
        self.assertEqual(old.__version__, importlib.import_module("alharazin_security").__version__)
        for name in ("repair", "evidence", "findings", "lang.js", "interop.cloudflare"):
            self.assertIs(importlib.import_module("sdi_drift." + name), importlib.import_module("alharazin_security." + name))
        from sdi_drift.repair import verify_ledger  # noqa: E402
        self.assertIs(verify_ledger, repair.verify_ledger)

    def test_python_dash_m_old_name_runs_the_new_code(self):
        new, old = _py("-m", "alharazin_security", "--version"), _py("-m", "sdi_drift", "--version")
        self.assertEqual((old.returncode, old.stdout), (new.returncode, new.stdout))
        self.assertEqual(_py("-m", "sdi_drift.sandbox", "off").returncode, _py("-m", "alharazin_security.sandbox", "off").returncode)

    def test_unknown_old_submodule_still_fails(self):
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module("sdi_drift.no_such_module")


class LegacyCli(unittest.TestCase):
    def test_legacy_entry_point_notes_the_rename_and_behaves_the_same(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        fx = os.path.join(ROOT, "tests", "fixtures")
        sarifs = [os.path.join(fx, n) for n in ("01_clean.sarif", "04_sqli_fixed.sarif")]
        code = "import sys; from alharazin_security.cli import %s as m; sys.exit(m(sys.argv[1:]))"
        new, old = _py("-c", code % "main", "run", *sarifs), _py("-c", code % "legacy_main", "run", *sarifs)
        self.assertEqual((old.returncode, old.stdout), (new.returncode, new.stdout))
        self.assertIn("`sdi-drift` is the former name", old.stderr)
        self.assertNotIn("former name", new.stderr)

    def test_pyproject_declares_both_commands(self):
        t = _io.oread(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8")
        self.assertIn('alharazin-security = "alharazin_security.cli:main"', t)
        self.assertIn('sdi-drift = "alharazin_security.cli:legacy_main"', t)
        self.assertIn('name = "alharazin-security"', t)


class StableIdentifiers(unittest.TestCase):
    def test_sarif_fingerprints_unchanged(self):
        fx = os.path.join(ROOT, "tests", "fixtures", "real")
        fps = sorted(k for n in sorted(os.listdir(fx)) for k in sarif.load_sarif(os.path.join(fx, n), root="/").findings)
        self.assertEqual(len(fps), 9)
        self.assertEqual(hashlib.sha256("\n".join(fps).encode()).hexdigest(), "6de72b2baa1b8c67d6d8e29a6681ad3e567684d007507427efefd505978e1679")

    def test_finding_ids_unchanged(self):
        self.assertEqual(findings.make_id("semgrep", "rule.x", "./a/b.py", "k"), "16a2352b08152e72")
        self.assertEqual(auditemit.make_id("CWE-89", "app/db.py", "12:SQL injection in search"), "9dac0a076b928486")
        self.assertEqual(auditemit.TOOL, "sdi-drift-audit")
        ex = _io.jload(os.path.join(ROOT, "skills", "alharazin-security-audit", "examples", "candidates.example.json"))
        doc = auditemit.build_document(ex)[0]
        self.assertEqual(sorted(f["id"] for f in doc["findings"]), ["60168ee35dc1d556", "7ca27c880fc048d9"])

    def test_committed_ledger_is_byte_identical_and_still_verifies(self):
        p = os.path.join(ROOT, "demo-out", "ledger.jsonl")
        self.assertEqual(hashlib.sha256(_io.oread(p, "rb")).hexdigest(), "456d5952702dffed5527ba8a88e21d2da52309b0c75a5530dfbfc3d1f8589d3c")
        self.assertTrue(repair.verify_ledger(p))

    def test_schema_and_output_identifiers_kept(self):
        self.assertEqual(findings.SCHEMA, "sdi-findings/1")
        self.assertEqual(importlib.import_module("alharazin_security.evidence").SCHEMA, "sdi-evidence/1")
        self.assertEqual(audit.OWN_OUTPUT_DIR, "sdi-drift-out")


class LegacySkills(unittest.TestCase):
    def test_old_and_new_installed_skill_dirs_are_excluded_from_audit_scope(self):
        for name in ("sdi-drift", "sdi-drift-audit", "sdi-drift-workflows",
                     "alharazin-security-engine", "alharazin-security-audit", "alharazin-security-workflows"):
            self.assertEqual(audit._exclusion_rule(f".claude/skills/{name}", [], True), "sdi-drift-own-installed-skill")

    def test_doctor_reports_legacy_skill_folders(self):
        home, repo = tempfile.mkdtemp(), tempfile.mkdtemp()
        for p in (home, repo):
            self.addCleanup(__import__("shutil").rmtree, p, True)
        os.makedirs(os.path.join(home, ".claude", "skills", "sdi-security"))
        rep = doctor.check(home=home, repo=repo, docker_binary="/nonexistent-docker")
        st = {i["name"]: i["status"] for i in rep["items"]}
        self.assertEqual(st["skill:claude:user:sdi-security"], "legacy")
        self.assertIn("alharazin-security", st)


if __name__ == "__main__":
    unittest.main()
