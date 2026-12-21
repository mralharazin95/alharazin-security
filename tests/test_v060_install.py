"""WP-M install simplicity: one step installs the skills AND a single-file engine (reproducible zipapp) with a launcher; --check verifies
both (hash, version, Python, git); --update follows the recorded-hash rule; --uninstall removes exactly what the manifest records. Every
run uses a temporary home; the real home is never written (a decoy HOME proves the installer only uses --home)."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills"))
import install as I  # noqa: E402

HOSTS = ("claude", "codex", "gemini", "antigravity", "opencode", "copilot", "omp", "cursor")
REAL_SHARE = os.path.join(os.path.expanduser("~"), ".local", "share", "alharazin-security")


def tree(root):
    out = set()
    for r, ds, fs in os.walk(root):
        for n in ds + fs:
            out.add(os.path.relpath(os.path.join(r, n), root))
    return out


def main(*argv, env_path=os.path.join(os.sep, "nonexistent-bin")):
    buf = io.StringIO()
    with mock.patch.dict(os.environ, {"PATH": env_path}), contextlib.redirect_stdout(buf):
        rc = I.main(list(argv))
    return rc, buf.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.h = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.h, True)
        self.P = I.engine_paths(self.h)
        self.real_share_existed = os.path.lexists(REAL_SHARE)

    def tearDown(self):
        self.assertEqual(os.path.lexists(REAL_SHARE), self.real_share_existed, "the real home was touched")

    def install(self, host="claude", *extra):
        return main("--agent", host, "--scope", "user", "--home", self.h, "--repo", self.h, *extra)

    def check(self, host="claude"):
        return main("--agent", host, "--scope", "user", "--home", self.h, "--repo", self.h, "--check", env_path=os.environ.get("PATH", ""))

    def uninstall(self, host="claude", *extra):
        return main("--agent", host, "--scope", "user", "--home", self.h, "--repo", self.h, "--uninstall", *extra)


class Build(unittest.TestCase):
    def test_reproducible_sorted_fixed_times_no_caches(self):
        a, b = I.build_engine(), I.build_engine()
        self.assertEqual(a, b)
        self.assertTrue(a.startswith(b"#!/usr/bin/env python3\n"))
        with zipfile.ZipFile(io.BytesIO(a)) as z:
            names = z.namelist()
            self.assertEqual(names, sorted(names))
            self.assertIn("__main__.py", names)
            self.assertIn("alharazin_security/data/cwe_policy.json", names)
            self.assertFalse([n for n in names if "__pycache__" in n or n.endswith(".pyc")])
            self.assertEqual({i.date_time for i in z.infolist()}, {(1980, 1, 1, 0, 0, 0)})
            self.assertEqual({i.compress_type for i in z.infolist()}, {zipfile.ZIP_STORED})

    def test_build_script_prints_sha_and_never_overwrites(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        out = os.path.join(d, "e.pyz")
        r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "build_engine.py"), out], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out, "rb") as fh:
            self.assertEqual(r.stdout.split()[0], I._sha(fh.read()))
        r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "build_engine.py"), out], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)                 # exists: refused

    def test_no_engine_source_means_skills_only(self):
        with mock.patch.object(I, "ENGINE_PKG", os.path.join(ROOT, "no-such-folder")):
            h = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, h, True)
            self.assertIn("no engine source", I.place_engine(h)[0])
            self.assertEqual(os.listdir(h), [])


class OneStepPerHost(Base):
    def test_install_check_uninstall_each_host_leaves_nothing(self):
        for host in HOSTS:
            with self.subTest(host=host):
                rc, out = self.install(host)
                self.assertIn("engine placed: " + self.P["engine"], out)
                self.assertIn("launcher written: " + self.P["launcher"], out)
                self.assertIn("is not on your PATH", out)
                self.assertIn("export PATH=", out)
                root = os.path.relpath(os.path.dirname(I.plan(host, "user", self.h, self.h)[0][1]), self.h)
                allowed = {os.path.join(*root.split(os.sep)[:i]) for i in range(1, len(root.split(os.sep)) + 1)}
                allowed |= {os.path.join(root, s) for s in I.SKILLS}
                allowed |= {".local", ".local/share", ".local/bin", I.SHARE_REL, os.path.join(I.BIN_REL, I.LAUNCHER_NAME),
                            os.path.join(I.SHARE_REL, I.ENGINE_NAME), os.path.join(I.SHARE_REL, I.MANIFEST_NAME)}
                outside = {p for p in tree(self.h) if p not in allowed and not any(p.startswith(os.path.join(root, s) + os.sep) for s in I.SKILLS)}
                self.assertEqual(outside, set())             # no write outside the documented paths
                rc, out = self.check(host)
                self.assertEqual(rc, 0, out)
                self.assertIn("engine version " + I.source_version() + " matches the skills version", out)
                rc, out = self.uninstall(host)
                self.assertIn("removed " + self.P["engine"], out)
                self.assertEqual(os.listdir(self.h), [], out)   # nothing left, not even the folders the installer made

    def test_decoy_home_is_never_used(self):
        decoy = os.path.realpath(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, decoy, True)
        env = dict(os.environ, HOME=decoy)
        for args in ((), ("--check",), ("--uninstall",)):
            r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "skills", "install.py"), "--agent", "claude", "--scope", "user",
                                "--home", self.h, "--repo", self.h, *args], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(os.listdir(decoy), [])
        self.assertEqual(os.listdir(self.h), [])


class EngineRuns(Base):
    def test_version_and_doctor_from_the_zipapp(self):
        self.install()
        r = subprocess.run([self.P["launcher"], "--version"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, I.source_version()))
        r = subprocess.run([sys.executable, "-I", self.P["engine"], "doctor", "--json", "--home", self.h, "--repo", self.h],
                           capture_output=True, text=True, cwd=self.h)
        self.assertEqual(r.returncode in (0, 1), True, r.stderr)
        self.assertEqual(json.loads(r.stdout)["engine_version"], I.source_version())

    def test_data_files_and_integrity_read_from_the_archive(self):
        self.install()
        code = ("import sys, json; sys.path.insert(0, sys.argv[1])\n"
                "import alharazin_security as A\n"
                "from alharazin_security import _io, standards, cwe, audit, domains, reportmodel, frameworks, fixplan\n"
                "assert A.__file__.startswith(sys.argv[1] + '/'), A.__file__\n"
                "assert _io.engine_archive() == sys.argv[1]\n"
                "standards.registry(); standards.load_data('owasp2021.json'); audit.load_playbooks(); audit.load_class_catalog()\n"
                "domains.load(); reportmodel._schema(); frameworks.defaults_parts(); assert cwe.VERSION\n"
                "print(json.dumps(fixplan.self_integrity()))\n")
        r = subprocess.run([sys.executable, "-I", "-c", code, self.P["engine"]], capture_output=True, text=True, cwd=self.h)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertTrue(got["record"].startswith("single-file engine alharazin-security.pyz sha256 " + I._sha(I.build_engine())), got)
        sys.path.insert(0, ROOT)
        try:
            from alharazin_security import fixplan, _io
            self.assertIsNone(_io.engine_archive())                       # a checkout is not an archive
            self.assertEqual(got["package_sha256"], fixplan.self_integrity()["package_sha256"])   # same per-file fingerprint
        finally:
            sys.path.remove(ROOT)


class Tamper(Base):
    def test_tampered_engine_is_reported_and_never_run(self):
        self.install()
        marker = os.path.join(self.h, "RAN")
        buf = io.BytesIO(b"#!/usr/bin/env python3\n"); buf.seek(0, 2)
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("__main__.py", f"open({marker!r}, 'w').write('x')\nprint({I.source_version()!r})\n")
        with open(self.P["engine"], "wb") as fh:
            fh.write(buf.getvalue())
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("engine TAMPERED", out)
        self.assertFalse(os.path.exists(marker))           # the replaced engine was not executed
        rc, out = self.uninstall()
        self.assertIn("engine kept", out)
        self.assertTrue(os.path.exists(self.P["engine"]))  # a changed file is kept without --force
        rc, out = self.uninstall("claude", "--force")
        self.assertIn("removed " + self.P["engine"], out)
        self.assertEqual(os.listdir(self.h), [])

    def test_version_mismatch_fails_the_check(self):
        self.install()
        with mock.patch.object(I, "source_version", return_value="9.9.9"):
            rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("DOES NOT match the skills version 9.9.9", out)

    def test_check_without_engine_fails_and_writes_nothing(self):
        I.install("claude", "user", self.h, self.h)
        before = tree(self.h)
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("engine absent", out)
        self.assertEqual(tree(self.h), before)
        rc, out = main("--agent", "claude", "--scope", "user", "--home", self.h, "--repo", self.h, "--check", "--no-engine",
                       env_path=os.environ.get("PATH", ""))
        self.assertIn("engine not checked", out)


class UpdateRules(Base):
    def _fake_old(self, recorded):
        old = b"old engine bytes"
        with open(self.P["engine"], "wb") as fh:
            fh.write(old)
        with open(self.P["manifest"]) as fh:
            m = json.load(fh)
        m["engine"]["sha256"] = I._sha(old) if recorded else "0" * 64
        with open(self.P["manifest"], "w") as fh:
            json.dump(m, fh)

    def test_update_replaces_only_the_recorded_copy(self):
        self.install()
        self._fake_old(recorded=True)
        rc, out = main("--agent", "claude", "--scope", "user", "--home", self.h, "--repo", self.h, "--update")
        self.assertIn("engine placed", out)
        with open(self.P["engine"], "rb") as fh:
            self.assertEqual(fh.read(), I.build_engine())
        self._fake_old(recorded=False)
        rc, out = main("--agent", "claude", "--scope", "user", "--home", self.h, "--repo", self.h, "--update")
        self.assertIn("engine kept", out)
        with open(self.P["engine"], "rb") as fh:
            self.assertEqual(fh.read(), b"old engine bytes")

    def test_install_refuses_a_differing_engine_without_force(self):
        self.install()
        self._fake_old(recorded=True)
        with self.assertRaises(SystemExit):
            self.install()
        rc, out = self.install("claude", "--force")
        self.assertIn("engine placed", out)

    def test_reinstall_is_idempotent(self):
        self.install()
        rc, out = self.install()
        self.assertIn("engine unchanged, identical to this build", out)
        self.assertNotIn("launcher written", out)


class Ownership(Base):
    def test_engine_is_kept_while_another_host_uses_it(self):
        self.install("claude"); self.install("codex")
        rc, out = self.uninstall("claude")
        self.assertIn("engine kept: still recorded for codex:user:", out)
        self.assertTrue(os.path.exists(self.P["engine"]))
        self.assertFalse(os.path.exists(os.path.join(self.h, ".claude")))
        rc, out = self.uninstall("codex")
        self.assertEqual(os.listdir(self.h), [])

    def test_foreign_launcher_and_existing_folders_are_left_alone(self):
        os.makedirs(os.path.dirname(self.P["launcher"]))
        with open(self.P["launcher"], "w") as fh:
            fh.write("#!/bin/sh\necho mine\n")
        rc, out = self.install()
        self.assertIn("was not written by this installer and was left alone", out)
        self.uninstall()
        with open(self.P["launcher"]) as fh:
            self.assertEqual(fh.read(), "#!/bin/sh\necho mine\n")
        self.assertEqual(tree(self.h), {".local", ".local/bin", os.path.join(I.BIN_REL, I.LAUNCHER_NAME)})

    def test_manifest_cannot_point_removal_elsewhere(self):
        other = os.path.realpath(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, other, True)
        self.install()
        with open(self.P["manifest"]) as fh:
            m = json.load(fh)
        m["created_dirs"].append(other)
        for t in m["targets"].values():
            t["created_dirs"].append(other)
        with open(self.P["manifest"], "w") as fh:
            json.dump(m, fh)
        self.uninstall()
        self.assertTrue(os.path.isdir(other))

    def test_symlinked_local_folder_is_refused(self):
        elsewhere = os.path.realpath(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, elsewhere, True)
        os.symlink(elsewhere, os.path.join(self.h, ".local"))
        with self.assertRaises(SystemExit) as cm:
            self.install()
        self.assertIn("refusing", str(cm.exception))
        self.assertEqual(os.listdir(elsewhere), [])

    def test_unreadable_manifest_changes_nothing(self):
        self.install()
        with open(self.P["manifest"], "w") as fh:
            fh.write("{not json")
        with self.assertRaises(SystemExit):
            self.uninstall()
        self.assertTrue(os.path.exists(self.P["engine"]))


class SkillsFindTheEngine(unittest.TestCase):
    def read(self, s):
        with open(os.path.join(ROOT, "skills", s, "SKILL.md"), encoding="utf-8") as fh:
            return fh.read()

    def test_entry_and_engine_skills_name_the_recorded_path(self):
        entry, engine = self.read("alharazin-security"), self.read("alharazin-security-engine")
        self.assertLess(len(entry.splitlines()), 70)
        for t in (entry, engine):
            self.assertIn("~/.local/bin/alharazin-security", t)
            self.assertIn("install-manifest.json", t)
            self.assertIn("If neither exists", t)
            self.assertIn("python3 skills/install.py --agent <this host> --scope user", t)
        self.assertIn("tampered", engine)


if __name__ == "__main__":
    unittest.main()
