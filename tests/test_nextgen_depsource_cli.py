"""Matrix row 23: `alharazin-security dep-source`, the CLI of the dependency source review (alharazin_security/depsource.py).

All offline: archives are built in memory, the network function (depsource._fetch) is mocked, and every refusal must come with an
alharazin-depsource/1 evidence record (so a missing subcommand cannot pass a negative test by argparse's exit code 2 alone)."""
import contextlib
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from alharazin_security import cli as CLI  # noqa: E402
from alharazin_security import depsource as DS  # noqa: E402

FIELDS = ("schema", "ecosystem", "package", "version", "sha256_pinned", "network_approved", "status", "exit_code", "source",
          "sha256_actual", "sha256_verified", "refusals", "tree", "provenance", "resources", "limits", "executed", "execution_statement")


def tar_bytes(members):
    """members: (name, data, kind) with kind 'f' (file), 'd' (dir) or 'sym' (data = link target)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "d":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.out = os.path.join(self.tmp, "out")
        self.marker = os.path.join(self.tmp, "EXECUTED")
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.tmp]), shutil.rmtree(self.tmp, ignore_errors=True)))

    def sdist(self, name="demo", version="1.0"):
        # setup.py and an npm-style install script would leave a marker file if anything ever ran them
        evil = f"open({self.marker!r}, 'w').write('ran')\n".encode()
        return tar_bytes([(f"{name}-{version}/", b"", "d"), (f"{name}-{version}/setup.py", evil, "f"),
                          (f"{name}-{version}/{name}/__init__.py", evil, "f"),
                          (f"{name}-{version}/package.json", b'{"scripts": {"install": "touch EXECUTED"}}', "f")])

    def save(self, data, fn="a.tar.gz"):
        p = os.path.join(self.tmp, fn)
        with open(p, "wb") as fh:
            fh.write(data)
        return p, hashlib.sha256(data).hexdigest()

    def run_inproc(self, *args):
        """Run the real CLI entry point in-process (so the mocked network function applies). Returns (code, evidence, stderr)."""
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            try:
                code = CLI.main(["dep-source"] + list(args))
            except SystemExit as x:
                code = x.code
        try:
            ev = json.loads(o.getvalue())
        except ValueError:
            ev = None
        return code, ev, e.getvalue()

    def run_proc(self, *args, env=None):
        r = subprocess.run([sys.executable, "-B", "-m", "alharazin_security", "dep-source"] + list(args), capture_output=True,
                           text=True, cwd=self.tmp, env=dict(env or os.environ, PYTHONPATH=ROOT))
        try:
            ev = json.loads(r.stdout)
        except ValueError:
            ev = None
        return r.returncode, ev, r.stderr

    def assert_refused(self, res, code=2, status="refused"):
        c, ev, err = res
        self.assertIsNotNone(ev, f"no evidence record; stderr: {err}")
        self.assertEqual(ev["schema"], "alharazin-depsource/1")
        self.assertEqual((c, ev["exit_code"], ev["status"]), (code, code, status), ev["refusals"])
        self.assertTrue(ev["refusals"])
        self.assertFalse(ev["sha256_verified"])
        self.assertIsNone(ev["tree"])
        self.assertFalse(ev["executed"])
        self.assertFalse(os.path.exists(self.marker))
        ds = os.path.join(self.out, "dependency-sources")
        self.assertEqual(os.listdir(ds) if os.path.isdir(ds) else [], [], "a refusal must leave no extracted output")
        self.assertTrue(os.path.isfile(ev["evidence_file"]), "the refusal itself is recorded")
        return ev


class Positive(Base):
    def test_local_archive_with_pinned_sha256_gives_evidence_and_tree(self):
        data = self.sdist()
        p, sha = self.save(data)
        c, ev, err = self.run_proc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", sha,
                                   "--out", self.out, "--archive", p)
        self.assertEqual(c, 0, err)
        for k in FIELDS:
            self.assertIn(k, ev)
        self.assertEqual(ev["schema"], "alharazin-depsource/1")
        self.assertEqual((ev["status"], ev["exit_code"], ev["refusals"]), ("ok", 0, []))
        self.assertEqual((ev["package"], ev["version"], ev["ecosystem"]), ("demo", "1.0", "pypi"))
        self.assertTrue(ev["sha256_verified"])
        self.assertEqual(ev["sha256_actual"], sha)
        self.assertFalse(ev["network_approved"])
        self.assertEqual((ev["source"]["kind"], ev["source"]["path"]), ("local", p))
        res = ev["resources"]
        self.assertEqual((res["bytes_downloaded"], res["bytes_read_local"]), (0, len(data)))
        self.assertEqual((res["entries"], res["files"]), (4, 3))
        self.assertGreater(res["bytes_extracted"], 0)
        self.assertIsInstance(res["duration_seconds"], float)
        self.assertEqual(ev["limits"]["max_entries"], DS.MAX_FILES)
        self.assertFalse(ev["executed"])
        self.assertIn("nothing from the package was executed", ev["execution_statement"])
        self.assertTrue(os.path.isfile(os.path.join(ev["tree"], "demo-1.0", "setup.py")))
        with open(ev["provenance"]) as fh:
            self.assertEqual(json.load(fh)["sha256"], sha)
        with open(ev["evidence_file"]) as fh:
            on_disk = json.load(fh)
        self.assertEqual(on_disk["sha256_actual"], sha)
        self.assertEqual(on_disk["status"], "ok")
        self.assertFalse(os.path.exists(self.marker), "setup.py, package code or install scripts must never run")

    def test_network_path_fetches_only_the_exact_npm_artifact(self):
        data = self.sdist("left-pad", "1.3.0")
        sha = hashlib.sha256(data).hexdigest()
        with mock.patch.object(DS, "_fetch", return_value=data) as fetch:
            c, ev, err = self.run_inproc("--ecosystem", "npm", "--package", "@scope/left-pad", "--version", "1.3.0",
                                         "--sha256", sha, "--out", self.out, "--allow-network")
        self.assertEqual(c, 0, err)
        fetch.assert_called_once_with("https://registry.npmjs.org/@scope/left-pad/-/left-pad-1.3.0.tgz")
        self.assertTrue(ev["network_approved"])
        self.assertEqual(ev["source"], {"kind": "network", "url": "https://registry.npmjs.org/@scope/left-pad/-/left-pad-1.3.0.tgz"})
        self.assertEqual((ev["resources"]["bytes_downloaded"], ev["resources"]["bytes_read_local"]), (len(data), 0))
        self.assertFalse(os.path.exists(self.marker))

    def test_network_path_pypi_url_must_name_the_exact_version(self):
        data = self.sdist("my_pkg", "2.0.1")
        sha = hashlib.sha256(data).hexdigest()
        url = "https://files.pythonhosted.org/packages/ab/cd/0123abcd/my_pkg-2.0.1.tar.gz"
        with mock.patch.object(DS, "_fetch", return_value=data) as fetch:
            c, ev, err = self.run_inproc("--ecosystem", "pypi", "--package", "My-Pkg", "--version", "2.0.1", "--sha256", sha,
                                         "--out", self.out, "--allow-network", "--url", url)
        self.assertEqual(c, 0, err)
        fetch.assert_called_once_with(url)
        whl = "https://files.pythonhosted.org/packages/ab/cd/ef/my_pkg-2.0.1-py3-none-any.whl"
        self.assertEqual(DS.artifact_url("pypi", "my-pkg", "2.0.1", whl), whl)


class Negative(Base):
    def test_wrong_sha256_is_an_integrity_failure_and_nothing_is_extracted(self):
        p, sha = self.save(self.sdist())
        ev = self.assert_refused(self.run_proc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", "f" * 64,
                                               "--out", self.out, "--archive", p), code=3, status="integrity_failure")
        self.assertEqual(ev["sha256_actual"], sha)
        self.assertIn("sha256 mismatch", ev["refusals"][0])

    def test_network_sha256_mismatch_is_exit_3(self):
        with mock.patch.object(DS, "_fetch", return_value=self.sdist()) as fetch:
            ev = self.assert_refused(self.run_inproc("--ecosystem", "npm", "--package", "demo", "--version", "1.0.0", "--sha256",
                                                     "0" * 64, "--out", self.out, "--allow-network"), code=3, status="integrity_failure")
        fetch.assert_called_once()
        self.assertGreater(ev["resources"]["bytes_downloaded"], 0)

    def test_offline_default_without_archive_refuses_and_never_fetches(self):
        env = {"ALHARAZIN_SECURITY_ALLOW_NETWORK": "1", "ALHARAZIN_ALLOW_NETWORK": "true", "SDI_DRIFT_ALLOW_NETWORK": "1",
               "HTTPS_PROXY": "http://127.0.0.1:9", "ALLOW_NETWORK": "1"}
        with mock.patch.object(DS, "_fetch", side_effect=AssertionError("network used")) as fetch, mock.patch.dict(os.environ, env):
            for eco, ver in (("pypi", "1.0"), ("npm", "1.0.0")):
                ev = self.assert_refused(self.run_inproc("--ecosystem", eco, "--package", "demo", "--version", ver, "--sha256",
                                                         "0" * 64, "--out", self.out))
                self.assertIn("offline by default", ev["refusals"][0])
                self.assertFalse(ev["network_approved"])
                self.assertEqual(ev["resources"]["bytes_downloaded"], 0)
            fetch.assert_not_called()

    def test_bad_package_names_and_versions_are_refused(self):
        p, sha = self.save(self.sdist())
        names = ["../demo", "demo/../x", "a/b", "https://evil.example/demo", "-demo", "--help-x", "de mo", "demo\n", "a..b",
                 "C:demo", "demo\\x", ".demo", "@scope/../x", "\x00demo", "d" * 300]
        versions = ["../1.0", "1.0/../..", "1 0", "-1", "..", "1.0\n", ">=1.0", "1.0;rm", "latest", "", "1..0"]
        for eco, good_ver in (("pypi", "1.0"), ("npm", "1.0.0")):
            for n in names + (["Demo", "@Scope/demo"] if eco == "npm" else ["@scope/demo", "demo.", "demo-"]):
                with self.subTest(eco=eco, name=n):
                    self.assert_refused(self.run_inproc("--ecosystem", eco, f"--package={n}", "--version", good_ver,
                                                        "--sha256", sha, "--out", self.out, "--archive", p))
            for v in versions + (["1.0", "1.0.0.0", "^1.0.0"] if eco == "npm" else []):
                with self.subTest(eco=eco, version=v):
                    self.assert_refused(self.run_inproc("--ecosystem", eco, "--package", "demo", f"--version={v}",
                                                        "--sha256", sha, "--out", self.out, "--archive", p))

    def test_url_passed_as_package_is_refused_and_never_fetched(self):
        with mock.patch.object(DS, "_fetch", side_effect=AssertionError("network used")) as fetch:
            for pkg in ("https://evil.example/x-1.0.tar.gz", "files.pythonhosted.org/packages/x", "git+https://e.example/x",
                        "file:///etc/passwd"):
                for eco, ver in (("pypi", "1.0"), ("npm", "1.0.0")):
                    self.assert_refused(self.run_inproc("--ecosystem", eco, f"--package={pkg}", "--version", ver, "--sha256",
                                                        "0" * 64, "--out", self.out, "--allow-network"))
            fetch.assert_not_called()

    def test_untrusted_or_mismatched_network_sources_are_impossible(self):
        sha = "0" * 64
        bad = ["https://evil.example/packages/aa/demo-1.0.tar.gz", "http://files.pythonhosted.org/packages/aa/demo-1.0.tar.gz",
               "https://files.pythonhosted.org.evil.example/packages/aa/demo-1.0.tar.gz",
               "https://u:p@files.pythonhosted.org/packages/aa/demo-1.0.tar.gz",
               "https://files.pythonhosted.org:8443/packages/aa/demo-1.0.tar.gz",
               "https://registry.npmjs.org/demo/-/demo-1.0.tgz", "https://files.pythonhosted.org/packages/../demo-1.0.tar.gz",
               "https://files.pythonhosted.org/packages/aa/demo-1.0.tar.gz?x=1", "https://files.pythonhosted.org/packages/aa/demo-1.0.tar.gz#f",
               "https://files.pythonhosted.org/packages/aa/other-1.0.tar.gz", "https://files.pythonhosted.org/packages/aa/demo-1.1.tar.gz",
               "https://files.pythonhosted.org/packages/aa/demo-1.0.exe", "https://files.pythonhosted.org/packages/aa/%2e%2e/demo-1.0.tar.gz",
               "https://files.pythonhosted.org/simple/demo/demo-1.0.tar.gz", "https://files.pythonhosted.org/packages/aa/demo-1.0.tar.gz\n"]
        with mock.patch.object(DS, "_fetch", side_effect=AssertionError("network used")) as fetch:
            for url in bad:
                with self.subTest(url=url):
                    self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256",
                                                        sha, "--out", self.out, "--allow-network", f"--url={url}"))
            # npm never takes a URL; PyPI with network needs one; a URL without network approval is refused too
            self.assert_refused(self.run_inproc("--ecosystem", "npm", "--package", "demo", "--version", "1.0.0", "--sha256", sha,
                                                "--out", self.out, "--allow-network", "--url", "https://evil.example/demo-1.0.0.tgz"))
            self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", sha,
                                                "--out", self.out, "--allow-network"))
            self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", sha,
                                                "--out", self.out, "--url", "https://files.pythonhosted.org/packages/aa/demo-1.0.tar.gz"))
            fetch.assert_not_called()

    def test_network_flag_without_a_valid_pin_is_refused(self):
        with mock.patch.object(DS, "_fetch", side_effect=AssertionError("network used")) as fetch:
            c, ev, err = self.run_inproc("--ecosystem", "npm", "--package", "demo", "--version", "1.0.0", "--out", self.out,
                                         "--allow-network")
            self.assertEqual(c, 2)
            self.assertIn("--sha256", err)                         # required argument: argparse refuses before anything runs
            for pin in ("not-a-hash", "F" * 64, "0" * 63, "0" * 65, "", "0" * 63 + "\n"):
                self.assert_refused(self.run_inproc("--ecosystem", "npm", "--package", "demo", "--version", "1.0.0",
                                                    f"--sha256={pin}", "--out", self.out, "--allow-network"))
            fetch.assert_not_called()

    def test_archive_and_network_together_are_refused(self):
        p, sha = self.save(self.sdist())
        with mock.patch.object(DS, "_fetch", side_effect=AssertionError("network used")) as fetch:
            self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", sha,
                                                "--out", self.out, "--archive", p, "--allow-network"))
            fetch.assert_not_called()

    def test_unsafe_archives_are_refused_with_evidence(self):
        cases = {"traversal": [("../escape.py", b"x", "f")], "absolute": [("/abs.py", b"x", "f")],
                 "symlink": [("demo/ok.py", b"x", "f"), ("demo/link", "/etc/passwd", "sym")],
                 "oversized-member": [("demo/big.bin", b"\0" * (DS.MAX_FILE + 1), "f")],
                 "too-many-members": [(f"demo/f{i}", b"", "f") for i in range(DS.MAX_FILES + 1)]}
        for label, members in cases.items():
            with self.subTest(label):
                p, sha = self.save(tar_bytes(members), fn=f"{label}.tar.gz")
                ev = self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256",
                                                         sha, "--out", self.out, "--archive", p))
                self.assertEqual(ev["sha256_actual"], sha)         # integrity held; the content rules refused it
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escape.py")))

    def test_missing_or_special_local_archive_is_refused(self):
        self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", "0" * 64,
                                            "--out", self.out, "--archive", os.path.join(self.tmp, "nope.tar.gz")))
        fifo = os.path.join(self.tmp, "fifo")
        os.mkfifo(fifo)
        self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", "0" * 64,
                                            "--out", self.out, "--archive", fifo))

    def test_gzip_bomb_is_bounded(self):
        bomb = tar_bytes([("demo/a", b"\0" * (4 << 20), "f"), ("demo/b", b"\0" * (4 << 20), "f"), ("demo/c", b"\0" * (4 << 20), "f")])
        self.assertLess(len(bomb), 64 << 10)
        p, sha = self.save(bomb)
        ev = self.assert_refused(self.run_inproc("--ecosystem", "pypi", "--package", "demo", "--version", "1.0", "--sha256", sha,
                                                 "--out", self.out, "--archive", p))
        self.assertIn("ratio", " ".join(ev["refusals"]))


class Interface(unittest.TestCase):
    def test_help_names_every_flag_and_the_network_flag_is_a_plain_switch(self):
        r = subprocess.run([sys.executable, "-B", "-m", "alharazin_security", "dep-source", "--help"], capture_output=True, text=True,
                           env=dict(os.environ, PYTHONPATH=ROOT))
        self.assertEqual(r.returncode, 0, r.stderr)
        for f in ("--ecosystem", "--package", "--version", "--sha256", "--out", "--archive", "--url", "--allow-network"):
            self.assertIn(f, r.stdout)
        self.assertNotIn("ALLOW_NETWORK", open(DS.__file__, encoding="utf-8").read(), "no environment switch for the network")


if __name__ == "__main__":
    unittest.main()
