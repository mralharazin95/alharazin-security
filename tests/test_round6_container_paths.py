"""Round 6 regression tests for the Round 5 live failure ("baseline scan failed; cannot establish evidence" under real Docker).
They run against tests/fake_docker.py, an EMULATOR that reproduces the path failures (host interpreter, unmounted scripts, unmounted rules,
missing scanner in the image). Real Docker is NOT used here; the real run is owner-run (scripts/r5_owner_docker_check.sh)."""
import json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "scripts"))
from alharazin_security import _io, sandbox, repair
from alharazin_security.repair import verify_ledger
import tests.fake_docker as FD
import r5_ledgerlite_e2e as E


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="r6-"); self.addCleanup(shutil.rmtree, self.t, True)
        self.bin = os.path.join(self.t, "bin"); FD.install(self.bin)
        self.log = os.path.join(self.bin, "calls.jsonl")
        self.env = {"PATH": self.bin + os.pathsep + os.environ["PATH"], }
        self._saved = {k: os.environ.get(k) for k in self.env}
        os.environ.update(self.env)
        self.addCleanup(self._restore)
        self.out = os.path.join(self.t, "out")

    def _restore(self):
        for k, v in self._saved.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v

    def calls(self):
        return [json.loads(l) for l in _io.olines(self.log)] if os.path.exists(self.log) else []


class ContainerNativeE2E(Base):
    def test_e2e_in_container_mode_uses_only_container_paths(self):
        res, ev = E.run(self.out, sandbox="docker", scope="all")
        self.assertEqual((res["accepted_rounds"], res["remaining_targets"]), (1, 0), res)
        self.assertTrue(ev["container_native_commands"])
        self.assertTrue(all(ev["sandbox"]["scope"][k] for k in ("tests", "scanner", "agent")))
        self.assertTrue(verify_ledger(os.path.join(self.out, "ledger.jsonl")))
        roles = self.calls()
        self.assertGreaterEqual(len(roles), 5)
        tmp = tempfile.gettempdir()
        for c in roles:
            self.assertEqual(c["argv"][0], "python3", c)  # never a host interpreter path
            for a in c["argv"]:
                self.assertFalse(a.startswith(tmp) or a.startswith(sys.executable), c)  # no host temp paths inside the container
            self.assertIn(("--network", "none"), [tuple(f) for f in c["flags"]])
        self.assertEqual(ev["sandbox"]["scope"]["extra_mounts"].keys(), {"agent", "scanner"})
        for specs in ev["sandbox"]["scope"]["extra_mounts"].values():
            self.assertTrue(all(sp.endswith(":ro") for sp in specs))

    def test_round5_style_host_paths_fail_with_actionable_diagnostic(self):
        """What the owner hit: host interpreter and host script paths inside the container. Must fail closed AND say why."""
        src = os.path.join(self.t, "repo"); os.makedirs(src)
        sb = sandbox.Sandbox(effective="docker")
        scanner = os.path.join(self.t, "scan.py"); _io.owrite("pass\n", scanner)
        snap = repair.scan(f"{sys.executable} {scanner} {{src}} {{out}}", src, os.path.join(self.t, "o", "x.sarif"), 20, [], "b", sb=sb)
        self.assertFalse(snap.provenance.executed_ok)
        self.assertIn("exit code 127", snap.diag); self.assertIn("container-native", snap.diag); self.assertIn("--mount scanner=", snap.diag)

    def test_baseline_error_carries_the_diagnostic(self):
        # Reproduce the owner's failure through the full engine: host python path as the scanner command, scope all.
        import contextlib, io
        from alharazin_security.cli import main
        repo = os.path.join(self.t, "repo2"); shutil.copytree(E.FIXTURE, repo, ignore=shutil.ignore_patterns("__pycache__"))
        for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "i"]):
            subprocess.run(["git"] + a, cwd=repo, check=True, capture_output=True)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = main(["fix", "--repo", repo, "--scan-cmd", f"{sys.executable} /nonexistent/scan.py {{src}} {{out}}", "--test-cmd", "python3 -c pass",
                       "--agent-cmd", "python3 -c pass", "--sandbox", "docker", "--sandbox-scope", "all", "--out", self.out])
        self.assertEqual(rc, 2)
        self.assertIn("baseline scan failed", err.getvalue()); self.assertIn("exit code 127", err.getvalue())

    def test_semgrep_missing_in_image_is_reported_not_hidden(self):
        with self.assertRaises(SystemExit) as cm:
            E.run(self.out, sandbox="docker", scope="all", scanner="semgrep")
        self.assertIn("--scanner-image", str(cm.exception))
        with self.assertRaises(RuntimeError) as cm2:
            E.run(self.out + "2", sandbox="docker", scope="all", scanner="semgrep", scanner_image="example/no-semgrep:pinned")
        self.assertIn("exit code 127", str(cm2.exception)); self.assertIn("semgrep", str(cm2.exception))

    def test_rules_are_mounted_readonly_at_rules(self):
        try:
            E.run(self.out, sandbox="docker", scope="all", scanner="semgrep", scanner_image="example/no-semgrep:pinned")
        except RuntimeError:
            pass
        sc = [c for c in self.calls() if c["argv"][0] == "semgrep"][0]
        self.assertEqual(sc["image"], "example/no-semgrep:pinned")
        vs = [v for f, v in sc["flags"] if f == "-v"]
        self.assertTrue(any(v.endswith(":/rules:ro") for v in vs), vs)
        self.assertIn("/rules/ledgerlite-cwe78.yml", sc["argv"])


class MountValidation(unittest.TestCase):
    def test_rejects_unsafe_mounts(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        for bad in ("/:/x:ro", f"{d}:/work:ro", f"{d}:/out/sub", "relative:/x", f"{d}", f"{d}:rel", "/var/run/docker.sock:/s", "/nonexistent-r6:/x"):
            with self.assertRaises(ValueError, msg=bad):
                sandbox.parse_mount(bad)
        self.assertEqual(sandbox.parse_mount(f"{d}:/tools")[2], "ro")
        self.assertEqual(sandbox.parse_mount(f"{d}:/tools:rw")[2], "rw")

    def test_unknown_role_rejected(self):
        from alharazin_security.cli import main
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            pass
        cfg = repair.FixConfig(repo=".", scan_cmd="x", test_cmd="x", agent_cmd="x", mounts=["bogus=/tmp:/x"], sandbox="docker")
        # fix() validates mounts before running anything
        with self.assertRaises((ValueError, RuntimeError)):
            repair.fix(cfg)


if __name__ == "__main__":
    unittest.main()


class ContainerTmpIsNative(unittest.TestCase):
    def test_tmpfs_and_home_use_container_path_not_host_tempdir(self):
        """Mac acceptance 2026-12-11: the host's gettempdir() (/var/folders/.../T on macOS) became the tmpfs mount point and HOME, so the
        container had no writable /tmp and real semgrep failed with 'No usable temporary directory'. Linux hosts hid it (/tmp == /tmp)."""
        old = tempfile.tempdir
        tempfile.tempdir = "/var/folders/xx/host-only/T"
        try:
            argv = sandbox.Sandbox(effective="docker").wrap(["semgrep", "--version"], "/w")
        finally:
            tempfile.tempdir = old
        self.assertEqual(argv[argv.index("--tmpfs") + 1], "/tmp:rw,size=256m")
        self.assertIn("HOME=/tmp", argv)
        self.assertFalse([a for a in argv if "/var/folders" in a])


class ContainerSarifUris(Base):
    def test_container_absolute_uris_are_relative_to_work(self):
        """Mac acceptance 2026-12-11: real semgrep in the container reports /work/<file>; the engine stored 'work/<file>', so the diff gate
        rejected the synthetic fix as 'file outside the brief changed'. The emulator maps /work to the host path before the scanner runs,
        so only a literal container URI reproduces it."""
        src = os.path.join(self.t, "repo"); os.makedirs(src)
        tools = os.path.join(self.t, "tools"); os.makedirs(tools)
        outd = os.path.join(self.t, "o"); os.makedirs(outd)
        _io.owrite('import json, sys\njson.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": []}}, "results": [{"ruleId": "r", '
                   '"message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/work/app.py"}, "region": {"startLine": 3}}}]}]}]}, '
                   'open(sys.argv[2], "w"))\n', os.path.join(tools, "s.py"))
        sb = sandbox.Sandbox(effective="docker", role_mounts={"scanner": [(tools, "/tools", "ro")]})
        snap = repair.scan("python3 /tools/s.py {src} {out}", src, os.path.join(outd, "x.sarif"), 20, [], "b", sb=sb)
        self.assertEqual([f.uri for f in snap.findings.values()], ["app.py"])
