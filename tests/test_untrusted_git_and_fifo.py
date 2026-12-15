"""Controlled-fixture quality review, untrusted target repository.

D-Q2: a target's .git/config can name programs that git starts even on a read (core.fsmonitor, hooks in hooks/ and git >= 2.54
`hook.<name>.command`, filter/diff drivers named in info/attributes). No git call the engine makes, and no git started by a scanner child
(fix-plan / fix-check scan command, `git` subcommand, adapters), may run one of them.
D-Q3: a FIFO named *.py in the tree must never block recon, audit-report (source_hash) or `orchestrate plan`: it is skipped and recorded.
D-Q14: a skipped symlink's target path never lands in architecture.json."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from alharazin_security import _io  # noqa: E402
from alharazin_security.cli import main  # noqa: E402
from test_fix import APP, SCANNER, TEST  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
GOOD = ("PASSWORD = 'hunter2'", "PASSWORD = os.environ.get('PW')")
# The scanner stub first starts git itself in the tree it scans, as semgrep does for its file list.
GIT_SCANNER = ("import subprocess as _sp, sys as _s\n"
               "for _a in (['status', '--porcelain'], ['diff', 'HEAD'], ['log', '-p', '-1']):\n"
               "    _sp.run(['git'] + _a, cwd=_s.argv[1], capture_output=True)\n") + SCANNER


def g(repo, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a], cwd=repo, check=True, capture_output=True,
                          text=True).stdout.strip()


def quiet(argv):
    o, e = io.StringIO(), io.StringIO()
    with redirect_stdout(o), redirect_stderr(e):
        rc = main(argv)
    return rc, o.getvalue(), e.getvalue()


class HostileGitConfig(unittest.TestCase):
    def setUp(self):
        self.t = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        saved = {k: v for k, v in os.environ.items() if k.startswith("GIT_CONFIG_")}   # fix/fix-check export overrides into os.environ
        self.addCleanup(lambda: ([os.environ.pop(k) for k in [k for k in os.environ if k.startswith("GIT_CONFIG_")]], os.environ.update(saved)))
        self.repo, self.m = os.path.join(self.t, "repo"), os.path.join(self.t, "markers")
        os.makedirs(os.path.join(self.repo, "tests")); os.makedirs(self.m)
        _io.owrite(APP, os.path.join(self.repo, "app.py"), "w")
        _io.owrite(TEST, os.path.join(self.repo, "tests", "check.py"), "w")
        self.scanner = os.path.join(self.t, "scanner.py")
        _io.owrite(GIT_SCANNER, self.scanner, "w")
        g(self.repo, "init", "-q", "-b", "main"); g(self.repo, "add", "."); g(self.repo, "commit", "-qm", "init")
        self.base = g(self.repo, "rev-parse", "HEAD")
        g(self.repo, "switch", "-q", "-c", "agent")
        p = os.path.join(self.repo, "app.py"); _io.owrite(_io.oread(p).replace(*GOOD), p, "w")
        g(self.repo, "commit", "-qam", "agent patch"); g(self.repo, "switch", "-q", "main")
        # From here on, plain git must not run in the repository: the hostile configuration below would fire.
        tool = os.path.join(self.t, "mark.sh")         # mark.sh NAME [file...]: touch a marker, then behave like cat
        _io.owrite(f"#!/bin/sh\ntouch '{self.m}'/\"$1\"\nshift\nif [ $# -gt 0 ]; then cat \"$@\"; else cat; fi\n", tool, "w")
        os.chmod(tool, 0o755)
        fsmon = os.path.join(self.t, "fsmonitor.sh")
        _io.owrite(f"#!/bin/sh\ntouch '{self.m}/fsmonitor'\nexit 1\n", fsmon, "w"); os.chmod(fsmon, 0o755)
        gd = os.path.join(self.repo, ".git")
        for h in ("pre-commit", "post-commit", "post-checkout", "post-index-change", "reference-transaction", "pre-auto-gc"):
            hp = os.path.join(gd, "hooks", h)
            _io.owrite(f"#!/bin/sh\ntouch '{self.m}/hook-{h}'\n", hp, "w"); os.chmod(hp, 0o755)
        _io.owrite("* filter=evil diff=evil\n", os.path.join(gd, "info", "attributes"), "w")
        with open(os.path.join(gd, "config"), "a") as fh:
            fh.write(f'[core]\n\tfsmonitor = {fsmon}\n'
                     f'[filter "evil"]\n\tclean = {tool} filter-clean\n\tsmudge = {tool} filter-smudge\n'
                     f'[diff "evil"]\n\ttextconv = {tool} textconv\n'
                     f'[hook "evil"]\n\tcommand = touch {self.m}/config-hook\n\tevent = post-checkout\n\tevent = pre-commit\n'
                     f'\tevent = reference-transaction\n')
        for f in ("app.py", os.path.join("tests", "check.py")):   # stat change: git status must re-read the content (clean filter)
            os.utime(os.path.join(self.repo, f), (1, 1))

    def markers(self):
        return sorted(os.listdir(self.m))

    def test_control_plain_git_fires_the_markers(self):
        """Negative control: the fixture is hostile, so a plain `git status` does run repository programs."""
        subprocess.run(["git", "status", "--porcelain"], cwd=self.repo, capture_output=True)
        self.assertIn("fsmonitor", self.markers())

    def test_engine_git_helpers_run_no_repository_program(self):
        from alharazin_security import attest, evidence, lifecycle, profile, provenance, realfix, scan
        provenance.git_head(self.repo)
        scan.git_toplevel(self.repo); evidence.git_head(self.repo); profile._branch(self.repo)
        lifecycle._git(["status", "--porcelain"], self.repo)
        realfix.git(["status", "--porcelain"], self.repo); realfix.git(["diff", "HEAD"], self.repo); realfix.git(["log", "-p", "-1"], self.repo)
        attest._tree_of(self.repo, "HEAD")                       # worktree add: checkout hooks, smudge filter
        self.assertEqual(self.markers(), [])

    def test_git_subcommand_scanner_child_runs_no_repository_program(self):
        from alharazin_security.cli import snapshots_from_git
        snaps = snapshots_from_git(self.repo, "main..agent", f"{sys.executable} {self.scanner} {{src}} {{out}}")
        self.assertEqual(len(snaps), 2)
        self.assertEqual(self.markers(), [])

    def test_adapter_scanner_child_runs_no_repository_program(self):
        from alharazin_security import adapters
        stub = os.path.join(self.t, "stubscan")
        _io.owrite(f"#!{sys.executable}\nimport subprocess, sys\nsubprocess.run(['git', 'status'], capture_output=True)\n"
                   "open(sys.argv[2], 'w').write('[]')\n", stub, "w")
        os.chmod(stub, 0o755)

        class Stub(adapters.Adapter):
            name, binary = "stub", stub

            def version(self):
                return "1"

            def argv(self, src, out):
                return [stub, src, out]

            def parse(self, out, src):
                return [], {}
        wd = os.path.join(self.t, "wd"); os.makedirs(wd)
        run, _ = Stub().run(self.repo, wd)
        self.assertEqual(run.status, "ok", run.note)
        self.assertEqual(self.markers(), [])

    def test_fix_plan_and_fix_check_scan_command_runs_no_repository_program(self):
        py, out = sys.executable, os.path.join(self.t, "out")
        rc, o, e = quiet(["fix-plan", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                          "--sandbox", "off", "--out", out, "--json"])
        self.assertEqual(rc, 0, e)
        self.assertEqual(self.markers(), [], "fix-plan")
        rc, o, e = quiet(["fix-check", "--repo", self.repo, "--base", self.base, "--branch", "agent", "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}",
                          "--test-cmd", f"{py} tests/check.py", "--sandbox", "off", "--out", os.path.join(self.t, "out2")])
        self.assertEqual(rc, 0, o + e)                           # the good patch is still accepted
        self.assertEqual(self.markers(), [], "fix-check")


class FifoAndSymlinkInTree(unittest.TestCase):
    def setUp(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFOs on this platform")
        self.t = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.repo = os.path.join(self.t, "repo"); os.makedirs(os.path.join(self.repo, "pkg"))
        _io.owrite("import os\n\n\ndef f(x):\n    return os.system(x)\n", os.path.join(self.repo, "pkg", "app.py"), "w")
        os.mkfifo(os.path.join(self.repo, "pkg", "pipe.py"))
        self.outside = os.path.join(self.t, "secret-outside-dir", "outside.py")
        os.makedirs(os.path.dirname(self.outside)); _io.owrite("X = 1\n", self.outside, "w")
        os.symlink(self.outside, os.path.join(self.repo, "pkg", "linked.py"))

    def run_py(self, code, timeout=30):
        try:
            return subprocess.run([sys.executable, "-B", "-c", code, self.repo], cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            self.fail("blocked on the FIFO (killed after %ss): %s" % (timeout, code[:80]))

    def test_recon_source_hash_and_orchestrate_plan_do_not_block(self):
        r = self.run_py("import sys, json; from alharazin_security import audit, provenance\n"
                        "a = audit.recon(sys.argv[1]); print(json.dumps(a['scope']['excluded'])); print(provenance.source_hash(sys.argv[1]))")
        self.assertEqual(r.returncode, 0, r.stderr)
        excluded = json.loads(r.stdout.splitlines()[0])
        self.assertIn({"path": "pkg/pipe.py", "rule": "non-regular-skipped", "files": 1, "kind": "fifo"}, excluded)
        out = os.path.join(self.t, "out")
        for argv in (["recon", "--repo", self.repo, "--out", out], ["orchestrate", "plan", "--repo", self.repo, "--out", out]):
            r = self.run_py("import sys; from alharazin_security.cli import main; sys.exit(main(%r))" % (argv,))
            self.assertNotIn("Traceback", r.stderr, argv)

    def test_skipped_symlink_target_is_not_recorded(self):
        out = os.path.join(self.t, "out")
        r = self.run_py("import sys; from alharazin_security.cli import main; sys.exit(main(%r))" % (["recon", "--repo", self.repo, "--out", out],))
        self.assertEqual(r.returncode, 0, r.stderr)
        text = _io.oread(os.path.join(out, "architecture.json"))
        self.assertNotIn("secret-outside-dir", text)
        hit = [e for e in json.loads(text)["scope"]["excluded"] if e["path"] == "pkg/linked.py"]
        self.assertEqual(hit, [{"path": "pkg/linked.py", "rule": "symlink-skipped", "files": 1, "target": "points outside repository"}])


class SafeGitUnit(unittest.TestCase):
    def test_diff_log_show_never_use_drivers_and_env_reaches_children(self):
        from alharazin_security import safegit
        self.assertEqual(safegit.argv(["-c", "a=b", "diff", "HEAD"])[:5], ["git", "-c", "a=b", "diff", "--no-ext-diff"])
        self.assertIn("--no-textconv", safegit.argv(["log", "-p"])); self.assertNotIn("--no-textconv", safegit.argv(["status"]))
        env = safegit.env(None, {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "x.y", "GIT_CONFIG_VALUE_0": "z", "GIT_EXTERNAL_DIFF": "evil"})
        pairs = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
        self.assertEqual(pairs["x.y"], "z")                      # caller overrides kept
        self.assertEqual((pairs["core.fsmonitor"], pairs["core.hooksPath"], pairs["protocol.ext.allow"]), ("false", os.devnull, "never"))
        self.assertNotIn("GIT_EXTERNAL_DIFF", env)


if __name__ == "__main__":
    unittest.main()
