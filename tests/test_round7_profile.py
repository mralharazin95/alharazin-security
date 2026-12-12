"""Round 7 slice 1: automatic project profiling (`alharazin-security profile`). Read-only: it must never change the project or run its code."""
import contextlib, hashlib, io, json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from alharazin_security import _io, profile as P  # noqa: E402

LEDGERLITE = os.path.join(ROOT, "bench", "fixtures", "ledgerlite")
NO_TOOLS = dict(which=lambda exe: None, docker=lambda: None)  # docker works, no scanner installed


def tree(path):
    """Hash of every project file. .git is left out: `git status` may refresh git's own index stat cache, which is not project content."""
    h = hashlib.sha256()
    for r, ds, fs in os.walk(path):
        ds[:] = sorted(d for d in ds if d != ".git")
        for f in sorted(fs):
            p = os.path.join(r, f)
            with open(p, "rb") as fh:
                h.update(os.path.relpath(p, path).encode() + b"\0" + fh.read())
    return h.hexdigest()


def git_init(d):
    for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "-A"], ["commit", "-qm", "i"]):
        subprocess.run(["git"] + a, cwd=d, check=True, capture_output=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="r7p-"); self.addCleanup(shutil.rmtree, self.t, True)

    def write(self, rel, text):
        p = os.path.join(self.t, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        _io.owrite(text, p)


class PythonFixture(Base):
    def setUp(self):
        super().setUp()
        self.t = os.path.join(self.t, "repo"); shutil.copytree(LEDGERLITE, self.t, ignore=shutil.ignore_patterns("__pycache__"))
        git_init(self.t)

    def test_languages_tests_git_and_fail_closed_proposal(self):
        p = P.profile(self.t, **NO_TOOLS)
        self.assertEqual(p["schema"], "sdi-profile/1")
        self.assertEqual(list(p["languages"]), ["python"])
        self.assertEqual([c["cmd"] for c in p["test_commands"]], ["python3 -m unittest discover -s tests -q"])
        g = p["git"]
        self.assertTrue(g["is_repo"]); self.assertFalse(g["dirty"]); self.assertEqual(g["branch"], "main")
        self.assertEqual(g["head"], subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.t, capture_output=True, text=True).stdout.strip())
        cfg = p["proposed_config"]
        self.assertEqual((cfg["sandbox"], cfg["sandbox_scope"], cfg["agent_network"]), ("docker", "all", "none"))
        self.assertEqual(cfg["test_cmd"], "python3 -m unittest discover -s tests -q")
        self.assertIsNone(cfg["scan_cmd"])  # no scanner installed and no local ruleset: nothing is invented
        self.assertFalse(p["ready"])
        self.assertTrue(any("scanner" in b for b in p["blockers"]))
        self.assertTrue(p["assumptions"]); self.assertTrue(p["approval_required"])

    def test_local_semgrep_ruleset_is_used_never_a_registry_config(self):
        self.write(".semgrep.yml", "rules: []\n")
        p = P.profile(self.t, which=lambda e: "/x/" + e if e == "semgrep" else None, docker=lambda: None)
        cmd = p["proposed_config"]["scan_cmd"]
        self.assertIn("--config .semgrep.yml", cmd); self.assertIn("--metrics=off", cmd)
        for bad in ("auto", "p/", "r/", "http"):
            self.assertNotIn("--config " + bad, cmd)
        self.assertTrue(p["ready"], p["blockers"])

    def test_semgrep_without_local_rules_is_not_proposed(self):
        p = P.profile(self.t, which=lambda e: "/x/" + e if e == "semgrep" else None, docker=lambda: None)
        self.assertIsNone(p["proposed_config"]["scan_cmd"])
        self.assertTrue(any("ruleset" in a for a in p["assumptions"]))

    def test_dirty_tree_is_reported(self):
        self.write("ledgerlite/new.py", "x = 1\n")
        self.assertTrue(P.profile(self.t, **NO_TOOLS)["git"]["dirty"])

    def test_docker_unusable_keeps_docker_and_blocks(self):
        p = P.profile(self.t, which=lambda e: None, docker=lambda: "daemon not reachable")
        self.assertEqual(p["proposed_config"]["sandbox"], "docker")  # fail closed, never silently unsandboxed
        self.assertFalse(p["ready"]); self.assertTrue(any("Docker" in b for b in p["blockers"]))

    def test_read_only(self):
        before = tree(self.t)
        P.profile(self.t, **NO_TOOLS)
        self.assertEqual(tree(self.t), before)


class Ecosystems(Base):
    def test_node_npm_express_and_test_script(self):
        self.write("package.json", json.dumps({"dependencies": {"express": "^4"}, "devDependencies": {"jest": "^29"}, "scripts": {"test": "jest"}}))
        self.write("package-lock.json", "{}"); self.write("src/app.js", "1\n"); self.write("src/x.ts", "1\n")
        p = P.profile(self.t, **NO_TOOLS)
        self.assertEqual(set(p["languages"]), {"javascript", "typescript"})
        self.assertIn("npm", p["package_managers"]); self.assertIn("express", p["frameworks"])
        self.assertEqual([c["cmd"] for c in p["test_commands"]], ["npm test"])
        self.assertFalse(p["git"]["is_repo"])
        self.assertTrue(any("not a git repository" in b for b in p["blockers"]))

    def test_npm_default_test_placeholder_is_not_a_test_command(self):
        self.write("package.json", json.dumps({"scripts": {"test": "echo \"Error: no test specified\" && exit 1"}}))
        self.assertEqual(P.profile(self.t, **NO_TOOLS)["test_commands"], [])

    def test_python_pytest_poetry_django(self):
        self.write("pyproject.toml", '[tool.poetry]\nname = "a"\n[tool.poetry.dependencies]\ndjango = "^5"\n[tool.pytest.ini_options]\n')
        self.write("poetry.lock", ""); self.write("app/views.py", "1\n")
        p = P.profile(self.t, **NO_TOOLS)
        self.assertIn("poetry", p["package_managers"]); self.assertIn("django", p["frameworks"])
        self.assertEqual(p["test_commands"][0]["cmd"], "python3 -m pytest -q")

    def test_go_and_vendored_dirs_skipped(self):
        self.write("go.mod", "module x\n"); self.write("main.go", "package main\n")
        self.write("node_modules/dep/index.js", "1\n"); self.write(".venv/lib/a.py", "1\n")
        p = P.profile(self.t, **NO_TOOLS)
        self.assertEqual(list(p["languages"]), ["go"])
        self.assertEqual([c["cmd"] for c in p["test_commands"]], ["go test ./..."])


class Cli(Base):
    def test_cli_json(self):
        from alharazin_security.cli import main
        self.write("a.py", "1\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["profile", "--repo", self.t, "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["languages"], {"python": 1})


if __name__ == "__main__":
    unittest.main()
