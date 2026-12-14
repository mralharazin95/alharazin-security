"""Gemini CLI thin adapter: the installer places the ONE canonical skill set in Gemini's folders byte for byte, warns about trust, consent
and same-name shadowing, reports installed copies with --check, and uninstalls only what it installed. The canonical SKILL.md files must
meet Gemini CLI's discovery rules (geminicli.com docs, 2026-12-14). Every test uses a temporary HOME and workspace; the real ~/.gemini is
never read or written."""
import contextlib, hashlib, importlib.util, io, os, re, shutil, stat, tempfile, unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location("inst_gemini", os.path.join(ROOT, "skills", "install.py"))
I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)


def tree(root):
    """{relative path: sha256} with the installer's own filter (Python caches skipped). A symlink in the package fails the comparison."""
    out = {}
    for r, ds, fs in os.walk(root):
        ds[:] = [d for d in ds if d != "__pycache__"]
        for f in fs:
            p = os.path.join(r, f)
            if f.endswith(".pyc"):
                continue
            if os.path.islink(p):
                out[os.path.relpath(p, root)] = "symlink"
                continue
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


def run(*argv, path=None):
    buf = io.StringIO()
    with mock.patch.dict(os.environ, {"PATH": path or os.path.join(os.sep, "nonexistent-bin")}), contextlib.redirect_stdout(buf):
        I.main(list(argv))
    return buf.getvalue()


class CanonicalSkillMeetsGeminiRules(unittest.TestCase):
    def frontmatter(self, s):
        with open(os.path.join(ROOT, "skills", s, "SKILL.md"), "rb") as fh:
            raw = fh.read()
        self.assertTrue(raw.startswith(b"---\n"), s + ": frontmatter must be the very first bytes (no BOM, title, comment or blank line)")
        lines = raw.decode("utf-8").split("\n")
        end = lines.index("---", 1)                      # closing delimiter on its own line
        return dict(l.split(":", 1) for l in lines[1:end]), lines[1:end]

    def test_frontmatter_first_name_matches_folder_description_sane(self):
        for s in I.SKILLS:
            fm, _ = self.frontmatter(s)
            name, desc = fm["name"].strip(), fm["description"].strip()
            self.assertEqual(name, s, "name must equal the folder name")
            self.assertFalse(set(name) & set(':\\/<>*?"|'), "Gemini CLI rewrites these characters in names")
            self.assertRegex(name, r"^[a-z0-9-]{1,64}$")
            self.assertTrue(40 <= len(desc) <= 1024, f"{s}: description length {len(desc)}")

    def test_frontmatter_is_strict_yaml_plain_scalars(self):
        """Gemini CLI reads YAML frontmatter and silently skips a skill it cannot read. An unquoted value containing ': ' or ' #' is not
        valid YAML (a strict parser rejects or truncates it), so every value must be a safe plain scalar or be quoted."""
        for s in I.SKILLS:
            _, lines = self.frontmatter(s)
            for l in lines:
                self.assertRegex(l, r"^[a-z][a-z-]*: \S", f"{s}: one-line 'key: value' expected: {l[:60]}")
                v = l.split(": ", 1)[1]
                if v[0] in "\"'":
                    continue
                self.assertNotIn(": ", v, f"{s}: unquoted ': ' in frontmatter value (quote the value or drop the colon)")
                self.assertNotIn(" #", v, f"{s}: unquoted ' #' starts a YAML comment")
                self.assertNotIn(v[0], "!&*{}[],#|>@`%", s)

    def test_skill_md_one_level_deep_exactly_named(self):
        for s in I.SKILLS:
            found = [os.path.relpath(os.path.join(r, f), os.path.join(ROOT, "skills", s))
                     for r, _, fs in os.walk(os.path.join(ROOT, "skills", s)) for f in fs if f.lower() == "skill.md"]
            self.assertEqual(found, ["SKILL.md"], s)


class GeminiInstall(unittest.TestCase):
    def setUp(self):
        t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, t, True)
        self.home, self.ws = os.path.join(t, "home"), os.path.join(t, "ws")
        os.makedirs(self.home); os.makedirs(self.ws)

    def assert_canonical(self, skills_dir, names):
        self.assertEqual(sorted(os.listdir(skills_dir)), sorted(names))
        for s in names:
            self.assertEqual(tree(os.path.join(skills_dir, s)), tree(os.path.join(ROOT, "skills", s)), s + " is not byte-identical")

    def test_user_and_workspace_scope_install_the_canonical_copies(self):
        I.install("gemini", "user", self.home, self.ws)
        self.assert_canonical(os.path.join(self.home, ".gemini", "skills"), I.SKILLS)
        self.assertEqual(os.listdir(self.home), [".gemini"]); self.assertEqual(os.listdir(self.ws), [])
        I.install("gemini", "project", self.home, self.ws)
        self.assert_canonical(os.path.join(self.ws, ".gemini", "skills"), I.SKILLS)
        self.assertEqual(os.listdir(self.ws), [".gemini"])

    def test_lite_profile_installs_only_the_entry_skill(self):
        I.install("gemini", "user", self.home, self.ws, profile="lite")
        self.assert_canonical(os.path.join(self.home, ".gemini", "skills"), ["alharazin-security"])

    def test_uninstall_removes_exactly_what_it_installed(self):
        g = os.path.join(self.home, ".gemini"); os.makedirs(os.path.join(g, "skills"))
        os.makedirs(os.path.join(self.home, ".agents", "skills", "find-skills"))
        os.symlink("../../.agents/skills/find-skills", os.path.join(g, "skills", "find-skills"))
        with open(os.path.join(g, "settings.json"), "w") as f:
            f.write('{"keep": true}')
        I.install("gemini", "user", self.home, self.ws)
        self.assertEqual(len(I.uninstall("gemini", "user", self.home, self.ws)), 4)
        self.assertEqual(sorted(os.listdir(g)), ["settings.json", "skills"])
        self.assertEqual(os.listdir(os.path.join(g, "skills")), ["find-skills"])
        self.assertTrue(os.path.islink(os.path.join(g, "skills", "find-skills")))
        with open(os.path.join(g, "settings.json")) as f:
            self.assertEqual(f.read(), '{"keep": true}')

    def test_install_prints_the_gemini_notice(self):
        out = run("--agent", "gemini", "--scope", "project", "--home", self.home, "--repo", self.ws)
        for must in ("/trust", "consent", "overrides the user copy", "/skills reload", "/skills list", "gemini CLI on PATH: NOT FOUND"):
            self.assertIn(must, out)
        self.assertNotIn("WARNING", out)
        self.assertEqual(out.count("= package"), 4)

    def test_check_reports_paths_hashes_binary_and_writes_nothing(self):
        I.install("gemini", "user", self.home, self.ws)
        before = tree(self.home), tree(self.ws)
        b = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, b, True)
        exe = os.path.join(b, "gemini")
        with open(exe, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(exe, stat.S_IRWXU)
        out = run("--agent", "gemini", "--scope", "user", "--check", "--home", self.home, "--repo", self.ws, path=b)
        self.assertIn("gemini CLI on PATH: " + exe, out)
        for s in I.SKILLS:
            p = os.path.join(os.path.abspath(self.home), ".gemini", "skills", s)
            d = I._digest(I._snap_pkg(os.path.join(ROOT, "skills", s)))[:16]
            self.assertIn(f"{s}: user {p} {d} = package", out)
        self.assertEqual((tree(self.home), tree(self.ws)), before)
        self.assertNotIn("installed ", out)

    def test_differing_workspace_and_user_copies_warn_about_shadowing(self):
        I.install("gemini", "user", self.home, self.ws)
        I.install("gemini", "project", self.home, self.ws)
        out = run("--agent", "gemini", "--scope", "user", "--check", "--home", self.home, "--repo", self.ws)
        self.assertNotIn("WARNING", out)                   # identical copies: no shadowing problem
        with open(os.path.join(self.home, ".gemini", "skills", "alharazin-security", "SKILL.md"), "a") as f:
            f.write("\nstale\n")
        out = run("--agent", "gemini", "--scope", "user", "--check", "--home", self.home, "--repo", self.ws)
        self.assertIn("WARNING alharazin-security", out); self.assertIn("DIFFERS from package", out)
        self.assertEqual(out.count("WARNING"), 1)

    def test_stale_copy_in_the_agents_alias_is_seen(self):
        I.install("gemini", "user", self.home, self.ws)
        stale = os.path.join(self.ws, ".agents", "skills", "alharazin-security"); os.makedirs(stale)
        with open(os.path.join(stale, "SKILL.md"), "w") as f:
            f.write("---\nname: alharazin-security\ndescription: old\n---\n")
        out = run("--agent", "gemini", "--scope", "user", "--check", "--home", self.home, "--repo", self.ws)
        self.assertIn("alharazin-security: workspace " + os.path.abspath(stale), out)
        self.assertIn("WARNING alharazin-security", out)


if __name__ == "__main__":
    unittest.main()


class AntigravityCheck(unittest.TestCase):
    """--check --agent antigravity scans the official Antigravity CLI skill dirs and warns on differing copies (reads only)."""

    def test_check_reports_agy_dirs_and_shadowing(self):
        import tempfile, shutil as sh, io, contextlib
        pass  # module-level I is the installer
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as repo:
            out = I.gemini_report(home, repo, "lite", "antigravity")
            self.assertTrue(out[0].startswith("agy (Antigravity CLI): "))
            self.assertIn("not installed for Antigravity CLI", out[1])
            for rel in (".gemini/config/skills", ".agents/skills"):
                sh.copytree(os.path.join(ROOT, "skills", "alharazin-security"), os.path.join(home, rel, "alharazin-security"))
            with open(os.path.join(home, ".agents/skills/alharazin-security/SKILL.md"), "a") as f:
                f.write("\nstale\n")
            out = I.gemini_report(home, repo, "lite", "antigravity")
            self.assertTrue(any("= package" in l and ".gemini/config/skills" in l for l in out))
            self.assertTrue(any("DIFFERS from package" in l and ".agents/skills" in l for l in out))
            self.assertTrue(any(l.startswith("WARNING alharazin-security: Antigravity CLI") for l in out))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                I.main(["--agent", "antigravity", "--scope", "user", "--home", home, "--repo", repo, "--check", "--profile", "lite"])
            self.assertIn("agy (Antigravity CLI)", buf.getvalue())
