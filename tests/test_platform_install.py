"""Platform installer (hardening P1 platforms): one canonical copy per host folder from the vendors' documentation; safe upgrade and removal;
skill metadata acceptable to every documented host (name = folder, name <= 64, description <= 1024, no pre-approved shell)."""
import importlib.util, os, re, shutil, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location("inst", os.path.join(ROOT, "skills", "install.py")); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
DOCUMENTED = {"claude": (".claude/skills", ".claude/skills"), "codex": (".agents/skills", ".agents/skills"), "agents": (".agents/skills", ".agents/skills"),
              "cursor": (".cursor/skills", ".cursor/skills"), "copilot": (".github/skills", ".copilot/skills"), "gemini": (".gemini/skills", ".gemini/skills"),
              "antigravity": (".agents/skills", ".gemini/config/skills"), "opencode": (".opencode/skills", ".config/opencode/skills"),
              "devin": (".devin/skills", ".config/devin/skills"), "cline": (".cline/skills", ".cline/skills"), "junie": (".junie/skills", ".junie/skills")}


class Paths(unittest.TestCase):
    def test_every_host_path_is_the_documented_one(self):
        self.assertEqual(I.HOSTS, DOCUMENTED)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.h = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.h, True)

    def test_install_is_idempotent_upgrade_needs_force_uninstall_is_safe(self):
        for host in DOCUMENTED:
            for scope in ("user", "project"):
                d = os.path.join(self.h, host + scope)
                got = I.install(host, scope, d, d)
                self.assertEqual(len(got), 4, host)
                self.assertEqual(I.install(host, scope, d, d), [], "second install must change nothing")
                target = got[0]
                with open(os.path.join(target, "SKILL.md"), "a") as f:
                    f.write("\nuser edit\n")
                with self.assertRaises(SystemExit):
                    I.install(host, scope, d, d)                         # never overwrite the user's edit silently
                with self.assertRaises(SystemExit):
                    I.uninstall(host, scope, d, d)                       # never delete the user's edit silently
                self.assertEqual(len(I.install(host, scope, d, d, force=True)), 1)
                self.assertEqual(len(I.uninstall(host, scope, d, d)), 4)
                self.assertFalse(any(os.path.exists(x) for x in got))

    def test_uninstall_refuses_symlinks_and_touches_nothing_else(self):
        d = os.path.join(self.h, "p"); I.install("agents", "project", d, d)
        other = os.path.join(d, ".agents", "skills", "someone-elses-skill"); os.makedirs(other)
        I.uninstall("agents", "project", d, d)
        self.assertTrue(os.path.isdir(other))
        I.install("agents", "project", d, d)
        dst = os.path.join(d, ".agents", "skills", "alharazin-security"); shutil.rmtree(dst); os.symlink(other, dst)
        with self.assertRaises(SystemExit):
            I.uninstall("agents", "project", d, d)


class SymlinkedAncestor(unittest.TestCase):
    def test_install_and_uninstall_refuse_a_symlinked_skills_folder(self):
        h = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, h, True)
        other = os.path.join(h, "other-install"); I.install("agents", "project", other, other)
        proj = os.path.join(h, "proj"); os.makedirs(os.path.join(proj, ".agents"))
        os.symlink(os.path.join(other, ".agents", "skills"), os.path.join(proj, ".agents", "skills"))
        with self.assertRaises(SystemExit):
            I.uninstall("agents", "project", proj, proj)
        with self.assertRaises(SystemExit):
            I.install("agents", "project", proj, proj, force=True)
        self.assertEqual(len(os.listdir(os.path.join(other, ".agents", "skills"))), 4)


class Metadata(unittest.TestCase):
    def test_frontmatter_is_portable(self):
        for s in I.SKILLS:
            t = open(os.path.join(ROOT, "skills", s, "SKILL.md"), encoding="utf-8").read()
            fm = t.split("---")[1]
            name = re.search(r"^name:\s*(.+)$", fm, re.M).group(1).strip()
            desc = re.search(r"^description:\s*(.+)$", fm, re.M).group(1).strip()
            self.assertEqual(name, s); self.assertLessEqual(len(name), 64); self.assertRegex(name, r"^[a-z0-9-]+$")
            self.assertLessEqual(len(desc), 1024, s)
            allowed = re.search(r"^allowed-tools:\s*(.+)$", fm, re.M)
            self.assertFalse(allowed and re.search(r"\b(shell|bash|Bash)\b", allowed.group(1)), "a pre-approved shell removes the host's confirmation")


if __name__ == "__main__":
    unittest.main()
