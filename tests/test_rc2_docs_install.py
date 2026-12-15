"""rc2 doc/install items: D-Q11 (install.py --help text, re-install is not silent) and R3 (no hidden/bidi control characters in
tracked text files)."""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills"))
import install as I  # noqa: E402

CHECK = os.path.join(ROOT, "scripts", "check_hidden_chars.py")


def run_main(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        I.main(argv)
    return out.getvalue()


class InstallUX(unittest.TestCase):
    def setUp(self):
        self.h = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.h, True)

    def test_help_description_is_complete_sentences(self):
        r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "skills", "install.py"), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        desc = " ".join(r.stdout.split("\n\n")[1].split())
        self.assertIn("touches nothing outside the four skill folders of the chosen target.", desc)
        self.assertTrue(desc.endswith("."), desc)

    def test_reinstall_without_force_says_already_installed(self):
        for agent, rel in (("claude", ".claude/skills"), ("codex", ".agents/skills")):
            with self.subTest(agent=agent):
                argv = ["--agent", agent, "--scope", "user", "--home", self.h, "--repo", self.h]
                self.assertEqual(run_main(argv).count("installed "), 4)
                again = run_main(argv)
                self.assertEqual(again.count("already installed"), 4, again)
                self.assertIn("--force", again)
                self.assertIn(os.path.join(self.h, rel, "alharazin-security"), again)

    def test_force_leaves_an_identical_copy_and_says_so(self):
        argv = ["--agent", "claude", "--scope", "user", "--home", self.h, "--repo", self.h, "--profile", "lite"]
        run_main(argv)
        out = run_main(argv + ["--force"])                  # existing contract: --force replaces only a copy that differs
        self.assertTrue(out.startswith("already installed"), out)


class HiddenChars(unittest.TestCase):
    def run_check(self, root):
        return subprocess.run([sys.executable, "-B", CHECK, root], capture_output=True, text=True)

    def test_tracked_files_are_clean(self):
        r = self.run_check(ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_bidi_override_and_zero_width_are_caught_rlm_lrm_allowed(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        subprocess.run(["git", "init", "-q", d], check=True)
        files = {"ok.md": "مرحبا\u200f (RLM) and \u200e (LRM) are allowed\n", "bad.py": "x = 1  # \u202e evil\n",
                 "zw.txt": "a\u200bb\n", "iso.md": "\u2066isolate\u2069\n"}
        for n, t in files.items():
            with open(os.path.join(d, n), "w", encoding="utf-8") as fh:
                fh.write(t)
        subprocess.run(["git", "-C", d, "add", "."], check=True)
        r = self.run_check(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        for want in ("bad.py:1:", "U+202E", "zw.txt:1:2", "U+200B", "iso.md:1:1", "U+2066"):
            self.assertIn(want, r.stdout)
        self.assertNotIn("ok.md", r.stdout)


if __name__ == "__main__":
    unittest.main()
