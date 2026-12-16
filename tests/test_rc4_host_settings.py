"""C7-O1 regression: Claude Code writes an UNTRACKED `.claude/settings.local.json` into the project when the user picks "always allow".
It is not project source: fix-plan, fix-start, the fix-mode and differential-review clean checks, and the scan's dirty marker must not
treat it as an uncommitted change. Anything else (another untracked file, a tracked or modified copy of the same path, a look-alike
name) still counts, so the clean-tree gates are not weakened."""
import os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security import _io, fixplan, provenance, repair, unitreview

SETTINGS = '{"permissions": {"allow": ["Bash(git *)"]}}\n'


def sh(repo, *a):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=repo, check=True,
                   capture_output=True)


def write(repo, rel, text):
    p = os.path.join(repo, rel)
    os.makedirs(os.path.dirname(p) or repo, exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)


class Helper(unittest.TestCase):
    def test_only_untracked_settings_path(self):
        yes = ["?? .claude/settings.local.json", "?? app/.claude/settings.local.json"]
        no = [" M .claude/settings.local.json", "M  .claude/settings.local.json", "A  .claude/settings.local.json",
              "?? .claude/settings.local.json.bak", "?? x.claude/settings.local.json", "?? .claude/settings.json",
              "?? .claude/", "?? notes.py", ""]
        for e in yes:
            self.assertTrue(_io.is_host_local_settings(e), e)
        for e in no:
            self.assertFalse(_io.is_host_local_settings(e), e)


class InRepo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.realpath(self.tmp.name)
        sh(self.repo, "init", "-q")
        write(self.repo, "app.py", "x = 1\n")
        sh(self.repo, "add", "-A")
        sh(self.repo, "commit", "-q", "-m", "base")
        write(self.repo, ".claude/settings.local.json", SETTINGS)

    def tearDown(self):
        self.tmp.cleanup()

    def test_settings_file_alone_is_clean_everywhere(self):
        self.assertEqual(provenance.git_head(self.repo)[1], False)
        self.assertEqual(fixplan._dirty(self.repo, None), [])
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True, text=True).stdout.strip()
        unitreview._require_tree_is(self.repo, head, ["app.py"])          # no exception
        cfg = repair.FixConfig(repo=self.repo, scan_cmd="true", test_cmd="true", agent_cmd="true",
                               out_dir=os.path.join(self.repo, "sdi-drift-out"))
        try:
            repair.fix(cfg)
        except Exception as e:                                             # later steps may refuse for other reasons, never this one
            self.assertNotIn("working tree is not clean", str(e))

    def test_other_untracked_file_still_dirty(self):
        write(self.repo, "new.py", "y = 2\n")
        self.assertEqual(provenance.git_head(self.repo)[1], True)
        self.assertEqual(fixplan._dirty(self.repo, None), ["new.py"])
        cfg = repair.FixConfig(repo=self.repo, scan_cmd="true", test_cmd="true", agent_cmd="true",
                               out_dir=os.path.join(self.repo, "sdi-drift-out"))
        with self.assertRaisesRegex(RuntimeError, "working tree is not clean"):
            repair.fix(cfg)

    def test_tracked_settings_file_change_still_dirty(self):
        sh(self.repo, "add", "-f", ".claude/settings.local.json")
        sh(self.repo, "commit", "-q", "-m", "track settings")
        write(self.repo, ".claude/settings.local.json", '{"permissions": {"allow": ["Bash(*)"]}}\n')
        self.assertEqual(provenance.git_head(self.repo)[1], True)
        self.assertEqual(fixplan._dirty(self.repo, None), [".claude/settings.local.json"])

    def test_lookalike_name_still_dirty(self):
        write(self.repo, ".claude/settings.local.json.bak", SETTINGS)
        self.assertEqual(provenance.git_head(self.repo)[1], True)
        self.assertIn(".claude/settings.local.json.bak", fixplan._dirty(self.repo, None))


if __name__ == "__main__":
    unittest.main()
