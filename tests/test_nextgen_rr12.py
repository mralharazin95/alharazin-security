"""RR-12: installer TOCTOU. A skills folder swapped for a symlink AFTER the plan was checked must not redirect the install or the removal;
what uninstall compares is what it removes. Positive control: a normal install/uninstall round trip still works."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills"))
import install as I  # noqa: E402


class RR12(unittest.TestCase):
    def setUp(self):
        self.h = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.h, True)
        self.victim = os.path.join(self.h, "victim")
        os.makedirs(self.victim)

    def test_positive_round_trip(self):
        got = I.install("claude", "user", self.h, self.h)
        self.assertEqual(len(got), 4)
        self.assertEqual(I.install("claude", "user", self.h, self.h), [])          # idempotent
        self.assertEqual(len(I.uninstall("claude", "user", self.h, self.h)), 4)
        self.assertEqual(os.listdir(os.path.join(self.h, ".claude", "skills")), [])

    def _swap_after_plan(self):
        """Run plan() for real (its symlink check passes), then swap .claude/skills for a link to the victim before any write."""
        real = I.plan

        def racing(*a):
            out = real(*a)
            sk = os.path.join(self.h, ".claude", "skills")
            if os.path.isdir(sk) and not os.path.islink(sk):
                os.rename(sk, sk + ".moved")
            os.makedirs(os.path.join(self.h, ".claude"), exist_ok=True)
            if not os.path.lexists(sk):
                os.symlink(self.victim, sk)
            return out
        return mock.patch.object(I, "plan", side_effect=racing)

    def test_install_does_not_follow_a_swapped_folder(self):
        with self._swap_after_plan():
            with self.assertRaises(OSError):
                I.install("claude", "user", self.h, self.h)
        self.assertEqual(os.listdir(self.victim), [], "the install was redirected into another folder")

    def test_uninstall_does_not_follow_a_swapped_folder(self):
        I.install("claude", "user", self.h, self.h)
        planted = os.path.join(self.victim, "alharazin-security")
        shutil.copytree(os.path.join(os.path.dirname(I.__file__), "alharazin-security"), planted)
        with self._swap_after_plan():
            with self.assertRaises((OSError, SystemExit)):
                I.uninstall("claude", "user", self.h, self.h)
        self.assertTrue(os.path.isdir(planted), "the removal was redirected into another folder")

    def test_uninstall_keeps_a_folder_changed_after_the_check(self):
        I.install("claude", "user", self.h, self.h)
        dst = os.path.join(self.h, ".claude", "skills", "alharazin-security")
        real = I._same

        def same_then_edit(a, b):
            r = real(a, b)
            if b == dst:
                with open(os.path.join(dst, "USER-NOTES.md"), "w") as fh:   # the user's edit lands between check and removal
                    fh.write("mine\n")
            return r
        with mock.patch.object(I, "_same", side_effect=same_then_edit):
            with self.assertRaises(SystemExit):
                I.uninstall("claude", "user", self.h, self.h)
        self.assertTrue(os.path.isfile(os.path.join(dst, "USER-NOTES.md")), "an edited folder was removed")


if __name__ == "__main__":
    unittest.main()


class ReviewFixes(unittest.TestCase):
    setUp = RR12.setUp
    """Independent review (codex-ng1) H2: an installation that appears after the check is never replaced without --force."""

    def test_install_never_replaces_a_folder_that_appeared_meanwhile(self):
        real = I._copy_into
        dst = os.path.join(self.h, ".claude", "skills", "alharazin-security")

        def racing(src, pfd, name):
            real(src, pfd, name)
            if src.endswith("alharazin-security") and not os.path.exists(dst):
                os.makedirs(dst)
                with open(os.path.join(dst, "MINE.md"), "w") as fh:
                    fh.write("user data\n")
        with mock.patch.object(I, "_copy_into", side_effect=racing):
            with self.assertRaises(SystemExit):
                I.install("claude", "user", self.h, self.h)
        self.assertTrue(os.path.isfile(os.path.join(dst, "MINE.md")))
        self.assertFalse([n for n in os.listdir(os.path.dirname(dst)) if n.startswith(".alharazin-security.new")], "stage left behind")
