"""Install simplicity: lite profile, safe update (only exact shipped versions are replaced), readiness check, no extra files."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills"))
import install as I  # noqa: E402


class Simple(unittest.TestCase):
    def setUp(self):
        self.h = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.h, True)
        self.sk = os.path.join(self.h, ".claude", "skills")

    def test_lite_installs_only_the_entry_skill(self):
        self.assertEqual([os.path.basename(d) for d in I.install("claude", "user", self.h, self.h, profile="lite")], ["alharazin-security"])
        self.assertEqual(os.listdir(self.sk), ["alharazin-security"])

    def test_update_replaces_only_a_shipped_version_and_keeps_edits(self):
        I.install("claude", "user", self.h, self.h)
        p = os.path.join(self.sk, "alharazin-security", "SKILL.md")
        with open(p, "a") as fh:
            fh.write("\nmy own note\n")
        done, kept = I.update("claude", "user", self.h, self.h)
        self.assertEqual(done, [])
        self.assertEqual(len(kept), 1)
        with open(p) as fh:
            self.assertIn("my own note", fh.read())
        dfd = os.open(os.path.join(self.sk, "alharazin-security"), os.O_RDONLY)
        try:
            snap = I._snap_fd(dfd)
        finally:
            os.close(dfd)
        with mock.patch.object(I, "known_versions", return_value={"alharazin-security": {I._digest(snap)}}):   # pretend it was a shipped version
            done, kept = I.update("claude", "user", self.h, self.h)
        self.assertEqual([os.path.basename(d) for d in done], ["alharazin-security"])
        with open(p) as fh:
            self.assertNotIn("my own note", fh.read())
        self.assertEqual(sorted(os.listdir(self.sk)), sorted(I.SKILLS))    # nothing but the skill folders

    def test_update_installs_missing_and_dry_run_writes_nothing(self):
        done, kept = I.update("claude", "user", self.h, self.h, dry=True)
        self.assertEqual((len(done), kept), (4, []))
        self.assertFalse(os.path.exists(self.sk))

    def test_known_versions_come_only_from_named_published_refs(self):
        import json
        with open(os.path.join(I.HERE, "known-versions.json")) as fh:
            d = json.load(fh)
        self.assertTrue(d["refs"])
        self.assertEqual(d["digest"], "alharazin-skill-digest/2")
        import known_versions as KV
        with self.assertRaises(SystemExit):
            KV.main([])

    def test_digest_is_unambiguous(self):
        a = {"x": b"1\0y\0\x012"}
        b = {"x": b"1", "y": b"2"}
        self.assertNotEqual(I._digest(a), I._digest(b))
        self.assertNotEqual(I._digest({"a": None}), I._digest({"a": b""}))

    def test_update_keeps_a_folder_containing_a_symlink_or_fifo(self):
        I.install("claude", "user", self.h, self.h)
        d = os.path.join(self.sk, "alharazin-security")
        os.symlink("/etc/hosts", os.path.join(d, "extra"))
        snap = I._snap_pkg(I.HERE + "/alharazin-security")
        with mock.patch.object(I, "known_versions", return_value={"alharazin-security": {I._digest(snap)}}):
            done, kept = I.update("claude", "user", self.h, self.h)
        self.assertEqual(done, [])
        self.assertTrue(os.path.islink(os.path.join(d, "extra")))

    def test_readiness_looks_only(self):
        r = I.readiness()
        self.assertEqual(r[0][:2], ("conversational audit (skill only)", True))
        self.assertTrue(all(len(x) == 3 for x in r))


if __name__ == "__main__":
    unittest.main()
