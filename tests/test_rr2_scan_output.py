"""RR-2: scan outputs are never written through a symlinked directory or a planted symlinked report file."""
import os, shutil, tempfile, unittest

from alharazin_security import scan as S


DOC = {"schema": "sdi-findings/1", "run": {"target": "t"}, "tools": [], "findings": [], "coverage_gaps": [],
       "metrics": {"by_category": {}, "unique_issues": 0, "total": 0, "corroborated": 0, "rejected": 0, "cwe_top25_2025_hits": 0, "owasp_top10_2021": {}}}


class ScanOutput(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.victim = os.path.join(self.d, "victim"); os.makedirs(self.victim)
        self.old = os.getcwd(); os.chdir(self.d); self.addCleanup(os.chdir, self.old)

    def test_symlinked_output_directory_is_refused(self):
        os.symlink(self.victim, os.path.join(self.d, "out"))
        with self.assertRaises(ValueError):
            S.write_outputs(DOC, "out")
        self.assertEqual(os.listdir(self.victim), [])

    def test_symlinked_ancestor_is_refused(self):
        os.symlink(self.victim, os.path.join(self.d, "a"))
        with self.assertRaises(ValueError):
            S.write_outputs(DOC, "a/out")
        self.assertEqual(os.listdir(self.victim), [])

    def test_planted_report_symlink_is_not_followed(self):
        os.makedirs("out"); target = os.path.join(self.victim, "keep.txt"); open(target, "w").write("keep")
        os.symlink(target, os.path.join("out", "REPORT.md"))
        with self.assertRaises(OSError):
            S.write_outputs(DOC, "out")
        self.assertEqual(open(target).read(), "keep")

    def test_normal_write_still_works(self):
        paths = S.write_outputs(DOC, "out")
        self.assertTrue(os.path.isfile(paths["findings"]) and os.path.isfile(paths["report"]))


if __name__ == "__main__":
    unittest.main()
