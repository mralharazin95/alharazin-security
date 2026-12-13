"""MR2-5 (rest): a ledger below a symlinked ancestor directory owned by a non-root user is refused; root-owned system links still work;
a directory swapped for a symlink after resolution makes the open fail."""
import os
import tempfile
import unittest

from alharazin_security import _io


class TrustedPath(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "real"))
        with open(os.path.join(self.d, "real", "ledger.jsonl"), "w") as fh:
            fh.write("x\n")

    def test_plain_path_opens(self):
        fd = _io.open_beneath(os.path.join(self.d, "real", "ledger.jsonl"))
        self.assertEqual(os.read(fd, 2), b"x\n"); os.close(fd)

    def test_user_owned_symlinked_ancestor_is_refused(self):
        os.symlink(os.path.join(self.d, "real"), os.path.join(self.d, "link"))
        with self.assertRaises(PermissionError):
            _io.open_beneath(os.path.join(self.d, "link", "ledger.jsonl"))

    def test_final_symlink_is_refused(self):
        os.symlink(os.path.join(self.d, "real", "ledger.jsonl"), os.path.join(self.d, "real", "l2"))
        with self.assertRaises(OSError):
            _io.open_beneath(os.path.join(self.d, "real", "l2"))

    @unittest.skipUnless(os.path.islink("/var") and os.lstat("/var").st_uid == 0, "needs a root-owned system symlink such as macOS /var")
    def test_root_owned_system_link_is_followed(self):
        p = tempfile.mkstemp(dir="/var/tmp")[1]
        self.addCleanup(os.unlink, p)
        self.assertEqual(_io.resolve_trusted(p), os.path.realpath(p))

    def test_swap_after_resolution_fails_closed(self):
        real = _io.resolve_trusted(os.path.join(self.d, "real", "ledger.jsonl"))
        os.rename(os.path.join(self.d, "real"), os.path.join(self.d, "moved"))
        os.symlink(os.path.join(self.d, "moved"), os.path.join(self.d, "real"))
        orig = _io.resolve_trusted
        try:
            _io.resolve_trusted = lambda p: real              # simulate the race: resolved before the swap
            with self.assertRaises(OSError):
                _io.open_beneath(real)
        finally:
            _io.resolve_trusted = orig

    def test_verify_reports_refusal_instead_of_crashing(self):
        from alharazin_security import repairverify as RV
        import json
        os.symlink(os.path.join(self.d, "real"), os.path.join(self.d, "link"))
        rp = os.path.join(self.d, "report.json")
        with open(rp, "w") as fh:
            json.dump({"mode": "fix", "ledger": os.path.join(self.d, "link", "ledger.jsonl")}, fh)
        res = RV.verify(self.d, rp)
        self.assertFalse(res["ok"])
        self.assertIn({"check": "ledger path is trusted", "ok": False}, [{k: c[k] for k in ("check", "ok")} for c in res["checks"]], res["checks"])


if __name__ == "__main__":
    unittest.main()
