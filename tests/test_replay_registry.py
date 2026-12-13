"""NEW-14: the attestation replay registry is atomic, concurrency-safe and fails closed on corruption. Local temp dirs only."""
import json, multiprocessing, os, shutil, tempfile, threading, unittest

from alharazin_security import attest as A
from alharazin_security import _io


def _claim_proc(args):
    store, nonce = args
    return A._claim(store, nonce, True)


class Registry(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="reg-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.reg = os.path.join(self.d, "repair-attestations-consumed.d")

    def test_fresh_then_replay(self):
        self.assertIsNone(A._claim(self.d, "n1", False))             # check only: nothing consumed
        self.assertIsNone(A._claim(self.d, "n1", True))
        self.assertEqual(A._claim(self.d, "n1", False), A.Code.REPLAY)
        self.assertEqual(A._claim(self.d, "n1", True), A.Code.REPLAY)
        self.assertIsNone(A._claim(self.d, "n2", True))

    def test_concurrent_threads_exactly_one_wins(self):
        out = []
        ts = [threading.Thread(target=lambda: out.append(A._claim(self.d, "race", True))) for _ in range(32)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(out.count(None), 1); self.assertEqual(out.count(A.Code.REPLAY), 31)

    def test_concurrent_processes_exactly_one_wins(self):
        with multiprocessing.get_context("fork").Pool(8) as p:
            out = p.map(_claim_proc, [(self.d, "proc-race")] * 40)
        self.assertEqual(out.count(None), 1); self.assertEqual(out.count(A.Code.REPLAY), 39)

    def test_many_distinct_nonces_concurrently_are_all_recorded(self):
        with multiprocessing.get_context("fork").Pool(8) as p:
            out = p.map(_claim_proc, [(self.d, "n%d" % i) for i in range(60)])
        self.assertEqual(out, [None] * 60); self.assertEqual(len(os.listdir(self.reg)), 60)
        self.assertEqual([f for f in os.listdir(self.d) if f.endswith(".tmp")], [])

    def test_corrupted_entries_are_rejected_not_reset(self):
        A._claim(self.d, "a", True)
        _io.owrite("x", os.path.join(self.reg, "garbage.txt"), "w")
        self.assertEqual(A._claim(self.d, "b", True), A.Code.REGISTRY_CORRUPT)
        self.assertEqual(len(os.listdir(self.reg)), 2)                  # nothing consumed, nothing deleted
        os.unlink(os.path.join(self.reg, "garbage.txt"))
        name = os.listdir(self.reg)[0]
        _io.owrite("tampered\n", os.path.join(self.reg, name), "w")
        self.assertEqual(A._claim(self.d, "c", True), A.Code.REGISTRY_CORRUPT)

    def test_registry_replaced_by_file_or_symlink_is_rejected(self):
        _io.owrite("not a dir", self.reg, "w")
        self.assertEqual(A._claim(self.d, "x", True), A.Code.REGISTRY_CORRUPT)
        os.unlink(self.reg); os.symlink(self.d, self.reg)
        self.assertEqual(A._claim(self.d, "x", True), A.Code.REGISTRY_CORRUPT)

    def test_legacy_registry_is_honoured_and_corrupt_legacy_is_rejected(self):
        leg = os.path.join(self.d, "repair-attestations-consumed.json")
        _io.jdump(["old-nonce"], leg, "w")
        self.assertEqual(A._claim(self.d, "old-nonce", True), A.Code.REPLAY)
        self.assertIsNone(A._claim(self.d, "fresh", True))
        _io.owrite("{truncated", leg, "w")
        self.assertEqual(A._claim(self.d, "fresh2", True), A.Code.REGISTRY_CORRUPT)
        _io.owrite('{"not": "a list"}', leg, "w")
        self.assertEqual(A._claim(self.d, "fresh3", True), A.Code.REGISTRY_CORRUPT)

    def test_unwritable_registry_fails_closed(self):
        os.makedirs(self.reg); os.chmod(self.reg, 0o500)
        self.addCleanup(os.chmod, self.reg, 0o700)
        if os.access(self.reg, os.W_OK):
            self.skipTest("running with privileges that ignore directory modes (not executed)")
        self.assertEqual(A._claim(self.d, "x", True), A.Code.REGISTRY_CORRUPT)

    def test_no_read_modify_write_of_a_shared_file_remains(self):
        src = _io.oread(A.__file__)
        self.assertNotIn("json.dumps(sorted(used))", src)


if __name__ == "__main__":
    unittest.main()
