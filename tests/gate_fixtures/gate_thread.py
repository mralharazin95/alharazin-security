"""Gate self-test fixture: the test passes for unittest, but a worker thread dies with an uncaught exception. The gate must reject it (exit 94)."""
import threading, unittest


class T(unittest.TestCase):
    def test_a(self):
        t = threading.Thread(target=lambda: 1 / 0); t.start(); t.join()

    def test_b(self):
        pass
