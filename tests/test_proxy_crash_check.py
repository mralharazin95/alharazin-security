"""r17/proxy_crash_check.sh: exit 95 only for a socketserver-caught traceback with a frame in egress_proxy.py (independent review rounds 1-2)."""
import os, subprocess, tempfile, unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "r17", "proxy_crash_check.sh")
HDR = "----------------------------------------\nException occurred during processing of request from ('127.0.0.1', 5555)\n"
END = "----------------------------------------\n"


def rc(text):
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
        f.write(text)
    try:
        return subprocess.run(["bash", SCRIPT, f.name]).returncode
    finally:
        os.unlink(f.name)


class Gate(unittest.TestCase):
    def test_plain_proxy_crash(self):
        self.assertEqual(rc(HDR + 'Traceback (most recent call last):\n  File "/w/r17/egress_proxy.py", line 88, in handle\n    x()\nValueError: boom\n' + END), 95)

    def test_chained_exception_still_found(self):
        t = ('Traceback (most recent call last):\n  File "/usr/lib/python3.12/socketserver.py", line 1, in x\n    y()\nOSError: a\n\n'
             'During handling of the above exception, another exception occurred:\n\n'
             'Traceback (most recent call last):\n  File "/w/r17/egress_proxy.py", line 90, in handle\n    z()\nKeyError: b\n')
        self.assertEqual(rc(HDR + t + END), 95)

    def test_interleaved_test_output_still_found(self):
        t = 'Traceback (most recent call last):\ntest_x (tests.T) ... ok\n  File "/w/r17/egress_proxy.py", line 91, in handle\nRuntimeError: c\n'
        self.assertEqual(rc(HDR + t + END), 95)

    def test_other_file_named_like_the_proxy_is_not_a_proxy_crash(self):
        self.assertEqual(rc(HDR + 'Traceback (most recent call last):\n  File "/w/tests/fake_egress_proxy.py", line 3, in h\nValueError: x\n' + END), 0)

    def test_test_names_outside_a_block_are_ignored(self):
        self.assertEqual(rc('test_egress_proxy_denies (t.T) ... ok\n  File "/w/r17/egress_proxy.py", line 1\n'), 0)


if __name__ == "__main__":
    unittest.main()


class GateOverlap(unittest.TestCase):
    def test_overlapping_blocks_keep_the_second_open(self):
        t = (HDR + HDR + 'Traceback (most recent call last):\n  File "/usr/lib/x.py", line 1\nOSError: a\n' + END
             + 'Traceback (most recent call last):\n  File "/w/r17/egress_proxy.py", line 5, in handle\nValueError: b\n' + END)
        self.assertEqual(rc(t), 95)
