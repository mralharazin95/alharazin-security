"""RUN-F1: a boxed test cannot fill the host disk through the checkout. Real Docker (skipped when no daemon); the argv shape is checked
without Docker."""
import os
import shutil
import subprocess
import tempfile
import unittest

from alharazin_security import sandbox as sbx

IMAGE = os.environ.get("ALHARAZIN_TEST_IMAGE", "python:3.12-slim")


def _docker():
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True)
    return r.returncode == 0


class Shape(unittest.TestCase):
    def test_test_role_never_binds_the_checkout_writable(self):
        sb = sbx.Sandbox(requested="docker", effective="docker", image=IMAGE)
        a = sb.wrap(["python", "-c", "pass"], "/repo", workdir_mode="copy")
        self.assertIn("/repo:/src:ro", a)
        self.assertNotIn("/repo:/work:rw", a)
        tm = a[a.index("/repo:/src:ro") + 2]
        self.assertTrue(tm.startswith("/work:rw,") and ",size=" in tm, tm)

    def test_cap_is_validated(self):
        os.environ["ALHARAZIN_TEST_WRITE_CAP"] = "1t; rm -rf /"
        try:
            with self.assertRaises(ValueError):
                sbx.work_cap()
        finally:
            del os.environ["ALHARAZIN_TEST_WRITE_CAP"]


@unittest.skipUnless(_docker(), "needs a Docker daemon and the test image")
class RealDocker(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(os.path.join(self.d, "app.py"), "w") as fh:
            fh.write("x = 1\n")
        os.environ["ALHARAZIN_TEST_WRITE_CAP"] = "16m"
        self.addCleanup(os.environ.pop, "ALHARAZIN_TEST_WRITE_CAP", None)
        self.sb = sbx.Sandbox(requested="docker", effective="docker", image=IMAGE)

    def run_in(self, mode, code):
        a = self.sb.wrap(["python", "-c", code], self.d, workdir_mode=mode)
        return subprocess.run(a, capture_output=True, text=True, timeout=120)

    FILL = ("import os\nn=0\ntry:\n    for i in range(64):\n        open(f'/work/f{i}','wb').write(b'x'*(1<<20)); n+=1\n"
            "except OSError as e:\n    print('stopped', n, e.errno)\nprint('wrote', n)\n")

    def test_writes_are_capped_in_total_and_never_reach_the_host(self):
        r = self.run_in("copy", self.FILL)
        self.assertIn("stopped", r.stdout, r.stdout + r.stderr)
        self.assertEqual(sorted(os.listdir(self.d)), ["app.py"], "a test wrote into the host checkout")

    def test_tests_still_read_the_checkout(self):
        r = self.run_in("copy", "import app; print(app.x)")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "1"), r.stderr)

    def test_fail_before_shape_rw_bind_is_unbounded(self):
        """The previous shape (checkout bound read-write at /work): 64 MiB land on the host, past a 16m cap."""
        r = self.run_in("rw", self.FILL)
        self.assertIn("wrote 64", r.stdout, r.stdout + r.stderr)
        self.assertEqual(len([f for f in os.listdir(self.d) if f.startswith("f")]), 64)


if __name__ == "__main__":
    unittest.main()
