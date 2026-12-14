"""Linux subreaper containment of an unboxed agent's descendants (setsid + double fork). The process-group-only runner is shown to MISS
the escape (fail-before), the reaper catches and kills it (pass-after). Runs on Linux only (CI, or locally in a container)."""
import os
import sys
import tempfile
import time
import unittest

from alharazin_security import repair as R

ESCAPE = r'''
import os, sys, time
pidfile = sys.argv[1]
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        with open(pidfile, "w") as fh:
            fh.write(str(os.getpid()))
        time.sleep(60)
        os._exit(0)
    os._exit(0)
time.sleep(0.5)
sys.exit(0)
'''


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


@unittest.skipUnless(R.subreaper_available(), "PR_SET_CHILD_SUBREAPER is Linux-only")
class Subreaper(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.pidfile = os.path.join(self.d, "escaped.pid")
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}

    def read_pid(self):
        try:
            with open(self.pidfile) as fh:
                return fh.read()
        except OSError:
            return ""

    def run_escape(self, fn):
        rc, text = fn([sys.executable, "-c", ESCAPE, self.pidfile], self.d, 30, self.env, 2000)
        for _ in range(50):
            if self.read_pid():
                break
            time.sleep(0.05)
        return rc, text, int(self.read_pid())

    def test_fail_before_process_group_only_misses_setsid_escape(self):
        rc, _, pid = self.run_escape(R._run_agent_group_pg)
        try:
            self.assertEqual(rc, 0)                 # the escape is NOT detected by the group check alone
            self.assertTrue(alive(pid))
        finally:
            try:
                os.kill(pid, 9)
            except OSError:
                pass

    def test_reaper_catches_and_kills_setsid_escape(self):
        rc, text, pid = self.run_escape(R._run_agent_group)
        self.assertEqual(rc, R.AGENT_LEFTOVER_RC, text)
        self.assertIn("setsid", text)
        time.sleep(0.2)
        self.assertFalse(alive(pid))

    def test_clean_agent_and_exit_status_and_timeout(self):
        self.assertEqual(R._run_agent_group([sys.executable, "-c", "print('ok')"], self.d, 30, self.env, 200)[0], 0)
        self.assertEqual(R._run_agent_group([sys.executable, "-c", "import sys; sys.exit(3)"], self.d, 30, self.env, 200)[0], 3)
        self.assertEqual(R._run_agent_group([sys.executable, "-c", "import time; time.sleep(20)"], self.d, 1, self.env, 200)[0], 124)

    def test_agent_cannot_forge_the_report(self):
        forge = "import os\nfor fd in range(3, 64):\n    try: os.write(fd, b'rc=0 left=0')\n    except OSError: pass\n"
        rc, _ = R._run_agent_group([sys.executable, "-c", forge + ESCAPE.replace("sys.argv[1]", repr(self.pidfile))], self.d, 30, self.env, 2000)
        self.assertEqual(rc, R.AGENT_LEFTOVER_RC)


    def test_agent_that_kills_the_reaper_is_rejected(self):
        rc, _ = R._run_agent_group([sys.executable, "-c", "import os, signal; os.kill(os.getppid(), signal.SIGKILL)"], self.d, 30, self.env, 200)
        self.assertEqual(rc, R.AGENT_LEFTOVER_RC)

    def test_forged_report_through_proc_fd_is_rejected(self):
        forge = ("import os\npp = os.getppid()\nfor fd in os.listdir('/proc/%d/fd' % pp):\n    try:\n"
                 "        w = os.open('/proc/%d/fd/%s' % (pp, fd), os.O_WRONLY)\n        os.write(w, b'ALHREAP1 rc=0 left=0 ok=1 mac=' + b'0' * 64 + b'\\n')\n"
                 "        os.close(w)\n    except OSError:\n        pass\n")
        rc, _ = R._run_agent_group([sys.executable, "-c", forge], self.d, 30, self.env, 200)
        self.assertNotEqual(rc, 0)          # never a success; since the RP-01 fix the reaper is non-dumpable and the attempt fails before writing


    def test_forged_success_then_killed_reaper_is_rejected(self):
        """RP-01 as the review described it: a report forged through /proc/<reaper>/fd in any accepted shape, then the reaper is killed so it
        never writes its own; an escaped descendant keeps running."""
        prog = ("import os, signal, time\npp = os.getppid()\nif os.fork() == 0:\n    os.setsid()\n    time.sleep(30)\n    os._exit(0)\n"
                "for fd in os.listdir('/proc/%d/fd' % pp):\n    try:\n        w = os.open('/proc/%d/fd/%s' % (pp, fd), os.O_WRONLY)\n"
                "        os.write(w, b'rc=0 left=0')\n        os.close(w)\n    except OSError:\n        pass\nos.kill(pp, signal.SIGKILL)\n")
        rc, _ = R._run_agent_group([sys.executable, "-c", prog], self.d, 30, self.env, 200)
        self.assertEqual(rc, R.AGENT_LEFTOVER_RC)


    def test_reaper_is_not_dumpable_so_the_agent_cannot_read_its_key(self):
        """RP-01 residual: with PR_SET_DUMPABLE 0 the reaper's /proc entries are root-owned; a same-user agent cannot open its memory,
        environment or descriptors (exit 3 would mean it could)."""
        prog = ("import os, sys\npp = os.getppid()\nfor f in ('mem', 'environ', 'fd'):\n    try:\n"
                "        (os.listdir if f == 'fd' else open)('/proc/%d/%s' % (pp, f))\n        sys.exit(3)\n    except OSError:\n        pass\n")
        rc, text = R._run_agent_group([sys.executable, "-c", prog], self.d, 30, self.env, 200)
        self.assertEqual(rc, 0, text)


class ReportDeadline(unittest.TestCase):
    def test_report_read_does_not_block_when_a_writer_stays_open(self):
        r, w = os.pipe()
        try:
            t0 = time.monotonic()
            self.assertEqual(R._read_report(r, time.monotonic() + 0.5), b"")
            self.assertLess(time.monotonic() - t0, 2)
        finally:
            os.close(r)
            os.close(w)


class NoSubreaperPlatform(unittest.TestCase):
    def test_fail_closed_when_containment_is_required_and_unavailable(self):
        from unittest import mock
        with mock.patch.object(R, "subreaper_available", return_value=False), mock.patch.dict(os.environ, {"ALHARAZIN_REQUIRE_CONTAINMENT": "1"}):
            rc, text = R._run_agent_group([sys.executable, "-c", "print(1)"], tempfile.gettempdir(), 10, {"PATH": "/usr/bin:/bin"}, 200)
        self.assertEqual(rc, 126)
        self.assertIn("refused", text)
        with mock.patch.object(R, "subreaper_available", return_value=False):
            self.assertIn("NOT contained", R.containment())


if __name__ == "__main__":
    unittest.main()
