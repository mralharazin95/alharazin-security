"""0.6.0 WP-S2 part 2: narrowing the macOS os-sandbox reviewer restrictions (`reviewiso.RESTRICTIONS`). The kernel tests run a REAL
process under the generated Seatbelt profile (sandbox-exec) and skip, with the reason, where sandbox-exec is not available. The class stays
"os-sandbox, RESTRICTED": no restriction is removed, three are narrowed (metadata, CODEX_HOME writes, process count)."""
import json, os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alharazin_security import orchestrate as O, reviewiso as RI

SEATBELT = sys.platform == "darwin" and bool(shutil.which("sandbox-exec"))
WHY = "macOS sandbox-exec is not available on this platform: the Seatbelt rules cannot be exercised here"
PY_ROOTS = [os.path.realpath(sys.base_prefix), os.path.dirname(os.path.realpath(sys.executable))]
HOME = os.path.realpath(os.path.expanduser("~"))
PROBE = r'''
import errno, json, os, resource, sys
t = json.loads(sys.argv[1]); r = {}
def go(k, fn):
    try:
        fn(); r[k] = "allowed"
    except PermissionError as e:
        r[k] = "denied"
    except OSError as e:
        r[k] = "error:" + errno.errorcode.get(e.errno, str(e.errno))
for k, p in t.get("stat", {}).items():
    go("stat_" + k, lambda p=p: os.stat(p))
for k, p in t.get("write", {}).items():
    go("write_" + k, lambda p=p: open(p, "w").write("x"))
go("list_home", lambda: os.listdir(t["home"]))
r["nproc_soft"] = resource.getrlimit(resource.RLIMIT_NPROC)[0]
if t.get("fork"):
    n, kids = 0, []
    rd, wr = os.pipe()
    while n < 2000:
        try:
            pid = os.fork()
        except OSError as e:
            r["fork_stop"] = errno.errorcode.get(e.errno, str(e.errno)); break
        if pid == 0:
            os.close(wr); os.read(rd, 1); os._exit(0)
        kids.append(pid); n += 1
    os.close(wr)
    for k in kids:
        os.waitpid(k, 0)
    r["forked"] = n
print("PROBE " + json.dumps(r, sort_keys=True))
'''


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.tmp]), shutil.rmtree(self.tmp, ignore_errors=True)))
        repo = os.path.join(self.tmp, "repo")
        os.makedirs(repo)
        with open(os.path.join(repo, "a.py"), "w") as fh:
            fh.write("x = 1\n")
        self.root, self.ws, _ = O.make_workspace(repo)
        self.addCleanup(O.drop_workspace, self.root)

    def probe(self, t, config_dir=None, timeout=120):
        inner = O.CommandAdapter([sys.executable, "-c", PROBE, json.dumps(dict(t, home=HOME))], name="probe")
        ad = RI.SeatbeltAdapter(inner, PY_ROOTS, config_dir, config_env="ALH_TEST_HOME" if config_dir else None)
        res = ad.invoke("probe", "x", self.ws, timeout)
        self.assertIn("PROBE ", res.text, (res.error, res.text[-500:]))
        return json.loads(res.text.split("PROBE ", 1)[1])


class ProfileText(unittest.TestCase):
    """Platform-independent: what the generated profile says."""
    def prof(self, cfg=None):
        with mock.patch.object(RI, "_check_root", side_effect=lambda p, h: os.path.realpath(p)):
            return RI.seatbelt_profile("/private/var/tmp/x/ws/src", ["/opt/tool"], cfg, "/Users/someone")

    def test_metadata_is_denied_under_user_data_and_reopened_for_roots_and_parents(self):
        p = self.prof()
        deny = next(l for l in p.splitlines() if l.startswith("(deny file-read-metadata"))
        self.assertIn('(subpath "/Users/someone")', deny)
        allow = next(l for l in p.splitlines() if l.startswith("(allow file-read-metadata ("))
        for lit in ('(literal "/Users")', '(literal "/Users/someone")', '(literal "/opt")'):
            self.assertIn(lit, allow)
        self.assertIn('(subpath "/opt/tool")', allow)
        self.assertNotIn('(subpath "/Users")', allow)                  # negative: no blanket re-allow of user data
        self.assertLess(p.index("(deny file-read-metadata"), p.index("(allow file-read-metadata ("))

    def test_persistent_files_are_never_writable(self):
        p = self.prof("/opt/cfg home")
        line = next(l for l in p.splitlines() if l.startswith("(deny file-write* (regex"))
        for n in ("AGENTS\\.md", "config\\.toml", "settings\\.json"):
            self.assertIn(n, line)
        self.assertIn('#"^/opt/cfg home/(rules|prompts|skills|hooks|agents|commands)(/|$)"', line)
        self.assertGreater(p.index("(deny file-write* (regex"), p.index("(allow file-write*"))   # after the allow: the deny wins

    def test_regex_escape(self):
        self.assertEqual(RI._re('a.b(c)"'), 'a\\.b\\(c\\)\\"')

    def test_restrictions_still_named_and_updated(self):
        self.assertEqual(len(RI.RESTRICTIONS), 6)                       # still RESTRICTED: nothing removed
        joined = " ".join(RI.RESTRICTIONS)
        for w in ("metadata", "port", "CODEX_HOME", "prompt injection", "memory", "setsid", "process count"):
            self.assertIn(w, joined)
        self.assertNotIn("no memory or process-count limit", joined)
        self.assertNotIn("visible everywhere", joined)

    def test_nproc_limit_is_count_plus_margin_and_refuses_without_a_count(self):
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "1\n2\n3\n", "")):
            n = RI.nproc_limit()
        self.assertLessEqual(n, 3 + RI.LIMITS["nproc_extra"])
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("ps", 30)), self.assertRaises(OSError):
            RI.nproc_limit()


@unittest.skipUnless(SEATBELT, WHY)
class KernelMetadata(Base):
    def test_metadata_under_home_is_denied_but_roots_and_home_itself_are_not(self):
        here = os.path.realpath(__file__)
        under = here if any(here.startswith(h + "/") for h in (HOME, "/Users", "/Volumes")) else None
        t = {"stat": {"workspace": os.path.join(self.ws, "a.py"), "home_itself": HOME, "python": os.path.realpath(sys.executable)}}
        if under:
            t["stat"]["user_file"] = under
        got = self.probe(t)
        self.assertEqual(got["stat_workspace"], "allowed")
        self.assertEqual(got["stat_home_itself"], "allowed")
        self.assertEqual(got["stat_python"], "allowed")
        self.assertEqual(got["list_home"], "denied")
        if under:                                                          # before WP-S2: "allowed" (metadata visible everywhere)
            self.assertEqual(got["stat_user_file"], "denied")


@unittest.skipUnless(SEATBELT, WHY)
class KernelPersistentWrites(Base):
    def test_instruction_and_config_files_are_not_writable_in_writable_roots(self):
        cfg = os.path.join(self.tmp, "cfg")
        os.makedirs(os.path.join(cfg, "sessions"))
        os.makedirs(os.path.join(cfg, "rules"))
        scratch = os.path.join(self.root, "scratch")
        os.makedirs(scratch, exist_ok=True)
        t = {"write": {"scratch_ok": os.path.join(scratch, "ok.txt"), "scratch_agents": os.path.join(scratch, "AGENTS.md"),
                       "cfg_session": os.path.join(cfg, "sessions", "s.jsonl"), "cfg_config": os.path.join(cfg, "config.toml"),
                       "cfg_rules": os.path.join(cfg, "rules", "default.rules"), "cfg_claude": os.path.join(cfg, "CLAUDE.md")}}
        # the test config dir lives in a temporary folder, which _check_root refuses for a real reviewer; the kernel rules are what is tested
        with mock.patch.object(RI, "_check_root", side_effect=lambda p, h: os.path.realpath(p)):
            got = self.probe(t, config_dir=cfg)
        self.assertEqual(got["write_scratch_ok"], "allowed")
        self.assertEqual(got["write_cfg_session"], "allowed")             # positive: the CLI keeps its own session/login state
        for k in ("scratch_agents", "cfg_config", "cfg_rules", "cfg_claude"):   # before WP-S2: all "allowed"
            self.assertEqual(got["write_" + k], "denied", k)
        self.assertFalse(os.path.exists(os.path.join(cfg, "config.toml")))


@unittest.skipUnless(SEATBELT, WHY)
class KernelProcessCount(Base):
    def test_fork_bomb_stops_at_the_margin(self):
        got = self.probe({"fork": True}, timeout=180)
        self.assertGreater(got["nproc_soft"], 0)
        self.assertEqual(got.get("fork_stop"), "EAGAIN")                  # before WP-S2: no limit below the per-user system maximum
        self.assertLessEqual(got["forked"], RI.LIMITS["nproc_extra"] + 64)   # margin; other processes of the user may start meanwhile

    def test_no_count_no_run(self):
        inner = O.CommandAdapter([sys.executable, "-c", "print('ran')"], name="p")
        ad = RI.SeatbeltAdapter(inner, PY_ROOTS, None)
        with mock.patch.object(RI, "nproc_limit", side_effect=OSError("no ps")):
            r = ad.invoke("probe", "x", self.ws, 30)
        self.assertFalse(r.ok)
        self.assertIn("refused", r.error)
        self.assertNotIn("ran", r.text or "")


if __name__ == "__main__":
    unittest.main()
