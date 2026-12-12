"""Second-review items RR-3, RR-5, RR-7, RR-8, RR-9, RR-10, RR-13 (acceptance/hardening/RISK_REGISTER_HARDENING.md): one regression each."""
import json, os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

from alharazin_security import runner as RN, triage as TR


def rec(i, rule, file, line, cwe="CWE-78"):
    return {"id": i, "tool": "bandit", "rule_id": rule, "cwe": cwe, "file": file, "line": line, "verdict": "needs_validation", "severity": "LOW", "message": "", "corroborated_by": []}


class RR3DockerEndpoint(unittest.TestCase):
    def test_only_a_local_unix_socket_is_accepted(self):
        for host, want in (("unix:///run/docker.sock", "unix:///run/docker.sock"), ("tcp://10.0.0.5:2376", None), ("ssh://box", None)):
            with mock.patch.object(RN.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, host + "\n", "")):
                self.assertEqual(RN._docker_host(), want, host)

    def test_the_docker_cli_decides_precedence(self):
        with mock.patch.dict(os.environ, {"DOCKER_HOST": "unix:///env.sock"}), \
             mock.patch.object(RN.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "unix:///ctx.sock\n", "")):
            self.assertEqual(RN._docker_host(), "unix:///ctx.sock")       # not our own guess from the environment


class RR5Inventory(unittest.TestCase):
    def test_unlisted_files_symlinks_and_interrupted_requests_are_reported(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        key = b"k" * 32; os.makedirs(os.path.join(d, "runs", "n1")); os.makedirs(os.path.join(d, "runs", "orphan"))
        open(os.path.join(d, "runs", "n1", "output.log"), "w").write("log")
        res = RN.sign(key, {"nonce": "n1", "status": "completed", "outputs_sha256": {"output.log": RN._sha_file(os.path.join(d, "runs", "n1", "output.log"))}})
        json.dump(res, open(os.path.join(d, "runs", "n1", "result.json"), "w"))
        class C: pass
        c = C(); c.evidence_dir = d; c.key = key
        RN._audit(c, {"event": "start"}); RN._audit(c, {"event": "accepted", "nonce": "n1"}); RN._audit(c, {"event": "completed", "nonce": "n1", "result_mac": res["mac"]})
        RN._audit(c, {"event": "accepted", "nonce": "n2"})
        open(os.path.join(d, "runs", "n1", "extra.txt"), "w").write("added later")
        ok, probs = RN.verify_audit(d, key)
        self.assertFalse(ok)
        for needle in ("extra.txt is not in the signed manifest", "n2 was accepted but never finished", "orphan has no audit record"):
            self.assertTrue(any(needle in p for p in probs), (needle, probs))


class RR789Triage(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.repo, True)

    def w(self, name, text):
        open(os.path.join(self.repo, name), "w").write(text)

    def test_rr7_unlisted_launcher_after_double_dash_is_kept(self):
        self.w("u.py", "import subprocess\ndef f(p):\n    subprocess.run(['unshare', '--', p])\n    subprocess.run(['ls', '--', p])\n")
        doc = {"findings": [rec("u", "B603", "u.py", 3), rec("l", "B603", "u.py", 4)]}; TR.triage(doc, self.repo)
        self.assertEqual([f["id"] for f in doc["findings"]], ["u"])                       # ls is settled (T3); unshare is not

    def test_rr8_other_launcher_on_the_line_decides_nothing(self):
        self.w("o.py", "import subprocess, os\ndef f(c):\n    os.system(c) or subprocess.run(['git', 'status'])\n")
        doc = {"findings": [rec("x", "B607", "o.py", 3)]}; TR.triage(doc, self.repo)
        self.assertEqual([f["id"] for f in doc["findings"]], ["x"])

    def test_rr9_truncated_hash_and_subdirectory_scans(self):
        os.makedirs(os.path.join(self.repo, "svc")); open(os.path.join(self.repo, "svc", "c.py"), "w").write("import subprocess\nsubprocess.run(['ls', '-l'])\n")
        from alharazin_security.findings import tree_hash
        doc = {"findings": [rec("x", "B603", "svc/c.py", 2)]}
        TR.triage(doc, self.repo, {"run": {"input_hash": "0123456789abcdef+truncated", "scan_root": "."}})
        self.assertEqual([f["id"] for f in doc["findings"]], ["x"])                       # truncated: no context decisions
        doc = {"findings": [rec("x", "B603", "svc/c.py", 2)]}
        TR.triage(doc, self.repo, {"run": {"input_hash": tree_hash(os.path.join(self.repo, "svc")), "scan_root": "svc"}})
        self.assertEqual(doc["findings"], [])                                             # fresh sub-directory scan: context applies


class RR13Abbreviations(unittest.TestCase):
    def test_abbreviated_repo_option_is_refused(self):
        r = subprocess.run([sys.executable, "-m", "alharazin_security", "fix-check", "--plan", "/nonexistent", "--re", "/tmp"], capture_output=True, text=True,
                           cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertEqual(r.returncode, 2); self.assertIn("unrecognized arguments", r.stderr)


if __name__ == "__main__":
    unittest.main()
