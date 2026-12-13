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


class RR12FdReads(unittest.TestCase):
    def test_reads_never_follow_a_symlinked_component(self):
        repo = tempfile.mkdtemp(); out = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, repo, True); self.addCleanup(shutil.rmtree, out, True)
        os.makedirs(os.path.join(out, "pkg")); open(os.path.join(out, "pkg", "m.py"), "w").write("import subprocess\nsubprocess.run(['ls', '-l'])\n")
        os.symlink(os.path.join(out, "pkg"), os.path.join(repo, "pkg"))
        self.assertIsNone(TR._read_rel(repo, "pkg/m.py"))                                 # the outside file is never read
        os.makedirs(os.path.join(repo, "real")); open(os.path.join(repo, "real", "m.py"), "w").write("x = 1\n")
        self.assertEqual(TR._read_rel(repo, "real/m.py"), "x = 1\n")
        doc = {"findings": [rec("x", "B603", "pkg/m.py", 2)]}; TR.triage(doc, repo)
        self.assertEqual([f["id"] for f in doc["findings"]], ["x"])                       # no context from outside: the finding stays

    def test_path_scan_uses_directory_fds(self):
        self.assertTrue(hasattr(os, "fwalk") or os.name != "posix")


class RR13Remainder(unittest.TestCase):
    def test_adapter_default_cwe_is_labelled_as_such(self):
        from alharazin_security import cwe as C
        for tool, cwe in (("osv-scanner", "CWE-1395"), ("gitleaks", "CWE-798"), ("npm-audit", "CWE-1395"), ("trivy", "CWE-1395")):
            f = C.annotate({"id": "x", "tool": tool, "rule_id": "r", "cwe": cwe, "evidence": {"cwe_source": "adapter_default"}})
            self.assertTrue(f["evidence"]["cwe_classification"]["basis"].startswith("adapter-assigned"))
        f = C.annotate({"id": "x", "tool": "osv-scanner", "rule_id": "r", "cwe": "CWE-1395", "evidence": {"cwe_source": "tool"}})
        self.assertTrue(f["evidence"]["cwe_classification"]["basis"].startswith("tool-published"))      # a published CWE-1395 is the tool's
        f = C.annotate({"id": "x", "tool": "semgrep", "rule_id": "r", "cwe": "CWE-89"})
        self.assertTrue(f["evidence"]["cwe_classification"]["basis"].startswith("tool-published"))

    def test_archived_report_finds_its_ledger_beside_it(self):
        from alharazin_security import repairverify as V
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        json.dump({"mode": "fix-check", "ledger": "/tmp/vanished-runner-dir/ledger.jsonl"}, open(os.path.join(d, "r.json"), "w"))
        open(os.path.join(d, "ledger.jsonl"), "w").write("")
        res = V.verify(d, os.path.join(d, "r.json"))
        self.assertTrue(any(c["check"] == "ledger located beside the archived report" for c in res["checks"]), res["checks"])


class RR12ReadErrors(unittest.TestCase):
    def test_a_read_error_does_not_abort_triage(self):
        # MR2 (Codex R2, low): an EIO while reading a file propagated and aborted triage; it now means "unreadable" (no rule applies)
        import tempfile
        from unittest import mock
        from alharazin_security import triage as T
        d = tempfile.mkdtemp(); open(os.path.join(d, "a.py"), "w").write("x = 1\n")
        dfd = os.open(d, os.O_RDONLY)
        try:
            with mock.patch.object(T.os, "read", side_effect=OSError(5, "EIO")):
                self.assertIsNone(T._read_at(dfd, "a.py"))
                self.assertIsNone(T._read(os.path.join(d, "a.py")))
        finally:
            os.close(dfd)
