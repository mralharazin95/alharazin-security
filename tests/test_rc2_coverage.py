"""rc2 coverage accounting, untrusted repository data, honest failure and dependency location (E1, G10, D-Q2 residuals, D-Q8, D-Q9,
D-Q12). Each test fails on d226f0e."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from alharazin_security import _io, safegit  # noqa: E402

CAND = {
    "audit": {"target": "repo", "started_at": "2026-12-03T16:00:00+03:00", "source_ref": "abc", "validation_environment": "none", "hunted_cwes": [862]},
    "candidates": [{
        "file": "a.py", "line": 1, "cwe": "CWE-862", "severity": "high", "rule_id": "missing-authz", "title": "No check", "message": "m",
        "evidence": {"reasoning": "r", "reproduction_evidence": "none yet", "validation_limitations": "code reading only", "affected_component": "f()"},
        "verifier": {"verdict": "needs_validation", "notes": "n"}}],
}
CRITIC = "not reviewed by a critic pass"


def cli(args, stdin=b"", env=None, timeout=120):
    e = dict(os.environ if env is None else env, PYTHONPATH=ROOT)
    return subprocess.run([sys.executable, "-B", "-W", "ignore", "-m", "alharazin_security"] + args, input=stdin, capture_output=True, env=e,
                          timeout=timeout, cwd=ROOT)


class AuditBase(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.mkdir(self.repo)
        _io.owrite("def f(x):\n    return x\n", os.path.join(self.repo, "a.py"))
        _io.owrite("def g(y):\n    return y\n", os.path.join(self.repo, "b.py"))
        self.ad = os.path.join(self.repo, "sdi-drift-out", "audit")
        self.ok(["recon", "--repo", self.repo, "--out", os.path.join(self.repo, "sdi-drift-out")])
        self.ok(["audit-submit", "--repo", self.repo, "--kind", "candidates"], json.dumps(CAND).encode())

    def ok(self, args, stdin=b""):
        r = cli(args, stdin)
        self.assertEqual(r.returncode, 0, r.stdout.decode() + r.stderr.decode())
        return r

    def submit_coverage(self, units):
        return cli(["audit-submit", "--repo", self.repo, "--kind", "coverage"], json.dumps({"units": units}).encode())

    def ledger(self):
        return _io.jload(os.path.join(self.ad, "coverage-ledger.json"))


class E1CoverageRecorded(AuditBase):
    REC = {"verification_method": "manual source review", "assigned_reviewer": "hunter-1", "evidence": ["audit-notes.md#a.py"]}

    def test_reviewed_units_are_recorded_with_evidence_and_partial_until_every_unit_has_it(self):
        r = self.submit_coverage([dict(self.REC, path="a.py")])
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.ok(["audit-report", "--repo", self.repo])
        led = self.ledger()
        st = {u["entry_point"]: u for u in led["units"]}
        self.assertEqual(st["a.py"]["status"], "covered")
        self.assertEqual(st["a.py"]["evidence"], ["audit-notes.md#a.py"])
        self.assertEqual(st["a.py"]["reviewed_paths"], ["a.py"])
        self.assertIn("a.py", st["a.py"]["reviewed_hashes"])          # stamped, so `revalidate` can reopen it after a change
        self.assertEqual(st["b.py"]["status"], "planned")              # the critic makes the unreviewed file a unit: no silent gap
        from alharazin_security import audit as A
        self.assertEqual(A.ledger_summary(led)["run_status"], "incomplete")
        self.assertIn("1 of 2 unit(s) covered", _io.oread(os.path.join(self.ad, "REPORT.md")))

    def test_complete_only_when_every_unit_has_evidence(self):
        self.assertEqual(self.submit_coverage([dict(self.REC, path="a.py"), dict(self.REC, path="b.py", evidence=["audit-notes.md#b.py"])]).returncode, 0)
        self.ok(["audit-report", "--repo", self.repo])
        from alharazin_security import audit as A
        led = self.ledger()
        self.assertTrue(all(u["status"] == "covered" and u["evidence"] for u in led["units"]), led["units"])
        self.assertEqual(A.ledger_summary(led)["run_status"], "complete")
        self.assertEqual(cli(["coverage", os.path.join(self.ad, "coverage-ledger.json"), "--repo", self.repo]).returncode, 0)

    def test_record_without_evidence_or_for_an_unknown_unit_is_refused(self):
        r = self.submit_coverage([dict(self.REC, path="a.py", evidence=[])])
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"evidence", r.stderr)
        self.assertEqual(self.submit_coverage([dict(self.REC, path="nope.py")]).returncode, 0)   # unknown only at report time
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn(b"nope.py", r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)


class G10CriticFlag(AuditBase):
    def test_missing_review_submission_is_reported(self):
        self.ok(["audit-report", "--repo", self.repo])
        self.assertIn(CRITIC, _io.oread(os.path.join(self.ad, "REPORT.md")))
        self.assertFalse(self.ledger()["critic_review"]["review_submitted"])
        fj = _io.jload(os.path.join(self.ad, "findings.json"))
        self.assertTrue(any(g.get("kind") == "limitation" and CRITIC in g.get("reason", "") for g in fj["coverage_gaps"]), fj["coverage_gaps"])

    def test_reviewed_findings_are_not_flagged(self):
        self.ok(["audit-report", "--repo", self.repo])
        fid = _io.jload(os.path.join(self.ad, "findings.json"))["findings"][0]["id"]
        rev = {"reviews": [{"id": fid, "evidence": {"reasoning": "read f()", "reproduction_evidence": "none", "validation_limitations": "reading"},
                            "verifier": {"verdict": "needs_validation", "notes": "kept"}}]}
        self.ok(["audit-submit", "--repo", self.repo, "--kind", "review"], json.dumps(rev).encode())
        self.ok(["audit-report", "--repo", self.repo])
        self.assertNotIn(CRITIC, _io.oread(os.path.join(self.ad, "REPORT.md")))
        self.assertTrue(self.ledger()["critic_review"]["review_submitted"])


class DQ2GitVersionAndTimeout(unittest.TestCase):
    def test_git_older_than_2_31_is_refused(self):
        with mock.patch.object(safegit, "_git_version", return_value=(2, 30)):
            with self.assertRaises(safegit.GitRefused) as cm:
                safegit.env(ROOT)
        self.assertIn("2.31", str(cm.exception))

    def test_git_calls_have_a_default_timeout(self):
        seen = {}

        def fake(argv, **kw):
            seen.update(kw)
            return subprocess.CompletedProcess(argv, 0, "", "")
        with mock.patch.object(safegit.subprocess, "run", side_effect=fake), mock.patch.object(safegit, "env", return_value={}):
            from alharazin_security import cli as C
            C._git(["rev-parse", "HEAD"], ROOT)
        self.assertTrue(seen.get("timeout"), seen)

    def test_adapter_reports_a_git_refusal_as_a_failed_tool_not_a_traceback(self):
        from alharazin_security.adapters import REGISTRY
        ad = REGISTRY["gitleaks"]({})
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ad, "path", return_value=sys.executable), \
                mock.patch.object(ad, "version", return_value="x"), mock.patch.object(safegit, "_git_version", return_value=(2, 20)):
            run, found = ad.run(t, t, 30)
        self.assertEqual((run.status, found), ("failed", []))
        self.assertIn("2.31", run.note)


@unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFOs on this platform")
class DQ2Fifo(unittest.TestCase):
    def setUp(self):
        self.t = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)

    def bounded(self, fifo, fn, *a):
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", fn(*a)), daemon=True)
        th.start()
        th.join(10)
        if th.is_alive():
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))      # release the blocked reader, then report the block
            self.fail(f"{fn.__name__} blocked on a FIFO")
        return box.get("r")

    def test_open_regular_refuses_fifo_and_symlink_without_blocking(self):
        p = os.path.join(self.t, "pipe.py")
        os.mkfifo(p)
        os.symlink(os.path.join(self.t, "x"), os.path.join(self.t, "l.py"))
        _io.owrite("x", os.path.join(self.t, "x"))

        def attempt(path):
            try:
                with _io.open_regular(path) as fh:
                    return fh.read()
            except OSError:
                return "refused"
        self.assertEqual(self.bounded(p, attempt, p), "refused")
        self.assertEqual(self.bounded(p, attempt, os.path.join(self.t, "l.py")), "refused")
        self.assertEqual(attempt(os.path.join(self.t, "x")), "x")

    def test_iac_inventory_and_coverage_hash_skip_a_fifo(self):
        from alharazin_security import coverage as CV, scan as S
        fifo = os.path.join(self.t, "k8s.yml")
        os.mkfifo(fifo)
        self.assertEqual(self.bounded(fifo, S.iac_inventory, self.t), {})
        self.assertIsNone(self.bounded(fifo, CV._hash, self.t, "k8s.yml"))


class DQ8NoScannerRan(unittest.TestCase):
    def test_scan_without_require_exits_non_zero_when_no_scanner_ran(self):
        with tempfile.TemporaryDirectory() as t:
            src, empty = os.path.join(t, "src"), os.path.join(t, "bin")
            os.makedirs(src); os.makedirs(empty)
            _io.owrite("x = 1\n", os.path.join(src, "a.py"))
            r = cli(["scan", src, "--out", os.path.join(t, "out"), "--tools", "semgrep,gitleaks"], env=dict(os.environ, PATH=empty))
        self.assertEqual(r.returncode, 3, r.stdout.decode() + r.stderr.decode())
        self.assertIn(b"no scanner ran successfully", r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)


class DQ9SarifExportBadInput(unittest.TestCase):
    def test_truncated_and_missing_findings_are_refused_cleanly(self):
        with tempfile.TemporaryDirectory() as t:
            bad = os.path.join(t, "findings.json")
            _io.owrite('{"schema": "sdi-findings/1", "run": {"target": "abc', bad)
            for path in (bad, os.path.join(t, "missing.json")):
                r = cli(["sarif-export", path, "--out", os.path.join(t, "o.sarif")])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn(b"Traceback", r.stderr)
                self.assertIn(b"cannot read findings", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(t, "o.sarif")))


class DQ12TransitiveLocation(unittest.TestCase):
    def test_transitive_package_is_marked_and_keeps_no_line(self):
        from alharazin_security.adapters import REGISTRY
        from alharazin_security import scan as S
        with tempfile.TemporaryDirectory() as t:
            _io.owrite("requests==2.19.0\n", os.path.join(t, "requirements.txt"))
            out = os.path.join(t, "osv.json")
            vuln = {"id": "GHSA-xxxx-yyyy-zzzz", "summary": "s", "affected": []}
            _io.jdump({"results": [{"source": {"path": "requirements.txt", "type": "lockfile"}, "packages": [
                {"package": {"name": n, "version": v, "ecosystem": "PyPI"}, "vulnerabilities": [vuln], "groups": [{"ids": [vuln["id"]]}]}
                for n, v in (("requests", "2.19.0"), ("certifi", "2017.4.17"))]}]}, out)
            ad = REGISTRY["osv-scanner"]({})
            found, _ = ad.parse(out, t)
            from alharazin_security.findings import ToolRun
            with mock.patch.object(type(ad), "run", lambda self, src, wd, timeout=900: (ToolRun("osv-scanner", "dependencies"), found)):
                doc = S.scan(t, tools=["osv-scanner"])
        by = {f["evidence"]["package"]: f for f in doc["findings"]}
        cert = by["certifi"]
        self.assertEqual(cert["line"], 0)                               # no line is invented
        self.assertEqual(cert["evidence"]["dependency_scope"], "transitive")
        self.assertIn("transitive", cert["message"])
        self.assertIn("not a manifest line", cert["evidence"]["location_note"])
        self.assertEqual(by["requests"]["evidence"]["dependency_scope"], "direct")


if __name__ == "__main__":
    unittest.main()
