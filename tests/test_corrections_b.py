"""Corrections B (cloudflare-parity quality review and lifecycle gaps; fail-before / pass-after):
D-Q1 a repair result is applied only to the findings of the commit it graded and only when the targeted finding is no longer open;
D-Q4 a different engine version makes the SDI not comparable; D-Q6 a duplicate rejection is not a false positive;
G1 fix-plan refuses triage-rejected targets and records each target's audit verdict; G2 the plan fingerprint is required with a plan."""
import argparse, contextlib, copy, io, json, os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from alharazin_security import _io, core, reportmodel as RM, reportrender as RR, repairverify as V  # noqa: E402
from alharazin_security.cli import main  # noqa: E402
from test_report_formats import GEN, RID, VERIFIED_FIX, accept_docs, fdoc, fnd  # noqa: E402  (functions only: no TestCase is re-run here)
import test_acceptance_defects as TAD  # noqa: E402  (module import: its TestCases are not re-run here)
from test_verify_binding import git, ledger  # noqa: E402

BASE, TIP = "b72461d4cc764276d75f0906e479fd0be1ec2582", "a1680fc1120326a0b0be6edf4713d01e131cbb3f"
NA_EN = "Repair result not applicable to these findings"


def quiet(argv):
    o, e = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
        rc = main(argv)
    return rc, o.getvalue(), e.getvalue()


def bound_docs():
    """accept_docs with the fix-check report's commits recorded (base = before audit, tip = after audit), as fix-check writes them."""
    b, a, x = accept_docs()
    x.update(base=BASE, tip=TIP, branch="alharazin-security/fix-b72461d4-0403")
    return b, a, x


class DQ1RepairBoundToFindings(unittest.TestCase):
    def build(self, findings, baseline=None, fix=None, **kw):
        kw.setdefault("fix_verification", VERIFIED_FIX)      # G3: binding is tested with a verified repair
        return RM.build_model(findings, baseline_doc=baseline, fix_report=fix, report_id=RID, generated_at=GEN, **kw)

    def test_pre_patch_findings_are_not_marked_corrected(self):
        b, a, x = bound_docs()
        m = self.build(b, fix=x)                                         # the BEFORE audit (base commit), SQLi still present
        self.assertEqual(m["summary"]["counts"]["by_remediation"]["corrected"], 0)
        sqli = next(f for f in m["findings"] if f["id"] == "dd4a4bd1d07768f2")
        self.assertEqual((sqli["remediation"]["status"], sqli["verification"]["status"]), ("open", "not_run"))
        g = m["repair_gates"][0]
        self.assertEqual((g["result"], g["matched_finding_ids"]), ("not_applicable", []))
        self.assertIn(NA_EN, g["statement"])
        self.assertIn("b72461d4cc76", g["statement"])
        t = RR.render_texts(m, ("html", "md", "json", "sarif"))
        for fmt in ("html", "md"):
            self.assertIn(NA_EN, t[fmt])
            self.assertNotIn(RM.label("en", "corrected") + "</span></td><td class=num>1", t[fmt])

    def test_foreign_fix_report_is_not_applied(self):
        b, a, x = bound_docs()
        x.update(base="1" * 40, tip="d426b4a" + "0" * 33)                # another copy of the repository
        m = self.build(a, baseline=b, fix=x)
        self.assertEqual(m["summary"]["counts"]["by_remediation"]["corrected"], 0)
        self.assertEqual(m["repair_gates"][0]["result"], "not_applicable")
        self.assertIn("a1680fc11203", m["repair_gates"][0]["statement"])
        self.assertIn("d426b4a00000", m["repair_gates"][0]["statement"])

    def test_target_still_open_in_the_findings_is_not_corrected(self):
        b, a, x = bound_docs()
        a["findings"].append(copy.deepcopy(b["findings"][0]))             # the after findings still contain the SQLi
        m = self.build(a, baseline=b, fix=x)
        self.assertEqual(m["summary"]["counts"]["by_remediation"]["corrected"], 0)
        self.assertEqual(next(f for f in m["findings"] if f["id"] == "dd4a4bd1d07768f2")["remediation"]["status"], "open")
        self.assertIn("still open", m["repair_gates"][0]["statement"])

    def test_findings_without_a_commit_or_from_a_dirty_tree(self):
        b, a, x = bound_docs()
        a["run"]["report_provenance"]["git_dirty"] = True
        self.assertEqual(self.build(a, baseline=b, fix=x)["repair_gates"][0]["result"], "not_applicable")
        b, a, x = bound_docs()
        a["run"] = {"scan_root": ".", "started_at": "2026-12-01T10:00:00+00:00"}
        self.assertIn("record no source commit", self.build(a, baseline=b, fix=x)["repair_gates"][0]["statement"])
        b, a, x = bound_docs()
        del x["tip"]
        self.assertEqual(self.build(a, baseline=b, fix=x)["summary"]["counts"]["by_remediation"]["corrected"], 0)

    def test_bound_report_still_marks_corrected(self):
        b, a, x = bound_docs()
        m = self.build(a, baseline=b, fix=x)
        f = next(f for f in m["findings"] if f["id"] == "dd4a4bd1d07768f2")
        self.assertEqual((f["remediation"]["status"], f["verification"]["status"]), ("corrected", "passed_scoped"))
        self.assertEqual(m["repair_gates"][0]["result"], "passed_scoped")

    def test_arabic_statement(self):
        b, a, x = bound_docs()
        st = self.build(b, fix=x, lang="ar")["repair_gates"][0]["statement"]
        self.assertIn("نتيجة الإصلاح لا تنطبق على هذه النتائج", st)
        self.assertNotIn(NA_EN, st)

    def test_cli_renders_and_says_so(self):
        b, a, x = bound_docs()
        with tempfile.TemporaryDirectory() as d:
            paths = {}
            for n, o in (("f", b), ("x", x)):
                paths[n] = os.path.join(d, n + ".json")
                _io.jdump(o, paths[n])
            ap = argparse.ArgumentParser()
            RR.add_parser(ap.add_subparsers(dest="mode"))
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = RR.run(ap.parse_args(["report", "--findings", paths["f"], "--fix-report", paths["x"], "--out", os.path.join(d, "o"),
                                           "--formats", "json"]))
            self.assertEqual(rc, 0)
            self.assertIn("not applicable to these findings", err.getvalue())
            self.assertEqual(_io.jload(os.path.join(d, "o", "alharazin-report.json"))["summary"]["counts"]["by_remediation"]["corrected"], 0)


class DQ4EngineVersionComparability(unittest.TestCase):
    def test_engine_version_change_is_not_comparable(self):
        cur = fdoc([fnd("a1")], run={"sdi_drift": "0.5.0rc1"})
        base = fdoc([fnd("a1")], run={"sdi_drift": "0.4.0"})
        sd = RM.build_model(cur, baseline_doc=base, report_id=RID, generated_at=GEN)["security_drift"]
        self.assertEqual(sd["comparability"], "not_comparable")
        self.assertIsNone(sd["delta"])
        self.assertTrue(any("engine version changed (0.4.0 -> 0.5.0rc1)" in n for n in sd["comparability_notes"]), sd["comparability_notes"])
        same = RM.build_model(cur, baseline_doc=fdoc([fnd("a1")], run={"sdi_drift": "0.5.0rc1"}), report_id=RID, generated_at=GEN)
        self.assertEqual(same["security_drift"]["comparability"], "comparable")              # control

    def test_core_comparability_reads_engine_version(self):
        from alharazin_security.findings import to_snapshot
        a = to_snapshot(fdoc([fnd("a1")], run={"sdi_drift": "0.4.0"}), "a")
        b = to_snapshot(fdoc([fnd("a1")], run={"sdi_drift": "0.5.0rc1"}), "b")
        self.assertIn("engine version changed (0.4.0 -> 0.5.0rc1)", core.comparability(a, b))


class DQ6DuplicateIsNotFalsePositive(unittest.TestCase):
    def docs(self, reason):
        real = fnd("4abb9ad8dd419448", sev="CRITICAL", cwe="CWE-798", file="notesapp/payments.py", line=3, category="secrets", msg="Hard-coded key.")
        dup = fnd("b38f5beb04ebfe23", sev="HIGH", cwe="CWE-798", file="notesapp/payments.py", line=3, category="secrets", msg="Possible token.",
                  verdict="rejected", triage_reason=reason)
        fp = fnd("f5info0005", sev="INFO", cwe="CWE-1104", file="requirements.txt", line=0, verdict="rejected", triage_reason="pinned by the lock file")
        return fdoc([real, dup, fp])

    def test_duplicate_of_an_open_finding(self):
        for lang, lab in (("en", "Duplicate (merged)"), ("ar", "مكرَّرة (مدمجة)")):
            m = RM.build_model(self.docs("duplicate of finding 4abb9ad8dd419448"), lang=lang, report_id=RID, generated_at=GEN)
            dup = next(f for f in m["findings"] if f["id"] == "b38f5beb04ebfe23")
            self.assertEqual(dup["remediation"]["status"], "duplicate")
            self.assertEqual(RM.label(lang, "duplicate"), lab)
            c = m["summary"]["counts"]
            self.assertEqual((c["by_remediation"]["false_positive"], c["by_remediation"]["duplicate"]), (1, 1))
            self.assertEqual(m["summary"]["overview"]["false_positives"], 1)
            t = RR.render_texts(m, ("html", "md", "json", "sarif"))
            for fmt in ("html", "md"):
                self.assertIn(lab, t[fmt])

    def test_unknown_original_stays_false_positive(self):
        m = RM.build_model(self.docs("duplicate of finding 0000000000000000"), report_id=RID, generated_at=GEN)
        self.assertEqual(next(f for f in m["findings"] if f["id"] == "b38f5beb04ebfe23")["remediation"]["status"], "false_positive")
        m = RM.build_model(self.docs("not exploitable: test fixture"), report_id=RID, generated_at=GEN)
        self.assertEqual(m["summary"]["counts"]["by_remediation"]["false_positive"], 2)


class G1FixPlanRefusesRejectedTargets(TAD._PlanFixture):
    AUDIT_ID = "265376aa8d00540a"

    def audit(self, **kw):
        d = self.own_output()
        f = dict({"id": self.AUDIT_ID, "tool": "manual", "category": "manual", "severity": "HIGH", "message": "m", "evidence": {},
                  "file": "app.py", "line": 16, "cwe": "CWE-798", "rule_id": "hardcoded-password", "verdict": "needs_validation"}, **kw)
        _io.jdump({"schema": "sdi-findings/1", "run": {}, "tools": [], "coverage_gaps": [], "metrics": {}, "findings": [f]},
                  os.path.join(d, "findings.json"))

    def test_rejected_audit_target_is_refused(self):
        self.audit(verdict="rejected", triage_reason="false positive: test credential")
        rc, r, e = self.plan("--target", self.AUDIT_ID)
        self.assertEqual(rc, 2, e)
        self.assertIn("rejected", e)
        self.assertIn(self.AUDIT_ID, e)
        self.assertIn("false positive: test credential", e)

    def test_each_target_verdict_is_recorded_and_printed(self):
        self.audit()
        rc, r, e = self.plan("--target", self.AUDIT_ID)
        self.assertEqual(rc, 0, e)
        self.assertEqual(r["plan"]["targets"][0]["audit_verdict"], "needs_validation")
        py = sys.executable
        rc, o, e = quiet(["fix-plan", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                          "--sandbox", "off", "--out", self.out, "--target", self.AUDIT_ID])
        self.assertEqual(rc, 0, e)
        self.assertIn("audit verdict: unconfirmed (needs_validation)", o)


class G2PlanFingerprintRequired(unittest.TestCase):
    def test_fix_check_and_fix_commit_need_the_fingerprint_with_a_plan(self):
        for cmd in (["fix-check", "--plan", "/nonexistent/plan.json"], ["fix-commit", "--plan", "/nonexistent/plan.json"]):
            rc, o, e = quiet(cmd)
            self.assertEqual(rc, 2, cmd)
            self.assertIn("--plan-sha256", e, cmd)
            self.assertIn("required", e, cmd)

    def test_verify_repair_fails_without_the_fingerprint_of_a_plan_graded_report(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        git(d, "init", "-q"); _io.owrite("a = 1\n", os.path.join(d, "a.py"), "w"); git(d, "add", "-A"); git(d, "commit", "-qm", "base")
        base = git(d, "rev-parse", "HEAD")
        psha = "ab" * 32
        led = os.path.join(d, "ledger.jsonl")
        last = ledger(led, [{"event": "fix_check_start", "base": base, "tip": base, "branch": "fixbranch", "plan_sha256": psha},
                            {"event": "fix_check", "verdict": "accepted", "diff_sha256": "x", "plan_sha256": psha}])
        rep = os.path.join(d, "r.json")
        _io.jdump({"mode": "fix-check", "hash": last, "accepted": True, "base": base, "tip": base, "branch": "fixbranch", "ledger": led,
                   "plan_sha256": psha}, rep)
        res = V.verify(d, rep)
        chk = {c["check"]: c for c in res["checks"]}
        self.assertFalse(chk["plan fingerprint"]["ok"], chk["plan fingerprint"])
        self.assertIn("--plan-sha256", chk["plan fingerprint"]["detail"])
        self.assertFalse(res["ok"])
        rc, o, e = quiet(["verify-repair", rep, "--repo", d])
        self.assertEqual(rc, 1, o)


if __name__ == "__main__":
    unittest.main()
