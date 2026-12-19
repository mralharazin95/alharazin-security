"""RC2 report integrity (cloudflare-parity lifecycle gaps G3, G4, G7, G8 and quality review D-Q7; fail-before / pass-after):
G3 `report --fix-report` re-checks the fix-check report with verify-repair before showing corrected / passed (scoped), else an unverified
repair claim; G4 `report --model` never re-renders `confirmed` (or corrected) it cannot verify; G7 the SARIF message does not repeat the
title; G8 the full 64-hex plan fingerprint is shown; D-Q7 corrected / triage-rejected / duplicate SARIF results carry suppressions."""
import argparse, contextlib, copy, io, json, os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from alharazin_security import _io, reportmodel as RM, reportrender as RR, repairverify as V  # noqa: E402
from test_report_formats import GEN, RID, accept_docs, fixture_model  # noqa: E402  (functions only)
from test_verify_binding import git, ledger  # noqa: E402

SQLI = "dd4a4bd1d07768f2"
PLAN = "68" * 32
UNVERIFIED_EN, UNVERIFIED_AR = "Unverified repair claim", "ادعاء إصلاح غير متحقَّق منه"


def cli(argv):
    ap = argparse.ArgumentParser()
    RR.add_parser(ap.add_subparsers(dest="mode"))
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
        return RR.run(ap.parse_args(argv)), err.getvalue()


class G3FixReportVerified(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def real_repair(self):
        """A real repository and an accepted fix-check report whose ledger verify-repair accepts; findings bound to base and tip."""
        repo = os.path.join(self.d, "repo")
        os.makedirs(os.path.join(repo, "notesapp"))
        _io.owrite("q = 'x' + y\n", os.path.join(repo, "notesapp", "db.py"), "w", encoding="utf-8")
        git(repo, "init", "-q"); git(repo, "add", "-A"); git(repo, "-c", "commit.gpgsign=false", "commit", "-qm", "base")
        base = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", "-q", "-b", "fix")
        _io.owrite("q = ('x', y)\n", os.path.join(repo, "notesapp", "db.py"), "w", encoding="utf-8")
        git(repo, "-c", "commit.gpgsign=false", "commit", "-qam", "fix")
        tip = git(repo, "rev-parse", "HEAD")
        digest, _ = V._diff_sha(repo, base, tip, 2)
        fc = os.path.join(self.d, "fc")
        os.makedirs(fc)
        led = os.path.join(fc, "ledger.jsonl")
        last = ledger(led, [{"event": "fix_check_start", "base": base, "tip": tip, "branch": "fix", "plan_sha256": PLAN},
                            {"event": "fix_check", "verdict": "accepted", "diff_sha256": digest, "diff_digest_version": 2, "plan_sha256": PLAN}])
        b, a, x = accept_docs()
        b["run"]["report_provenance"]["git_head"] = base
        b["run"]["input_runs"][0]["source_ref"] = base
        a["run"]["report_provenance"]["git_head"] = tip
        a["run"]["input_runs"][0]["source_ref"] = tip
        x.update(base=base, tip=tip, branch="fix", ledger=led, hash=last, plan_sha256=PLAN)
        paths = {}
        for n, o in (("f", a), ("b", b)):
            paths[n] = os.path.join(self.d, n + ".json")
            _io.jdump(o, paths[n])
        paths["x"] = os.path.join(fc, "fix-check-report.json")
        _io.jdump(x, paths["x"])
        return repo, paths

    def run_report(self, paths, *extra, lang="en", out="o"):
        o = os.path.join(self.d, out)
        rc, err = cli(["report", "--findings", paths["f"], "--baseline", paths["b"], "--fix-report", paths["x"], "--out", o,
                       "--formats", "json,md,html,sarif", "--lang", lang] + list(extra))
        self.assertEqual(rc, 0, err)
        rd = lambda e: _io.oread(os.path.join(o, "alharazin-report." + e), encoding="utf-8")
        return json.loads(rd("json")), {e: rd(e) for e in ("md", "html", "sarif")}

    def test_verified_repair_is_corrected_and_shows_the_full_fingerprint(self):
        repo, paths = self.real_repair()
        m, t = self.run_report(paths, "--repo", repo, "--plan-sha256", PLAN)
        f = next(x for x in m["findings"] if x["id"] == SQLI)
        self.assertEqual((f["remediation"]["status"], f["verification"]["status"]), ("corrected", "passed_scoped"))
        self.assertEqual(m["repair_gates"][0]["result"], "passed_scoped")
        # G8 + reworded approval label: the full 64 hex, authorization outside the tool
        want = f"Repair plan {PLAN}; authorization recorded outside the tool"
        self.assertEqual(f["remediation"]["approval_scope"], want)
        self.assertNotIn("Authorized repair plan", json.dumps(m) + t["md"] + t["html"])
        self.assertIn(want, t["md"])
        res = next(r for r in json.loads(t["sarif"])["runs"][0]["results"] if r["properties"]["alharazin_finding_id"] == SQLI)
        self.assertEqual(res["properties"]["remediation"]["approval_scope"], want)
        self.assertIn("not tamper-proof", f["remediation"]["notes"])     # H-05 restriction kept beside the corrected status

    def test_unverifiable_claims_are_unverified_repair_claims(self):
        repo, paths = self.real_repair()
        for extra in ((), ("--repo", repo), ):                           # no checkout; no authorized fingerprint (G2)
            m, t = self.run_report(paths, *extra, out="o" + str(len(extra)))
            f = next(x for x in m["findings"] if x["id"] == SQLI)
            self.assertEqual((f["remediation"]["status"], f["verification"]["status"]), ("unverified_repair", "unverified_repair"), extra)
            self.assertEqual(m["summary"]["counts"]["by_remediation"]["corrected"], 0)
            self.assertEqual(m["summary"]["counts"]["by_remediation"]["unverified_repair"], 1)
            self.assertEqual(m["repair_gates"][0]["result"], "unverified_repair")
            self.assertIn("not tamper-proof", f["remediation"]["notes"])
            for fmt in ("md", "html"):
                self.assertIn(UNVERIFIED_EN, t[fmt])
            res = next(r for r in json.loads(t["sarif"])["runs"][0]["results"] if r["properties"]["alharazin_finding_id"] == SQLI)
            self.assertEqual(res["properties"]["remediation"]["status"], "unverified_repair")
            self.assertNotIn("suppressions", res)                            # an unverified claim stays an alert
        # a forged ledger entry: the claim is unverified even with the right checkout and fingerprint
        x = _io.jload(paths["x"])
        x["hash"] = "0" * 64
        _io.jdump(x, paths["x"])
        m, t = self.run_report(paths, "--repo", repo, "--plan-sha256", PLAN, out="forged")
        self.assertEqual(next(f for f in m["findings"] if f["id"] == SQLI)["remediation"]["status"], "unverified_repair")

    def test_arabic_wording(self):
        repo, paths = self.real_repair()
        m, t = self.run_report(paths, "--repo", repo, lang="ar")
        for fmt in ("md", "html"):
            self.assertIn(UNVERIFIED_AR, t[fmt])
        self.assertEqual(RM.label("ar", "unverified_repair"), UNVERIFIED_AR)
        m, t = self.run_report(paths, "--repo", repo, "--plan-sha256", PLAN, lang="ar", out="ar2")
        f = next(x for x in m["findings"] if x["id"] == SQLI)
        self.assertIn(PLAN, f["remediation"]["approval_scope"])
        self.assertIn("التفويض مسجَّل خارج الأداة", f["remediation"]["approval_scope"])

    def test_library_default_is_unverified(self):
        b, a, x = accept_docs()
        m = RM.build_model(a, baseline_doc=b, fix_report=x, report_id=RID, generated_at=GEN)
        self.assertEqual(next(f for f in m["findings"] if f["id"] == SQLI)["remediation"]["status"], "unverified_repair")
        self.assertEqual(RM.schema_errors(m), [])


class G4ModelRerender(unittest.TestCase):
    def test_model_confirmed_and_corrected_are_downgraded(self):
        m = fixture_model()
        self.assertEqual(m["summary"]["counts"]["by_confidence"]["confirmed"], 1)
        self.assertEqual(m["summary"]["counts"]["by_remediation"]["corrected"], 1)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "m.json")
            _io.jdump(m, p)
            rc, err = cli(["report", "--model", p, "--out", os.path.join(d, "o"), "--formats", "json,md"])
            self.assertEqual(rc, 0, err)
            out = _io.jload(os.path.join(d, "o", "alharazin-report.json"))
        c = out["summary"]["counts"]
        self.assertEqual((c["by_confidence"]["confirmed"], c["by_remediation"]["corrected"]), (0, 0))
        self.assertEqual(c, RM.derive_counts(out["findings"]))
        self.assertEqual(out["summary"]["overview"]["confirmed_with_evidence"], 0)
        self.assertEqual(out["appendix"]["evidence_index"], [])
        self.assertIn(" 0 confirmed with a documented evidence record (trusted verification restricted, H-05)", out["summary"]["executive_summary"])
        f = next(x for x in out["findings"] if x["id"] == "f2cred0002")
        self.assertEqual((f["confidence"], f["evidence_status"], f["evidence_refs"]), ("needs_validation", "partial", []))
        self.assertEqual(RM.validate_model(out), [])


class G7SarifMessage(unittest.TestCase):
    def test_message_does_not_repeat_the_title(self):
        for r in json.loads(RR.render_texts(fixture_model(), ["sarif"])["sarif"])["runs"][0]["results"]:
            text = r["message"]["text"]
            half = text[: len(text) // 2]
            self.assertFalse(text.count(half.strip()) > 1 and half.strip(), text)
            self.assertNotIn("request data. Query built", text)


class DQ7SarifSuppressions(unittest.TestCase):
    def test_closed_findings_are_suppressed(self):
        m = fixture_model()
        res = json.loads(RR.render_texts(m, ["sarif"])["sarif"])["runs"][0]["results"]
        seen = set()
        for r in res:
            st = r["properties"]["remediation"]["status"]
            seen.add(st)
            if st in ("corrected", "false_positive", "duplicate"):
                self.assertEqual(r["suppressions"][0]["kind"], "external", st)
                self.assertTrue(r["suppressions"][0]["justification"], st)
            else:
                self.assertNotIn("suppressions", r)
            if r["properties"]["drift_state"] == "absent_under_scanner":
                self.assertEqual(r["baselineState"], "absent")
        self.assertTrue({"corrected", "false_positive", "open"} <= seen, seen)
        b, a, x = accept_docs()
        dup = next(f for f in a["findings"] if f["verdict"] == "rejected")
        dup["triage_reason"] = f"duplicate of {a['findings'][0]['id']}"
        m2 = RM.build_model(a, baseline_doc=b, fix_report=x, report_id=RID, generated_at=GEN)
        r2 = json.loads(RR.render_texts(m2, ["sarif"])["sarif"])["runs"][0]["results"]
        d = next(r for r in r2 if r["properties"]["remediation"]["status"] == "duplicate")
        self.assertEqual(d["suppressions"][0]["status"], "accepted")


if __name__ == "__main__":
    unittest.main()
