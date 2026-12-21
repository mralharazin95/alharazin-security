"""B4-E report-format tests: verified findings vs candidates separation, hardening
notes without severity, named blocked/deferred/out-of-scope units, persisted critic
results. ScriptedAdapter is a test double; these tests prove report plumbing, not
audit quality."""
import json, os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from alharazin_security import _io
from alharazin_security import orchestrate as O
from test_orchestrate import GOOD, make_repo, responder


def cand(**kw):
    c = dict(GOOD)
    c.setdefault("kind", "vulnerability")
    c["verifier"] = {"verdict": "needs_validation"}
    c["validator"] = {"id": "validator:x"}
    c["discovered_by"] = {"id": "hunter:web-app:0"}
    c["id"] = kw.pop("id", "cand-x")
    c.update(kw)
    return c


def meta():
    return {"profile": "standard", "independence": "test", "static_analysis": {}}


def res_with(cands, ledger=None):
    r = O.RunResult(out_dir="/tmp/x", run_status="complete")
    r.candidates = cands
    r.dropped = []
    r.ledger = ledger or {"units": []}
    return r


class ReportFormats(unittest.TestCase):
    def test_hardening_separate_without_severity(self):
        v = cand(title="No ownership check", severity="HIGH")
        h = cand(title="Consider rate limiting", kind="hardening", severity="LOW", id="cand-h", rule_id="rl")
        rep = O.report_markdown(res_with([v, h]), meta())
        self.assertIn("## Unresolved candidates (need validation)", rep)
        self.assertIn("## Hardening notes (not vulnerabilities)", rep)
        hard_section = rep.split("## Hardening notes (not vulnerabilities)")[1].split("\n## ")[0]
        self.assertIn("Consider rate limiting", hard_section)
        self.assertNotIn("LOW", hard_section)  # no severity framing on hardening notes
        vuln_section = rep.split("## Unresolved candidates (need validation)")[1].split("## Hardening")[0]
        self.assertIn("No ownership check", vuln_section)
        self.assertNotIn("Consider rate limiting", vuln_section)

    def test_confirmed_section_still_says_none(self):
        rep = O.report_markdown(res_with([cand()]), meta())
        self.assertIn("## Confirmed vulnerabilities", rep)
        self.assertIn("None from this stage", rep)

    def test_named_blocked_deferred_out_of_scope_units(self):
        ledger = {"units": [
            {"id": "u-block", "status": "blocked", "limitations": "needs owner access"},
            {"id": "u-def", "status": "deferred", "limitations": "critic disputed this coverage claim"},
            {"id": "u-oos", "status": "out_of_scope", "limitations": "third-party service"},
            {"id": "u-cov", "status": "covered", "reviewed_paths": ["app.py"], "evidence": ["read app.py"]},
        ]}
        rep = O.report_markdown(res_with([], ledger), meta())
        self.assertIn("Blocked units (1):", rep)
        self.assertIn("u-block: needs owner access", rep)
        self.assertIn("Deferred units (1):", rep)
        self.assertIn("Out of scope units (1):", rep)
        self.assertIn("u-oos: third-party service", rep)

    def test_critic_result_rendered_when_present(self):
        ledger = {"units": [],
                  "critic": {"rounds": 1, "disputed_claims": ["u-x"],
                             "gaps": [{"path": "app.py", "reason": "never reviewed"}],
                             "note": "n"}}
        rep = O.report_markdown(res_with([], ledger), meta())
        self.assertIn("Coverage critic:", rep)
        self.assertIn("disputed coverage claims re-opened: 1", rep)
        self.assertIn("coverage gap (not a vulnerability, not a finding; state not recorded): app.py - never reviewed", rep)

    def test_run_audit_persists_critic_gaps_in_ledger(self):
        repo = make_repo()
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        self.addCleanup(shutil.rmtree, out, True)
        critic = {"gaps": [{"path": "app.py", "reason": "thin coverage"}], "incorrect_claims": []}
        res = O.run_audit(repo, out, O.ScriptedAdapter(responder(critic=critic), "h", "m"), profile="quick")  # quick: exactly 1 critic call
        self.assertIn("critic", res.ledger)
        self.assertEqual(res.ledger["critic"]["gaps"], [{"path": "app.py", "reason": "thin coverage"}])
        on_disk = _io.jload(os.path.join(out, "coverage-ledger.json"))
        self.assertEqual(on_disk["critic"]["rounds"], 1)  # quick profile: one critic round
        rep = _io.oread(os.path.join(out, "REPORT.md"))
        self.assertIn("Coverage critic:", rep)

    def test_ledger_without_critic_key_renders_fine(self):
        rep = O.report_markdown(res_with([], {"units": []}), meta())
        self.assertNotIn("Coverage critic:", rep)
        self.assertIn("## Coverage", rep)


# ---------------------------------------------------------------------------------------------------------------------------------
# Professional reporting (docs/product/REPORTING_SPEC.md section 9): one alharazin-report/1 model, five projections.
# Regenerate the committed demo set: python3 -B -m tests.test_report_formats --write-demo docs/product/report-demo
import argparse, copy, re
from alharazin_security import reportmodel as RM
from alharazin_security import reportrender as RR
from alharazin_security.reviewiso import RESTRICTIONS
from alharazin_security.sarif_validate import structural_errors, official_errors

ROOT = os.path.join(os.path.dirname(__file__), "..")
RID = "0f6c2a51-6a7e-4d0b-9a35-2f1d3c4b5a69"
GEN = "2026-12-14T09:00:00Z"
TEXT_FORMATS = ("html", "md", "json", "sarif")
VERDICT = ("REPAIR GATE ACCEPTED (scope: the 1 targeted finding(s) of this plan are absent under the configured scanner rules and the tests pass "
           "for this patch; not a security verdict on the project; code outside the scanner's rules is not checked); the agent was not isolated "
           "by this tool; human review required")


def fnd(fid, sev="HIGH", cwe="CWE-89", file="app/db.py", line=12, msg="Query built from request data.", verdict="needs_validation",
        rule="py.sqli", category="sast", **kw):
    f = {"id": fid, "tool": "semgrep", "category": category, "rule_id": rule, "cwe": cwe, "severity": sev, "file": file, "line": line,
         "message": msg, "verdict": verdict, "evidence": {}}
    f.update(kw)
    return f


def fdoc(findings, tools=None, data_class=None, gaps=None, version="1.99.0", run=None):
    d = {"schema": "sdi-findings/1",
         "run": dict({"scan_root": ".", "started_at": "2026-12-01T10:00:00+00:00", "source_ref": "0123abcd4567"}, **(run or {})),
         "tools": tools if tools is not None else [{"tool": "semgrep", "category": "sast", "status": "ok", "version": version,
                                                    "ruleset_hash": "r1", "config_hash": "c1"}],
         "findings": findings, "coverage_gaps": gaps or [], "metrics": {}}
    if data_class:
        d["data_class"] = data_class
    return d


def docs(demo=False):
    dc = "demonstration" if demo else None
    cur = [fnd("f1sqli0001"),
           fnd("f2cred0002", sev="CRITICAL", cwe="CWE-798", file="config/settings.py", line=4, rule="py.hardcoded-credential",
               msg="Hard-coded credential in configuration.", category="secrets"),
           fnd("f3xss00003", sev="MEDIUM", cwe="CWE-79", file="web/templates/order.html", line=31, rule="html.unescaped-output",
               msg="Order note rendered without escaping."),
           fnd("f4rand0004", sev="LOW", cwe="CWE-330", file="app/tokens.py", line=8, rule="py.weak-random", msg="Non-cryptographic random used for a reset code."),
           fnd("f5info0005", sev="INFO", cwe="CWE-1104", file="requirements.txt", line=0, rule="deps.unpinned", msg="Unpinned dependency.",
               verdict="rejected", triage_reason="pinned by the lock file")]
    gaps = [{"kind": "category_not_covered", "category": "dependencies", "reason": "no dependencies scanner ran successfully"}]
    base = [fnd("f1sqli0001"), cur[1], fnd("f6path0006", sev="HIGH", cwe="CWE-22", file="app/files.py", line=40, rule="py.path-traversal",
                                              msg="File path built from request data.")]
    # graded at the commit the current findings record (tip) from the baseline's commit (base); the target is absent now (D-Q1)
    fix = {"mode": "fix-check", "accepted": True, "gate_failures": [], "verdict": VERDICT, "scanner": "semgrep 1.99.0 ruleset r1",
           "plan_sha256": "ab" * 32, "test_backed": True, "remaining_targets": 0,
           "base": "fedcba987654" + "0" * 28, "tip": "0123abcd4567" + "89ab" * 7, "branch": "alharazin-security/fix-fedcba98-0001",
           "agent_isolation": "not isolated by Alharazin Security: the host agent ran with the host's own permissions",
           "targets": [{"id": "f6path0006", "rule": "py.path-traversal", "cwe": "CWE-22", "severity": "HIGH", "file": "app/files.py", "line": 40}]}
    unit = lambda i, st, ep: {"id": f"CU-{i:012d}", "subsystem": "app", "entry_point": ep, "trust_boundary": "TB-network",
                              "attack_class": "sql-injection", "status": st, "reviewed_paths": ["app/db.py"] if st == "covered" else []}
    ledger = {"schema": "sdi-coverage-ledger/1", "profile": "standard",
              "units": [unit(1, "covered", "app/db.py:get_order"), unit(2, "covered", "app/views.py:checkout"), unit(3, "covered", "app/tokens.py:reset"),
                        unit(4, "planned", "web/admin.py:export"), unit(5, "out_of_scope", "vendor/legacy")]}
    return fdoc(cur, data_class=dc, gaps=gaps), fdoc(base, data_class=dc, run={"source_ref": "fedcba987654"}), fix, ledger


def verified(doc):
    """Test double for a document that enforce_evidence verified in this process (the only way `confirmed` reaches a report)."""
    from alharazin_security import findings as F
    return F.VerifiedDoc._mint(doc, F._MINT)


# Test double for a fix-check report that verify-repair accepted in this process (G3: without it, an accepted repair is an unverified claim)
VERIFIED_FIX = {"ok": True, "mode": "fix-check", "checks": []}


def fixture_model(lang="en", demo=False, iso="os-sandbox", **kw):
    cur, base, fix, ledger = docs(demo)
    kw.setdefault("fix_verification", VERIFIED_FIX)
    cur["findings"][1].update(verdict="confirmed", evidence={"evidence_status": "verified", "evidence_id": "EV-0001-fixture"})
    return RM.build_model(verified(cur), baseline_doc=base, fix_report=fix, coverage_ledger=ledger, demo=demo, lang=lang,
                          project_name="Orchard Lane Bakery (fictional)" if demo else "Fixture project", isolation_mode=iso,
                          report_id=RID, generated_at=GEN, **kw)


def lens_docs(demo=False):
    """0.6.0 inputs in the shapes the engine writes (recon architecture.json, `threat-model review --json`, history.json, diff-review
    review.json, orchestration.json) plus extra findings for the infrastructure and dependency lenses and two earlier scans (SDI series)."""
    dc = {"data_class": "demonstration"} if demo else {}
    ai = {"schema": "alharazin-ai-analysis/1", "sdks": {"app/assistant.py": ["anthropic"]}, "surfaces": [{"kind": "tool-definition", "file": "app/assistant.py", "line": 20}],
          "tools": [{"file": "app/assistant.py", "line": 22, "name": "refund_order"}], "prompt_sites": [], "output_flows": [],
          "candidates": [{"id": "AI-7f3a1c2e", "rule_id": "ai-output-command", "kind": "vulnerability", "file": "app/assistant.py", "line": 41, "cwe": "CWE-78",
                          "owasp_llm": ["LLM05", "LLM06"], "severity": "HIGH", "title": "Model-controlled text reaches a shell or process command",
                          "title_ar": "نص يتحكم فيه النموذج يصل إلى أمر نظام أو عملية", "message": "tool argument reaches subprocess.run"},
                         {"id": "AI-0b9d44aa", "rule_id": "ai-prompt-logging", "kind": "hardening", "file": "app/assistant.py", "line": 12, "cwe": "CWE-532",
                          "owasp_llm": ["LLM02"], "severity": "LOW", "title": "Prompt text is written to the application log",
                          "title_ar": "نص الطلب يُكتب في سجل التطبيق", "message": "logger.info(prompt)"}],
          "limitations": ["AI analysis is single-file and heuristic: data passed between files is not followed"]}
    si = {"schema": "alharazin-stated-coverage/1",
          "coverage": {"documents": 2, "statements": 5, "structured": 2, "for_review": 2, "instruction_like": 1, "assertions": 3,
                       "no_violation_found": 1, "violated": 1, "not_checkable": 1, "gaps": 2},
          "assertions": {"results": [
              {"id": "INV-orders-auth", "kind": "route_requires_guard", "status": "violated",
               "summary": "violated at 1 site(s) according to route guard search; a candidate that needs validation, not a confirmed finding"},
              {"id": "INV-no-eval", "kind": "forbidden_call", "status": "no_violation_found",
               "summary": "no violation found by forbidden call search (4 evidence item(s)); this is not a proof that the invariant holds"},
              {"id": "INV-csp", "kind": "header_required", "status": "not_checkable", "summary": "not checkable by header presence search: no readable file in the assertion's paths"}]},
          "gaps": [{"statement": "SI-1a2b3c4d5e6f", "source": "SECURITY.md:14", "why": "text addresses a reviewer or model: kept as content, not followed"},
                   {"assertion": "INV-csp", "source": "SECURITY.md:20", "why": "not checkable by header presence search"}]}
    tm = {"status": "provided", "path": ".alharazin/threat-model.json", "sha256": "5e" * 32, "review_state": "draft", "label": "draft, not reviewed"}
    infra = {"level": "lexical", "files_checked": {"dockerfile": 1, "github-actions": 1}, "kinds": {"vulnerability": 1, "hardening": 1},
             "findings": [{"rule_id": "gha-pull-request-target-checkout", "family": "github-actions", "cwe": "CWE-829", "severity": "HIGH", "kind": "vulnerability",
                           "file": ".github/workflows/ci.yml", "line": 9, "message": "pull_request_target checks out the pull request head"},
                          {"rule_id": "docker-user-root", "family": "dockerfile", "cwe": "CWE-250", "severity": "LOW", "kind": "hardening",
                           "file": "deploy/Dockerfile", "line": 1, "message": "Container runs as root (no USER instruction)"}]}
    recon = dict({"schema": "sdi-architecture/1", "root": "bakery", "ai_analysis": ai, "stated_invariants": si, "threat_model": tm, "infra_checks": infra}, **dc)
    review = dict({"status": "stale", "path": ".alharazin/threat-model.json", "sha256": "5e" * 32, "review_state": "draft", "format": "json", "errors": [], "warnings": [],
                   "stale": [{"section": "entry_points", "id": "EP3", "ref": "app/legacy_orders.py:88", "why": "file missing, unreadable, a link or a secret file"}],
                   "unlisted_entry_points": ["app/views.py:120 refund"]}, **dc)
    ev = lambda c: {"fix_commit": c, "fix_subject": "fix: bind order id", "rule": "sql-string-build", "basis": "message"}
    history = dict({"schema": "alharazin-history/1", "range": "HEAD~200..HEAD", "fixes": [{"commit": "c0ffee12" * 5}, {"commit": "badc0de1" * 5}],
                    "candidates": [{"file": "app/db.py", "line": 12, "cwe": "CWE-89", "severity": "HIGH", "rule_id": "history-reintroduced-cwe-89",
                                    "title": "CWE-89 pattern removed by security-fix commit c0ffee12c0ff is back", "evidence": ev("c0ffee12" * 5)},
                                   {"file": "app/reports.py", "line": 30, "cwe": "CWE-89", "severity": "MEDIUM", "rule_id": "history-variant-cwe-89",
                                    "title": "Same pattern as the one security-fix commit c0ffee12c0ff removed", "evidence": ev("c0ffee12" * 5)}],
                    "gaps": ["diff-only commits older than the newest 100 were not read"]}, **dc)
    diff = dict({"schema": "alharazin-diff-review/1", "base": "fedcba987654" + "0" * 28, "head": "0123abcd4567" + "89ab" * 7, "status": "incomplete", "exit": 1,
                 "reviewer": {"state": "replied", "simulated": False},
                 "findings": [{"id": "DR-001", "title": "Refund amount taken from the request body", "severity": "high", "confidence": "medium", "kind": "vulnerability",
                               "cwe": "CWE-639", "file": "app/views.py", "line": 131, "blocking": True},
                              {"id": "DR-002", "title": "Debug flag enabled in the new settings file", "severity": "low", "confidence": "high", "kind": "hardening",
                               "cwe": "CWE-489", "file": "config/settings_dev.py", "line": 3, "blocking": False}],
                 "blocking": ["DR-001"], "gaps": ["2 changed line range(s) over the diff budget were not reviewed"]}, **dc)
    orch = dict({"schema": "alharazin-orchestration/1", "units": [{"id": "U-001", "state": "reviewed"}],
                 "packets": {"U-001": {"attack_class_guidance": [{"domain": "web-app"}, {"domain": "llm-app"}],
                                       "attack_class_guidance_basis": {"coverage_limits": {"stack": "known"}}}}}, **dc)
    infra_f = [fnd("i1gha00007", sev="HIGH", cwe="CWE-829", file=".github/workflows/ci.yml", line=9, rule="gha-pull-request-target-checkout",
                   msg="pull_request_target checks out the pull request head", category="iac", tool="alharazin-infra",
                   evidence={"kind": "vulnerability", "family": "github-actions"}),
               fnd("i2dock0008", sev="LOW", cwe="CWE-250", file="deploy/Dockerfile", line=1, rule="docker-user-root", msg="Container runs as root (no USER instruction)",
                   category="iac", tool="alharazin-infra", evidence={"kind": "hardening", "family": "dockerfile"})]
    dep_gaps = [{"kind": "dependency_not_checked_private", "category": "dependencies", "tool": "osv-scanner",
                 "reason": "3 package(s) from a private registry were not sent to a public vulnerability database"},
                {"kind": "dependency_check_partial", "category": "dependencies", "tool": "osv-scanner", "reason": "osv-scanner reported an error for poetry.lock"}]
    dcl = "demonstration" if demo else None
    series = [fdoc([fnd("f1sqli0001"), fnd("f6path0006", sev="HIGH", cwe="CWE-22", file="app/files.py", line=40, rule="py.path-traversal",
                        msg="File path built from request data.")], data_class=dcl, run={"source_ref": "aaaa1111bbbb", "started_at": "2026-11-01T10:00:00+00:00"}),
              fdoc([fnd("f6path0006", sev="HIGH", cwe="CWE-22", file="app/files.py", line=40, rule="py.path-traversal", msg="File path built from request data.")],
                   data_class=dcl, run={"source_ref": "cccc2222dddd", "started_at": "2026-11-15T10:00:00+00:00"})]
    return {"recon": recon, "threat_review": review, "history": history, "diff_review": diff, "orchestration": orch, "series": series}, infra_f, dep_gaps


def rich_model(lang="en", demo=False, iso="os-sandbox", **kw):
    """The fixture model with every 0.6.0 section filled: lenses, infrastructure findings, dependency gaps and three-plus scans for the SDI evolution."""
    cur, base, fix, ledger = docs(demo)
    lk, infra_f, dep_gaps = lens_docs(demo)
    cur["findings"] += infra_f
    cur["tools"].append({"tool": "alharazin-infra", "category": "iac", "status": "ok", "version": "0.6.0", "ruleset_hash": "i1", "config_hash": "c1"})
    cur["coverage_gaps"] += dep_gaps
    base["tools"].append(dict(cur["tools"][-1]))
    for s in lk["series"]:
        s["tools"].append(dict(cur["tools"][-1]))
    kw.setdefault("fix_verification", VERIFIED_FIX)
    cur["findings"][1].update(verdict="confirmed", evidence={"evidence_status": "verified", "evidence_id": "EV-0001-fixture"})
    return RM.build_model(verified(cur), baseline_doc=base, fix_report=fix, coverage_ledger=ledger, demo=demo, lang=lang,
                          project_name="Orchard Lane Bakery (fictional)" if demo else "Fixture project", isolation_mode=iso,
                          report_id=RID, generated_at=GEN, **dict(lk, **kw))


def browser():
    return RR.find_browser()


class ModelAndFormats(unittest.TestCase):
    def setUp(self):
        self.m = fixture_model()
        self.t = RR.render_texts(self.m, TEXT_FORMATS)

    def test_same_model_all_formats_agree(self):
        m, t = self.m, self.t
        self.assertEqual(json.loads(t["json"]), m)
        run = json.loads(t["sarif"])["runs"][0]
        self.assertEqual(run["properties"]["counts"], m["summary"]["counts"])
        self.assertEqual(run["properties"]["data_class"], m["data_class"])
        self.assertEqual(run["properties"]["limitations"], m["coverage"]["limitations"])
        self.assertEqual(run["properties"]["security_drift"], m["security_drift"])
        self.assertEqual({r["properties"]["alharazin_finding_id"] for r in run["results"]}, {f["id"] for f in m["findings"]})
        by = {f["id"]: f for f in m["findings"]}
        for r in run["results"]:
            f = by[r["properties"]["alharazin_finding_id"]]
            for k in ("severity", "confidence", "evidence_status", "remediation", "verification", "drift_state"):
                self.assertEqual(r["properties"][k], f[k])
        c = m["summary"]["counts"]
        for sev in RM.SEVERITIES:
            n = c["by_severity"][sev]
            self.assertIn(f'{RM.label("en", sev)}</span></td><td class=num>{n}</td>', t["html"])
            self.assertIn(f"| {RM.label('en', sev)} | {n} |", t["md"])
        for st in RM.REMEDIATIONS:
            self.assertIn(f"| {RR._md(RM.label('en', st))} | {c['by_remediation'][st]} |", t["md"])
            self.assertIn(f'{RR.E(RM.label("en", st))}</span></td><td class=num>{c["by_remediation"][st]}</td>', t["html"])
        for f in m["findings"]:
            for fmt in ("html", "md"):
                self.assertIn(f["id"], t[fmt])
                self.assertIn(RM.label("en", f["remediation"]["status"]), t[fmt])
                self.assertIn(RM.label("en", f["verification"]["status"]), t[fmt])
        for lim in m["coverage"]["limitations"]:
            self.assertIn(RR.E(lim), t["html"])
            self.assertIn(RR._md(lim), t["md"])
        sd = m["security_drift"]
        self.assertEqual(sd["comparability"], "comparable")
        for v in (sd["baseline"]["value"], sd["current"]["value"]):
            self.assertIn(RR._nm(v, "en"), t["html"])
            self.assertIn(RR._nm(v, "en"), t["md"])
        self.assertIn(RR._nm(sd["delta"], "en", True), t["html"])
        self.assertIn(RR._nm(sd["delta"], "en", True), t["md"])
        self.assertEqual((sd["new"], sd["persistent"], sd["absent_under_scanner"]), (2, 2, 1))
        for fmt in ("html", "md"):
            self.assertIn(RM.label("en", m["data_class"]), t[fmt])

    def test_json_validates_and_round_trips(self):
        doc = json.loads(self.t["json"])
        self.assertEqual(RM.schema_errors(doc), [])
        self.assertEqual(RM.validate_model(doc), [])
        for k in ("findings", "summary", "security_drift", "coverage", "redaction"):
            self.assertEqual(doc[k], self.m[k])
        self.assertEqual(list(doc), list(self.m))  # stable key order

    def test_invalid_models_refused(self):
        cases = []
        m = copy.deepcopy(self.m); del m["data_class"]; cases.append(m)
        m = copy.deepcopy(self.m); m["data_class"] = "sample"; cases.append(m)
        m = copy.deepcopy(self.m); m["findings"][0].update(confidence="confirmed", evidence_status="missing", evidence_refs=[])
        m["summary"]["counts"] = RM.derive_counts(m["findings"]); cases.append(m)
        m = copy.deepcopy(self.m); next(x for x in m["findings"] if x["verification"]["status"] == "passed_scoped")["verification"]["scope"] = " "
        cases.append(m)
        m = copy.deepcopy(self.m); m["summary"]["counts"]["total"] += 1; cases.append(m)
        m = copy.deepcopy(self.m); m["findings"][0]["locations"] = [{"path": "/srv/app/db.py", "start_line": 1, "end_line": 1, "component": None}]
        cases.append(m)
        for bad in cases:
            self.assertTrue(RM.validate_model(bad))
            with self.assertRaises(RM.ReportError):
                RR.render_texts(bad, TEXT_FORMATS)
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(RM.ReportError):
                    RR.render_all(bad, d, TEXT_FORMATS)
                self.assertEqual(os.listdir(d), [])

    def test_counts_come_from_one_function(self):
        c = self.m["summary"]["counts"]
        self.assertEqual(c, RM.derive_counts(self.m["findings"]))
        self.assertEqual((c["total"], c["unresolved"], c["by_remediation"]["corrected"], c["by_remediation"]["false_positive"]), (6, 4, 1, 1))
        self.assertEqual(c["by_confidence"]["confirmed"], 1)

    def test_forbidden_claims_lint(self):
        lc = RM.lint_copy(self.m)
        for fmt in TEXT_FORMATS:
            self.assertEqual(RM.lint_claims(RR.TEXT[fmt](lc)), [], fmt)
        for claim in ("The project is secure.", "No vulnerabilities found", "Fully compliant", "VERIFIED", "ACCEPTED", "✅ done",
                      "guaranteed safe", "certified build", "parity with Cloudflare"):
            self.assertTrue(RM.lint_claims(claim), claim)
        self.assertEqual(RM.lint_claims(VERDICT), [])
        m = copy.deepcopy(self.m); m["summary"]["headline"] = "The application is fully secure."
        with self.assertRaises(RM.ReportError):
            RR.render_texts(m, ["html"])
        cur, *_ = docs()                                   # quoted scanner text is data, not a claim of the report
        cur["findings"][0]["message"] = "Cookie lacks the Secure flag."
        RR.render_texts(RM.build_model(cur, report_id=RID, generated_at=GEN), TEXT_FORMATS)

    def test_required_scoped_wording(self):
        for fmt in ("html", "md"):
            self.assertIn("REPAIR GATE ACCEPTED (scope: ", self.t[fmt])
            self.assertIn("Absent under scanner semgrep 1.99.0 ruleset r1, tests passing, human review required.", self.t[fmt])
            self.assertIn("Trusted verification (H-05) is restricted", self.t[fmt])
            self.assertIn("not tamper-proof verification against a hostile agent running as the same user", self.t[fmt])
        corrected = next(f for f in self.m["findings"] if f["remediation"]["status"] == "corrected")
        self.assertEqual(corrected["verification"]["status"], "passed_scoped")
        self.assertTrue(corrected["verification"]["human_review_required"])

    def test_os_sandbox_restricted_limitations(self):
        iso = self.m["coverage"]["isolation"]
        self.assertEqual((iso["mode"], iso["classification"]), ("os-sandbox", "restricted"))
        for r in RESTRICTIONS:
            self.assertIn(r, iso["limitations"])
            self.assertIn(RR.E(r), self.t["html"])
            self.assertIn(RR._md(r), self.t["md"])
        self.assertIn("RESTRICTED", self.t["html"])

    def test_sarif_projection(self):
        sar = json.loads(self.t["sarif"])
        self.assertEqual(structural_errors(sar), [])
        off = official_errors(sar, os.environ.get("SDI_SARIF_SCHEMA"))
        if off is not None:
            self.assertEqual(off, [])
        run = sar["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Alharazin Security")
        want = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
        for r in run["results"]:
            self.assertEqual(r["level"], want[r["properties"]["severity"]])
            for loc in r.get("locations", []):
                uri = loc["physicalLocation"]["artifactLocation"]["uri"]
                self.assertFalse(uri.startswith("/") or "://" in uri or re.match(r"^[A-Za-z]:", uri), uri)
        again = json.loads(RR.render_texts(fixture_model(), ["sarif"])["sarif"])
        self.assertEqual([r["partialFingerprints"] for r in run["results"]], [r["partialFingerprints"] for r in again["runs"][0]["results"]])
        self.assertNotIn("f1sqli0001", json.dumps([r["partialFingerprints"] for r in run["results"]]))

    def test_html_self_contained_and_accessible(self):
        h = self.t["html"]
        for bad in ("http://", "https://", "<script", "src=", "url(", "@import", "<link", "javascript:"):
            self.assertNotIn(bad, h.lower())
        self.assertIn('<html lang="en" dir="ltr">', h)
        self.assertEqual(h.count("<h1"), 1)
        self.assertGreaterEqual(h.count("<caption>"), 6)
        self.assertIn('role="img" aria-label=', h)
        for s in (":focus-visible", "@media print", "counter(page)", "thead{display:table-header-group}", "#0A0E1A", "#0050FF"):
            self.assertIn(s, h)
        for word in ("Critical", "High", "Medium", "Low"):
            self.assertIn(f"</span> {word}</span>", h)  # colour is never the only signal
        self.assertNotRegex(h.lower(), r"gold|#ffd700|#d4af37")
        order = [f"s{i}" for i in range(2, 10)] + ["s_lens"] + [f"s{i}" for i in range(10, 13)]     # 0.6.0: analysis lenses after coverage
        self.assertEqual(re.findall(r"<h2>([^<]+)</h2>", h), [RR.H["en"][k] for k in order])

    def test_injection_fixture_inert(self):
        cur, *_ = docs()
        cur["findings"][0]["message"] = '<script>alert(1)</script> <a href="javascript:alert(2)">x</a> | # [l](javascript:alert(3)) `x`'
        cur["findings"][0]["rule_id"] = "<img src=x onerror=alert(4)>"
        t = RR.render_texts(RM.build_model(cur, project_name='"</style><script>alert(5)</script>', report_id=RID, generated_at=GEN), TEXT_FORMATS)
        h = t["html"].lower()
        for bad in ("<script", "<img", 'href="javascript'):
            self.assertNotIn(bad, h)
        self.assertIn("&lt;script&gt;", t["html"])
        self.assertEqual(t["html"].count("</style>"), 1)
        self.assertNotRegex(t["md"], r"(?<!\\)<(script|a |img)")         # GFM renders \\< as a literal '<'
        self.assertNotRegex(t["md"], r"(?<!\\)\]\(javascript:")

    def test_empty_findings_wording(self):
        m = RM.build_model(fdoc([]), report_id=RID, generated_at=GEN)
        t = RR.render_texts(m, TEXT_FORMATS)
        self.assertEqual(m["summary"]["executive_summary"], RM.T["en"]["empty"])
        self.assertIn(RR.E(RM.T["en"]["empty"]), t["html"])
        self.assertIn(RR._md(RM.T["en"]["empty"]), t["md"])
        for fmt in ("html", "md"):
            self.assertIn("None in this scoped assessment.", t[fmt])
        self.assertIn(RR.H["en"]["chart_empty"], t["html"])
        self.assertNotIn("<svg", t["html"])  # no chart for all-zero data
        for fmt in TEXT_FORMATS:
            self.assertEqual(RM.lint_claims(t[fmt]), [])

    def test_partial_failed_and_budget_exhausted_prominent(self):
        tools = [{"tool": "semgrep", "category": "sast", "status": "failed", "version": "1.99.0", "note": "crashed"},
                 {"tool": "bandit", "category": "sast", "status": "not_installed", "version": "unknown"}]
        m = RM.build_model(fdoc([], tools=tools), report_id=RID, generated_at=GEN)
        self.assertEqual(m["assessment"]["completion_status"], "failed")
        self.assertIn("not evidence of no findings", m["assessment"]["completion_detail"])
        t = RR.render_texts(m, TEXT_FORMATS)
        self.assertIn('class="callout warn" role="status"><strong>Completion status: Failed.</strong>', t["html"])
        self.assertIn("**Failed**", t["md"])
        self.assertFalse(json.loads(t["sarif"])["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertEqual([s["status"] for s in m["coverage"]["scanners"]], ["failed", "not_run"])
        part = fixture_model()
        self.assertEqual(part["assessment"]["completion_status"], "partial")
        self.assertIn("1 coverage unit(s) were planned", part["assessment"]["completion_detail"])
        cur, *_ = docs()
        b = RM.build_model(cur, completion="budget_exhausted", completion_note="Stopped at the authorized budget.", report_id=RID, generated_at=GEN)
        tb = RR.render_texts(b, ["html", "md"])
        self.assertIn("Completion status: Budget exhausted.", tb["html"])
        self.assertIn("Stopped at the authorized budget.", tb["md"])

    def test_sdi_null_and_not_comparable(self):
        cur, base, _, _ = docs()
        m = RM.build_model(cur, report_id=RID, generated_at=GEN)
        sd = m["security_drift"]
        self.assertIsNone(sd["baseline"]["value"])
        self.assertIsNone(sd["delta"])
        t = RR.render_texts(m, TEXT_FORMATS)
        self.assertIn("not measured", t["html"])
        self.assertIn("not measured", t["md"])
        self.assertIsNone(json.loads(t["json"])["security_drift"]["delta"])
        base["tools"][0]["version"] = "1.98.0"
        m2 = RM.build_model(cur, baseline_doc=base, report_id=RID, generated_at=GEN)
        self.assertEqual(m2["security_drift"]["comparability"], "not_comparable")
        self.assertTrue(any("version changed" in n for n in m2["security_drift"]["comparability_notes"]))
        t2 = RR.render_texts(m2, ["html", "md"])
        for fmt in ("html", "md"):
            self.assertIn("this difference is not evidence of improvement or regression", t2[fmt])
            self.assertIn("Delta (SDI) — Not comparable", t2[fmt])

    def test_arabic_rtl_with_ltr_paths(self):
        t = RR.render_texts(fixture_model(lang="ar"), TEXT_FORMATS)
        self.assertIn('<html lang="ar" dir="rtl">', t["html"])
        self.assertIn('<code dir="ltr">app/db.py:12</code>', t["html"])
        self.assertIn('<code dir="ltr">f1sqli0001</code>', t["html"])
        self.assertIn("الملخص التنفيذي", t["html"])
        self.assertTrue(t["md"].startswith('<div dir="rtl">'))
        self.assertIn("`app/db.py:12`", t["md"])
        self.assertEqual(json.loads(t["json"])["language"], "ar")
        self.assertNotIn('dir="rtl"', self.t["html"])

    def test_fix_rejected_maps_to_failed_verification(self):
        cur, base, fix, _ = docs()
        fix = dict(fix, accepted=False, verdict="REPAIR GATE REJECTED: 1 gate failure(s); see gate_failures", gate_failures=["tests fail after the patch"],
                   targets=[{"id": "f1sqli0001", "rule": "py.sqli", "cwe": "CWE-89", "severity": "HIGH", "file": "app/db.py", "line": 12}])
        m = RM.build_model(cur, fix_report=fix, report_id=RID, generated_at=GEN)
        f1 = next(f for f in m["findings"] if f["id"] == "f1sqli0001")
        self.assertEqual((f1["remediation"]["status"], f1["verification"]["status"]), ("approved", "failed"))
        self.assertIn("tests fail after the patch", f1["verification"]["scope"])
        self.assertEqual(m["summary"]["counts"]["unresolved"], 4)

    def test_file_confirmed_is_not_trusted(self):
        cur, *_ = docs()
        cur["findings"][0].update(verdict="confirmed", evidence={"evidence_status": "verified", "evidence_id": "EV-x"})
        f1 = next(f for f in RM.build_model(cur, report_id=RID, generated_at=GEN)["findings"] if f["id"] == "f1sqli0001")
        self.assertEqual(f1["confidence"], "needs_validation")
        self.assertIn("not re-verified", f1["remediation"]["notes"])


class RedactionAndDemo(unittest.TestCase):
    def test_synthetic_secret_path_user_host_absent_everywhere(self):
        tok = "gh" + "p_" + "".join("abcdefghijKLMNOPQRST0123456789"[(i * 7) % 30] for i in range(36))   # assembled at runtime
        user, host = "zqtester" + "7731", "build-host-" + "4410"
        home = "/Users/" + user + "/work"
        cur, *_ = docs()
        cur["findings"][0].update(message=f"Token {tok} seen by {user} on {host} in {home}/app/db.py; mail {user}@example.org",
                                  file=home + "/app/db.py")
        cur["findings"][1].update(file=f"config/{tok}.txt", rule_id="leak." + tok)
        cur["run"]["target"] = home
        cur["tools"][0]["version"] = f"1.99.0 ({home})"
        m = RM.build_model(cur, project_name=f"{user}-{tok}", report_id=RID, generated_at=GEN, identifiers=[user, host], isolation_mode="host",
                           fix_report={"accepted": True, "targets": [], "agent_isolation": f"ran as {user} at {home}"})
        self.assertGreater(m["redaction"]["redacted_field_count"], 0)
        fmts = list(RR.FORMATS) if browser() else list(TEXT_FORMATS)
        with tempfile.TemporaryDirectory() as d:
            res = RR.render_all(m, d, fmts, identifiers=[user, host])
            self.assertTrue(res["ok"], res)
            names = sorted(os.listdir(d))
            self.assertEqual(len(names), len(fmts))
            for n in names:
                with open(os.path.join(d, n), "rb") as fh:
                    data = fh.read()
                text = RR.pdf_streams_text(data) if n.endswith(".pdf") else data.decode("utf-8")
                for needle in (tok, user, host, home, "/Users/", user + "@"):
                    self.assertNotIn(needle, text, f"{needle!r} leaked into {n}")
                    self.assertNotIn(needle, n)
        self.assertNotIn(tok, json.dumps(m))

    def test_redaction_failure_blocks_rendering(self):
        m = fixture_model()
        m["findings"][0]["description"] = "seen by " + "zq" + "leakuser"
        with self.assertRaises(RM.ReportError):
            RR.render_texts(m, ["md"], identifiers=["zqleakuser"])

    def test_demo_banner_everywhere_and_never_on_actual(self):
        banner = RM.T["en"]["demo_banner"]
        demo, actual = fixture_model(demo=True), fixture_model()
        td, ta = RR.render_texts(demo, TEXT_FORMATS), RR.render_texts(actual, TEXT_FORMATS)
        self.assertGreaterEqual(td["html"].count(RR.E(banner)), 12)       # top banner, cover and every section
        self.assertGreaterEqual(td["md"].count(RR._md(banner)), 12)
        self.assertEqual(json.loads(td["json"])["data_class"], "demonstration")
        self.assertEqual(json.loads(td["sarif"])["runs"][0]["properties"]["demo_banner"], banner)
        ar = RR.render_texts(fixture_model(lang="ar", demo=True), ["html", "md"])
        self.assertIn(RR.E(banner), ar["html"])
        self.assertIn(RR._md(banner), ar["md"])
        for fmt in TEXT_FORMATS:
            self.assertNotIn("DEMONSTRATION DATA", ta[fmt])
        self.assertEqual(RR._fname(demo, "html"), "alharazin-report-demo.html")
        self.assertEqual(RR._fname(actual, "html"), "alharazin-report.html")

    def test_mixing_data_classes_refused(self):
        cur_d, base_d, *_ = docs(demo=True)
        cur_a, base_a, *_ = docs()
        for doc, kw in ((cur_d, {}), (cur_a, {"demo": True}), (cur_a, {"baseline_doc": base_d}), (cur_d, {"baseline_doc": base_a, "demo": True})):
            with self.assertRaises(RM.ReportError):
                RM.build_model(doc, report_id=RID, generated_at=GEN, **kw)


class PdfAndCli(unittest.TestCase):
    @unittest.skipUnless(browser(), "no headless Chromium-family browser on this machine")
    def test_pdf_from_html_with_clean_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            res = RR.render_all(fixture_model(demo=True), d, ["pdf"])
            self.assertEqual(res["outputs"][0]["status"], "ok", res)
            with open(os.path.join(d, "alharazin-report-demo.pdf"), "rb") as fh:
                data = fh.read()
        self.assertTrue(data.startswith(b"%PDF-"))
        info = re.search(rb"<</Title \(([^)]*)\)", data)
        self.assertIsNotNone(info)
        self.assertIn(RID.encode(), info.group(1))
        self.assertIn(b"Alharazin Security", info.group(1))
        for k in (b"/Creator", b"/Producer", b"/Author", b"/Metadata", b"file:"):
            self.assertNotIn(k, data)
        self.assertGreaterEqual(len(re.findall(rb"/Type\s*/Page\b", data)), 3)

    @unittest.skipUnless(browser(), "no headless Chromium-family browser on this machine")
    def test_arabic_pdf(self):
        with tempfile.TemporaryDirectory() as d:
            res = RR.render_all(fixture_model(lang="ar"), d, ["pdf"])
        self.assertEqual(res["outputs"][0]["status"], "ok", res)

    def test_pdf_toolchain_unavailable_fails_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            res = RR.render_all(fixture_model(), d, ["html", "pdf"], browser=os.path.join(d, "no-such-browser"))
            self.assertFalse(res["ok"])
            pdf = next(o for o in res["outputs"] if o["format"] == "pdf")
            self.assertEqual(pdf["status"], "unavailable")
            self.assertIn("PDF toolchain unavailable", pdf["detail"])
            self.assertEqual(os.listdir(d), ["alharazin-report.html"])

    def _cli(self, argv):
        import contextlib, io
        ap = argparse.ArgumentParser()
        RR.add_parser(ap.add_subparsers(dest="mode"))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return RR.run(ap.parse_args(argv))

    def test_cli_report(self):
        cur, base, fix, ledger = docs()
        with tempfile.TemporaryDirectory() as d:
            paths = {}
            for name, obj in (("f", cur), ("b", base), ("x", fix), ("c", ledger)):
                paths[name] = os.path.join(d, name + ".json")
                _io.jdump(obj, paths[name])
            out = os.path.join(d, "out")
            rc = self._cli(["report", "--findings", paths["f"], "--baseline", paths["b"], "--fix-report", paths["x"], "--coverage", paths["c"],
                            "--out", out, "--formats", "html,md,json,sarif", "--project-name", "CLI fixture"])
            self.assertEqual(rc, 0)
            self.assertEqual(sorted(os.listdir(out)), ["alharazin-report." + e for e in ("html", "json", "md", "sarif")])
            out2 = os.path.join(d, "out2")
            self.assertEqual(self._cli(["report", "--model", os.path.join(out, "alharazin-report.json"), "--out", out2, "--formats", "md"]), 0)
            self.assertEqual(self._cli(["report", "--findings", paths["f"], "--out", out2, "--demo"]), 2)       # actual input, demo report
            _io.jdump(dict(cur, findings=[dict(cur["findings"][0], severity="SEVERE")]), paths["f"])
            self.assertEqual(self._cli(["report", "--findings", paths["f"], "--out", os.path.join(d, "o3")]), 2)
            self.assertFalse(os.path.exists(os.path.join(d, "o3")))
            self.assertEqual(self._cli(["report", "--findings", paths["b"], "--out", os.path.join(d, "o4"), "--formats", "html,pdf"]
                                       ), 0 if browser() else 4)

    def test_committed_demo_set(self):
        d = os.path.join(ROOT, "docs", "product", "report-demo")
        m = _io.jload(os.path.join(d, "alharazin-report-demo.json"), encoding="utf-8")
        self.assertEqual(RM.validate_model(m), [])
        self.assertEqual(m["data_class"], "demonstration")
        self.assertIn("(fictional)", m["assessment"]["project_name"])
        self.assertEqual(RR.render_texts(m, ["html"])["html"], _io.oread(os.path.join(d, "alharazin-report-demo.html"), encoding="utf-8"))
        for e in ("html", "md", "sarif"):
            self.assertIn("DEMONSTRATION DATA", _io.oread(os.path.join(d, "alharazin-report-demo." + e), encoding="utf-8"))



# ---------------------------------------------------------------------------------------------------------------------------------
# Live-acceptance defects (run 20261214-1711-17ad29b): synthetic inputs with the same shapes as the real artifacts.
import subprocess
HOST_LINE = "the coding agent ran with the host's own permissions, not isolated by Alharazin Security"
NO_CHECK = "No repair-gate or verification check was run"


def accept_docs():
    """Before: audit SQLi (id differs from the fix-check target fingerprint) + IDOR + a triage-rejected scanner duplicate present before and
    after. After: the SQLi is gone. Fix-check target: scanner fingerprint id, other rule, same file/line/CWE. Merged-audit run block
    without run.source_ref (refs live in report_provenance / input_runs)."""
    sqli = fnd("dd4a4bd1d07768f2", file="notesapp/db.py", line=24, rule="sql-fstring-search", msg="Search query built with an f-string.")
    idor = fnd("29d6a7dcc09fa30a", cwe="CWE-639", file="notesapp/app.py", line=52, rule="idor-view-note", msg="Note read without owner check.")
    dup = fnd("4abb9ad8dd419448", cwe="CWE-798", file="notesapp/payments.py", line=3, rule="stripe-access-token", msg="Possible token.",
              verdict="rejected", triage_reason="duplicate of the audit finding", category="secrets")
    run = lambda sha: {"source_ref": None, "report_provenance": {"git_head": sha, "git_dirty": False},
                       "input_runs": [{"source_ref": sha, "scan_root": "."}]}
    before = fdoc([sqli, idor, dup], run=run("b72461d4cc764276d75f0906e479fd0be1ec2582"))
    after = fdoc([copy.deepcopy(idor), copy.deepcopy(dup)], run=run("a1680fc1120326a0b0be6edf4713d01e131cbb3f"))
    for d in (before, after):
        del d["run"]["source_ref"]
    fix = {"mode": "fix-check", "accepted": True, "gate_failures": [], "verdict": VERDICT, "scanner": "Semgrep OSS 1.182.0 ruleset n/a",
           "plan_sha256": "68" * 32, "test_backed": False, "base": "b72461d4cc764276d75f0906e479fd0be1ec2582",
           "tip": "a1680fc1120326a0b0be6edf4713d01e131cbb3f", "branch": "alharazin-security/fix-b72461d4-0403",
           "agent_isolation": "not isolated by Alharazin Security: the host agent ran with the host's own permissions; descendant containment: not observed",
           "sandbox": {"effective": "docker", "scope": {"tests": True, "scanner": False, "agent": False}},
           "targets": [{"rule": "sql-text-built-with-string-formatting", "cwe": "CWE-89", "severity": "HIGH", "file": "notesapp/db.py", "line": 24,
                        "id": "649d0e134e5fef8f"}]}
    return before, after, fix


class AcceptanceDefects(unittest.TestCase):
    def build(self, after=None, before=None, fix=None, **kw):
        b, a, x = accept_docs()
        kw.setdefault("fix_verification", VERIFIED_FIX)      # G3: these tests are about matching, with a verified repair
        return RM.build_model(after or a, baseline_doc=before or b, fix_report=fix or x, report_id=RID, generated_at=GEN, **kw)

    def test_d1_accepted_repair_of_absent_baseline_finding_is_reported(self):
        m = self.build()
        c = m["summary"]["counts"]
        self.assertEqual(c, RM.derive_counts(m["findings"]))
        self.assertEqual(c["by_remediation"]["corrected"], 1)
        f = next(x for x in m["findings"] if x["id"] == "dd4a4bd1d07768f2")
        self.assertEqual((f["remediation"]["status"], f["verification"]["status"], f["drift_state"]),
                         ("corrected", "passed_scoped", "absent_under_scanner"))
        self.assertEqual(m["repair_gates"][0]["matched_finding_ids"], ["dd4a4bd1d07768f2"])
        t = RR.render_texts(m, TEXT_FORMATS)
        for fmt in ("html", "md"):
            self.assertNotIn(NO_CHECK, t[fmt])
            self.assertIn("REPAIR GATE ACCEPTED (scope: ", t[fmt])
            self.assertIn("649d0e134e5fef8f", t[fmt])
        self.assertEqual(json.loads(t["sarif"])["runs"][0]["properties"]["repair_gates"], m["repair_gates"])

    def test_d1_drift_states_agree_with_sdi(self):
        m = self.build()
        sd = m["security_drift"]
        self.assertEqual((sd["new"], sd["absent_under_scanner"]), (0, 1))
        live = [f for f in m["findings"] if f["remediation"]["status"] != "false_positive"]
        self.assertEqual(sum(f["drift_state"] == "new" for f in live), sd["new"])
        self.assertEqual(sum(f["drift_state"] == "persistent" for f in live), sd["persistent"])
        self.assertEqual(sum(f["drift_state"] == "absent_under_scanner" for f in m["findings"]), sd["absent_under_scanner"])
        dup = next(f for f in m["findings"] if f["id"] == "4abb9ad8dd419448")
        self.assertEqual(dup["drift_state"], "persistent")                    # rejected before and after: not "new"
        self.assertTrue(any("rejected by triage" in n for n in sd["comparability_notes"]))

    def test_d1_match_tiers(self):
        b, a, x = accept_docs()
        x.update(accepted=False, verdict="REPAIR GATE REJECTED: 1 gate failure(s); see gate_failures")   # an accepted result never applies
        a["findings"].append(fnd("cur-sqli-1", file="notesapp/db.py", line=26, rule="other-rule"))   # to a listed finding (D-Q1); same file, CWE, line within 3
        m = self.build(after=a, fix=x)
        g = m["repair_gates"][0]
        self.assertEqual((g["match"], g["matched_finding_ids"]), ("location", ["cur-sqli-1"]))
        a2 = accept_docs()[1]
        a2["findings"].append(fnd("cur-sqli-2", file="notesapp/db.py", line=90, rule="other-rule"))  # same file and CWE only
        b2 = accept_docs()[0]
        b2["findings"] = [f for f in b2["findings"] if f["cwe"] != "CWE-89"]
        g2 = self.build(after=a2, before=b2, fix=x)["repair_gates"][0]
        self.assertEqual((g2["match"], g2["matched_finding_ids"]), ("file_cwe", ["cur-sqli-2"]))
        x["targets"][0]["id"] = "29d6a7dcc09fa30a"                                                  # exact id wins
        self.assertEqual(self.build(fix=x)["repair_gates"][0]["match"], "id")

    def test_d1_unmatched_target_is_still_a_verification_entry(self):
        b, a, x = accept_docs()
        x["targets"][0].update(file="notesapp/other.py", cwe="CWE-78", rule="cmd")
        m = self.build(fix=x)
        self.assertEqual(m["summary"]["counts"]["by_remediation"]["corrected"], 0)
        g = m["repair_gates"][0]
        self.assertEqual(g["matched_finding_ids"], [])
        self.assertIn("repair gate result for target 649d0e134e5fef8f in notesapp/other.py", g["statement"].lower())
        self.assertIn("not matched to a listed finding", g["statement"])
        t = RR.render_texts(m, TEXT_FORMATS)
        for fmt in ("html", "md"):
            self.assertNotIn(NO_CHECK, t[fmt])
            self.assertIn("not matched to a listed finding", t[fmt])
        ar = RR.render_texts(self.build(fix=x, lang="ar"), ["html"])["html"]
        self.assertNotIn(RR.H["ar"]["no_verification"], ar)
        nofix = RR.render_texts(RM.build_model(accept_docs()[1], report_id=RID, generated_at=GEN), ["md"])["md"]
        self.assertIn(NO_CHECK, nofix)                                                              # only when nothing was supplied

    def test_d6_isolation_and_h05_limitations(self):
        m = self.build()
        lim = " ".join(m["coverage"]["limitations"])
        self.assertIn(HOST_LINE, lim)
        self.assertIn("Trusted verification (H-05) is restricted", lim)
        s = self.build(isolation_mode="os-sandbox")
        lim = s["coverage"]["limitations"]
        self.assertIn(HOST_LINE, " ".join(lim))
        self.assertTrue(any("RESTRICTED" in x for x in lim))
        for r in RESTRICTIONS:
            self.assertIn(r, lim)

    def test_d6_refs_from_documents(self):
        a = self.build()["assessment"]
        self.assertEqual((a["repository_ref"], a["baseline_ref"]), ("a1680fc11203", "b72461d4cc76"))

    def test_d6_cli_repo_host_platform_project_version(self):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        b, a, x = accept_docs()
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.mkdir(repo)
            g = lambda *args: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"] + list(args),
                                             cwd=repo, env=env, check=True, capture_output=True, text=True).stdout.strip()
            g("init", "-q")
            g("checkout", "-q", "-b", "fix/report-test")
            _io.nofollow_write("x\n", os.path.join(repo, "a.txt"))
            g("add", "a.txt")
            g("commit", "-q", "-m", "c")
            head = g("rev-parse", "--short", "HEAD")
            for doc in (a,):
                doc["run"]["report_provenance"]["git_head"] = g("rev-parse", "HEAD")
            paths = {}
            for name, obj in (("f", a), ("b", b), ("x", x)):
                paths[name] = os.path.join(d, name + ".json")
                _io.jdump(obj, paths[name])
            out = os.path.join(d, "out")
            rc = PdfAndCli._cli(self, ["report", "--findings", paths["f"], "--baseline", paths["b"], "--fix-report", paths["x"], "--out", out,
                                       "--formats", "json,md", "--repo", repo, "--host-platform", "claude-code", "--project-version", "1.2.3",
                                       "--mode", "standard"])   # C10: an unrecorded mode is now shown as "not recorded"
            self.assertEqual(rc, 0)
            m = _io.jload(os.path.join(out, "alharazin-report.json"))
            md = _io.oread(os.path.join(out, "alharazin-report.md"), encoding="utf-8")
        asm = m["assessment"]
        self.assertEqual(asm["repository_ref"], f"fix/report-test@{head}")
        self.assertEqual(asm["baseline_ref"], "b72461d4cc76")
        self.assertEqual((asm["host_platform"], asm["project_version"]), ("claude-code", "1.2.3"))
        self.assertNotIn(d, json.dumps(m) + md)
        self.assertNotIn("not recorded", md)

    def test_d6b_arabic_fixed_labels(self):
        m = self.build(lang="ar", assessment_mode="standard", host_platform="other")
        h = RR.render_texts(m, ["html"])["html"]
        title = re.search(r"<title>([^<]*)</title>", h).group(1)
        self.assertIn(RM.T["ar"]["title"], title)
        self.assertNotIn(RM.T["en"]["title"], h)
        for k in ("s2", "s3", "s7", "s9", "s10"):
            self.assertIn(RR.H["ar"][k], h)
        for eng in ("project test command", ">standard<", ">other<", "absent under scanner", "gate rejected", "Scanners report what their rules know",
                    ": unknown"):
            self.assertNotIn(eng, h)
        f = next(x for x in m["findings"] if x["id"] == "dd4a4bd1d07768f2")
        self.assertEqual(f["title"], "Search query built with an f-string.")                      # audit text kept as provided

    @unittest.skipUnless(browser(), "no headless Chromium-family browser on this machine")
    def test_d6b_arabic_pdf_title_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            res = RR.render_all(self.build(lang="ar"), d, ["pdf"])
            self.assertEqual(res["outputs"][0]["status"], "ok", res)
            data = _io.oread(os.path.join(d, "alharazin-report.pdf"), "rb")
        mt = re.search(rb"/Title\s*<([0-9A-Fa-f]+)>", data)
        self.assertIsNotNone(mt, "Arabic title is stored as a UTF-16 hex string")
        self.assertIn(RM.T["ar"]["title"], bytes.fromhex(mt.group(1).decode()).decode("utf-16"))


# ---------------------------------------------------------------------------------------------------------------------------------
# Live-acceptance report gaps C10-C12 (run 20261214-1755-c8b2789): mode, project name, macOS isolation line, project version.
NO_SANDBOX_EN = "No reviewer ran in the macOS os-sandbox in this assessment; where it is used it is RESTRICTED (not complete isolation)."


class AcceptanceReportGaps(unittest.TestCase):
    def build(self, **kw):
        b, a, x = accept_docs()
        return RM.build_model(a, baseline_doc=b, fix_report=x, report_id=RID, generated_at=GEN, **kw)

    def cli(self, *extra, repo_name="notesapp-checkout", files=None, findings_dir=None):
        """Run `report` on the accept_docs inputs with a real git checkout as --repo; returns (rc, model, markdown, tmpdir)."""
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        b, a, x = accept_docs()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        repo = os.path.join(d, repo_name)
        os.mkdir(repo)
        for name, body in (files or {}).items():
            _io.owrite(body, os.path.join(repo, name), "w", encoding="utf-8")
        g = lambda *args: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"] + list(args),
                                         cwd=repo, env=env, check=True, capture_output=True, text=True).stdout.strip()
        g("init", "-q"); g("add", "-A"); g("commit", "-q", "--allow-empty", "-m", "c")
        fdir = findings_dir(d) if findings_dir else d
        os.makedirs(fdir, exist_ok=True)
        paths = {}
        for name, obj in (("findings", a), ("b", b), ("x", x)):
            paths[name] = os.path.join(fdir, name + ".json")
            _io.jdump(obj, paths[name])
        out = os.path.join(d, "out")
        rc = PdfAndCli._cli(self, ["report", "--findings", paths["findings"], "--baseline", paths["b"], "--fix-report", paths["x"], "--out", out,
                                   "--formats", "json,md", "--repo", repo] + list(extra))
        if rc:
            return rc, None, None, d
        return rc, _io.jload(os.path.join(out, "alharazin-report.json")), _io.oread(os.path.join(out, "alharazin-report.md"), encoding="utf-8"), d

    # (a) assessment mode: never defaulted
    def test_c10_mode_not_defaulted_to_quick(self):
        m = self.build()
        self.assertEqual(m["assessment"]["assessment_mode"], "not_recorded")
        self.assertIn("not recorded", RR.render_texts(m, ["md"])["md"].split("Assessment mode")[1].split("\n")[0])
        self.assertEqual(RM.label("ar", "not_recorded"), "غير مسجَّل")
        self.assertEqual(self.build(coverage_ledger={"profile": "deep", "units": []})["assessment"]["assessment_mode"], "comprehensive")
        b, a, x = accept_docs()
        a["run"]["profile"] = "standard"
        self.assertEqual(RM.build_model(a, report_id=RID, generated_at=GEN)["assessment"]["assessment_mode"], "standard")

    def test_c10_mode_flag_and_ledger_beside_the_findings(self):
        rc, m, md, _ = self.cli("--mode", "standard")
        self.assertEqual(rc, 0)
        self.assertEqual(m["assessment"]["assessment_mode"], "standard")
        def with_ledger(d):
            fd = os.path.join(d, "audit")
            os.makedirs(fd)
            _io.jdump({"schema": "sdi-coverage-ledger/1", "profile": "standard", "units": []}, os.path.join(fd, "coverage-ledger.json"))
            return fd
        rc, m, md, _ = self.cli(findings_dir=with_ledger)
        self.assertEqual((rc, m["assessment"]["assessment_mode"]), (0, "standard"))
        rc, m, md, _ = self.cli()
        self.assertEqual((rc, m["assessment"]["assessment_mode"]), (0, "not_recorded"))

    def test_c10_mode_flag_through_the_real_cli(self):
        """`--mode` must not clobber the subcommand dest (`mode`) of the real alharazin-security parser."""
        import contextlib, io
        from alharazin_security.cli import main
        b, a, x = accept_docs()
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "findings.json")
            _io.jdump(a, fp)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = main(["report", "--findings", fp, "--out", os.path.join(d, "o"), "--formats", "json", "--mode", "standard"])
            self.assertEqual(rc, 0)
            self.assertEqual(_io.jload(os.path.join(d, "o", "alharazin-report.json"))["assessment"]["assessment_mode"], "standard")

    # (b) project name from --repo (basename only)
    def test_c10_project_name_from_repo_basename(self):
        rc, m, md, d = self.cli()
        self.assertEqual(rc, 0)
        self.assertEqual(m["assessment"]["project_name"], "notesapp-checkout")
        self.assertNotIn("Unnamed project", md)
        self.assertNotIn(d, json.dumps(m) + md)
        rc, m, md, _ = self.cli("--project-name", "Given name")
        self.assertEqual(m["assessment"]["project_name"], "Given name")

    # (c) macOS reviewer isolation always stated
    def test_c10_macos_isolation_line_always_present(self):
        lim = self.build()["coverage"]["limitations"]
        self.assertIn(NO_SANDBOX_EN, lim)
        ar = self.build(lang="ar")["coverage"]["limitations"]
        self.assertNotIn(NO_SANDBOX_EN, ar)
        self.assertTrue(any("os-sandbox" in x and "RESTRICTED" in x and "macOS" in x for x in ar))
        s = self.build(isolation_mode="os-sandbox")["coverage"]["limitations"]
        self.assertNotIn(NO_SANDBOX_EN, s)
        self.assertIn(RM.T["en"]["sandbox"], s)
        for r in RESTRICTIONS:
            self.assertIn(r, s)
        md = RR.render_texts(self.build(), ["md"])["md"]
        self.assertIn(NO_SANDBOX_EN, md)

    # (d) project version read as data from the checkout
    def test_c10_project_version_from_manifest(self):
        cases = [({"pyproject.toml": '[build-system]\nrequires = ["x"]\n\n[project]\nname = "n"\nversion = "1.4.2"\n'}, "1.4.2"),
                 ({"pyproject.toml": '[tool.poetry]\nname = "n"\nversion = "0.9.0b1"\n'}, "0.9.0b1"),
                 ({"package.json": json.dumps({"name": "n", "version": "3.2.1"})}, "3.2.1"),
                 ({"setup.cfg": "[metadata]\nname = n\nversion = 2.0.0\n"}, "2.0.0"),
                 ({"setup.cfg": "[metadata]\nversion = attr: pkg.__version__\n"}, None),
                 ({"pyproject.toml": '[project]\nname = "n"\ndynamic = ["version"]\n[tool.x]\nversion = "9.9.9"\n'}, None),
                 ({"package.json": json.dumps({"version": "$(rm -rf /)"})}, None),
                 ({}, None)]
        for files, want in cases:
            with self.subTest(files=list(files)):
                rc, m, md, _ = self.cli(files=files)
                self.assertEqual(rc, 0)
                self.assertEqual(m["assessment"]["project_version"], want)
                if want is None:
                    self.assertIn("not recorded", md.split("Project version")[1].split("\n")[0])
        rc, m, md, _ = self.cli("--project-version", "7.0", files={"package.json": json.dumps({"version": "3.2.1"})})
        self.assertEqual(m["assessment"]["project_version"], "7.0")

    def test_c10_oversized_or_symlinked_manifest_is_not_read(self):
        big = {"package.json": json.dumps({"version": "1.0.0", "pad": "x" * (300 * 1024)})}
        rc, m, md, _ = self.cli(files=big)
        self.assertEqual((rc, m["assessment"]["project_version"]), (0, None))
        with tempfile.TemporaryDirectory() as t:
            tgt = os.path.join(t, "package.json")
            _io.owrite(json.dumps({"version": "5.5.5"}), tgt, "w")
            self.assertIsNone(RM.project_version_from(t + "-missing"))
            self.assertEqual(RM.project_version_from(t), "5.5.5")
            repo = os.path.join(t, "r")
            os.mkdir(repo)
            os.symlink(tgt, os.path.join(repo, "package.json"))
            self.assertIsNone(RM.project_version_from(repo))


# ---------------------------------------------------------------------------------------------------------------------------------
# Live-acceptance residuals (run 20261214-1834-e58d1a3): D13 Arabic localization, coverage ledger beside the findings, SDI method inputs.
def _visible(text, fmt):
    """Rendered text a reader sees outside code spans (HTML: tags, styles and <code> removed; Markdown: `code` removed)."""
    import html as _h
    if fmt == "html":
        text = re.sub(r"<head>.*?</head>", " ", text, flags=re.S)        # tab title and stylesheet
        text = re.sub(r"<code[^>]*>.*?</code>", " ", text, flags=re.S)
        return _h.unescape(re.sub(r"<[^>]+>", " ", text))
    return re.sub(r"<[^>]+>", " ", re.sub(r"`[^`\n]*`", " ", text.replace("\\", "")))


def _en_ui_strings():
    """Every fixed English string the product puts in a report: labels, headings, table headers, status words, sentence templates (literal
    fragments between placeholders), the engine limitation sentences and the os-sandbox restrictions."""
    from alharazin_security.findings import LIMITATION_GAPS
    out = set()
    for table in (RR.H["en"], RM.T["en"]):
        for k, v in table.items():
            if k in ("sarif_note",) or v == (RR.H["ar"] if table is RR.H["en"] else RM.T["ar"]).get(k):
                continue
            out |= {p.strip(" .;:,()") for p in re.split(r"\{[a-z_]*\}", v)}
    out |= {v for k, v in RM.ENUM["en"].items() if v not in RM.ENUM["ar"].get(k, "")}     # "مقيَّد (RESTRICTED)" keeps the status keyword
    out |= set(LIMITATION_GAPS) | set(RESTRICTIONS)
    return sorted(x for x in out if len(x) >= 3 and re.search("[A-Za-z]{3}", x))


ALLOWED_LATIN = {"Alharazin", "Security", "Audit", "Fix", "Verify", "Protect", "SDI", "CWE", "H-05", "macOS", "os-sandbox", "RESTRICTED", "REDACTED",
                 "kind", "Claude", "Code", "PDF", "HTML", "Markdown", "SARIF", "JSON", "IDOR", "S", "w", "m", "CODEX_HOME", "TCP", "DNS", "setsid",
                 "CPU", "CLI", "SQL", "XSS", "CSRF", "SSRF", "XXE", "XML"}       # acronyms inside the Arabic CWE names


class FinalAcceptanceResiduals(unittest.TestCase):
    HOST_TEXT = ("Query built from request data.", "Hard-coded credential in configuration.", "Order note rendered without escaping.",
                 "Non-cryptographic random used for a reset code.", "Unpinned dependency.", "File path built from request data.", "Fixture project")

    def ar_texts(self, iso):
        m = fixture_model(lang="ar", iso=iso, assessment_mode="standard", host_platform="claude-code")
        return m, RR.render_texts(m, ["html", "md"])

    def test_d13_arabic_not_comparable_notes_and_engine_text(self):
        cur, base, fix, ledger = docs()
        base["tools"][0]["version"], base["run"]["scan_root"] = "2.0.0", "app"      # engine incomparability reasons are English data
        cur["findings"][0]["message"] = "عنوان عربي من التدقيق."
        m = RM.build_model(cur, baseline_doc=base, fix_report=fix, coverage_ledger=ledger, lang="ar", report_id=RID, generated_at=GEN)
        self.assertEqual(m["security_drift"]["comparability"], "not_comparable")
        t = RR.render_texts(m, ["html", "md"])
        ui = _en_ui_strings()
        for fmt in ("html", "md"):
            vis = _visible(t[fmt], fmt)
            for host in self.HOST_TEXT:
                vis = vis.replace(host, " ")
            self.assertEqual([s for s in ui if re.search(r"(?<![A-Za-z])" + re.escape(s) + r"(?![A-Za-z])", vis)], [])
            self.assertEqual(sorted({w for w in re.findall(r"[A-Za-z][A-Za-z0-9_.\-]*[A-Za-z0-9]|[A-Za-z]", vis)} - ALLOWED_LATIN), [])

    def test_d13_arabic_report_has_no_english_ui_strings(self):
        ui = _en_ui_strings()
        self.assertIn("Coverage and limitations", ui)
        for iso in ("host", "os-sandbox"):
            m, t = self.ar_texts(iso)
            for fmt in ("html", "md"):
                vis = _visible(t[fmt], fmt)
                for host in self.HOST_TEXT:
                    vis = vis.replace(host, " ")
                with self.subTest(iso=iso, fmt=fmt):
                    left = [s for s in ui if re.search(r"(?<![A-Za-z])" + re.escape(s) + r"(?![A-Za-z])", vis)]
                    self.assertEqual(left, [])
                    latin = sorted({w for w in re.findall(r"[A-Za-z][A-Za-z0-9_.\-]*[A-Za-z0-9]|[A-Za-z]", vis)} - ALLOWED_LATIN)
                    self.assertEqual(latin, [], "English outside code spans in the Arabic report")
            # the gate verdict stays verbatim (in a code span) with an Arabic explanation next to it
            self.assertIn(RR._ltr(VERDICT), t["html"])
            self.assertIn("بوابة الإصلاح", m["findings"][[f["id"] for f in m["findings"]].index("f6path0006")]["verification"]["scope"])

    def test_d13_arabic_category_label_for_english_titles(self):
        m, t = self.ar_texts("host")
        f = next(x for x in m["findings"] if x["id"] == "f1sqli0001")
        self.assertEqual(f["title"], "Query built from request data.")             # audit text kept verbatim
        self.assertTrue(re.search("[؀-ۿ]", f["title_label"]), f["title_label"])
        self.assertIn(E_(f["title_label"]), t["html"])
        cur, base, fix, ledger = docs()
        cur["findings"][0]["message"] = "استعلام SQL مبني من بيانات الطلب."
        m2 = RM.build_model(cur, lang="ar", report_id=RID, generated_at=GEN)
        f2 = next(x for x in m2["findings"] if x["id"] == "f1sqli0001")
        self.assertEqual((f2["title"], f2["title_label"]), ("استعلام SQL مبني من بيانات الطلب.", None))   # an Arabic audit title is used as is
        self.assertIsNone(next(x for x in fixture_model()["findings"] if x["id"] == "f1sqli0001").get("title_label"))

    def test_coverage_not_provided_is_never_zero(self):
        cur, base, fix, ledger = docs()
        for lang, phrase in (("en", RM.T["en"]["no_ledger"]), ("ar", RM.T["ar"]["no_ledger"])):
            m = RM.build_model(cur, baseline_doc=base, lang=lang, report_id=RID, generated_at=GEN)
            cov = m["coverage"]
            self.assertEqual([cov[k] for k in ("units_total", "units_completed", "units_failed", "units_skipped")], [None] * 4)
            t = RR.render_texts(m, TEXT_FORMATS)
            for fmt in ("html", "md"):
                self.assertIn(phrase, t[fmt].replace("\\", ""))
            self.assertNotIn("| 0 | 0 | 0 | 0 |", t["md"])
            self.assertIn("coverage ledger not provided", RM.T["en"]["no_ledger"].lower())
        t = RR.render_texts(fixture_model(), ["md"])["md"]
        self.assertNotIn(RM.T["en"]["no_ledger"], t)
        self.assertIn("| 5 | 3 | 0 | 1 |", t)

    def test_report_discovers_the_ledger_beside_the_findings(self):
        cur, base, fix, ledger = docs()
        with tempfile.TemporaryDirectory() as d:
            _io.jdump(cur, os.path.join(d, "findings.json"))
            _io.jdump(ledger, os.path.join(d, "coverage-ledger.json"))
            argv = ["report", "--findings", os.path.join(d, "findings.json"), "--out", os.path.join(d, "o"), "--formats", "json,md"]
            self.assertEqual(PdfAndCli._cli(self, argv), 0)
            m = _io.jload(os.path.join(d, "o", "alharazin-report.json"))
            self.assertEqual((m["coverage"]["units_total"], m["coverage"]["units_completed"], m["assessment"]["assessment_mode"]), (5, 3, "standard"))
            os.rename(os.path.join(d, "coverage-ledger.json"), os.path.join(d, "real-ledger.json"))
            os.symlink(os.path.join(d, "real-ledger.json"), os.path.join(d, "coverage-ledger.json"))      # a symlink is never followed
            self.assertEqual(PdfAndCli._cli(self, argv), 0)
            m = _io.jload(os.path.join(d, "o", "alharazin-report.json"))
            self.assertIsNone(m["coverage"]["units_total"])
            self.assertIn(RM.T["en"]["no_ledger"], _io.oread(os.path.join(d, "o", "alharazin-report.md"), encoding="utf-8"))

    def test_sdi_method_inputs_from_the_scoring_code(self):
        from alharazin_security.core import Weights
        w = Weights()
        for lang in ("en", "ar"):
            m = fixture_model(lang=lang)
            mi = m["security_drift"]["method_inputs"]
            self.assertEqual(mi["severity_multipliers"], {RM._SEV[k]: v for k, v in w.severity_multipliers.items()})
            for c in ("CWE-89", "CWE-798", "CWE-79", "CWE-22"):
                self.assertEqual(mi["cwe_weights"][c], w.weight_for(c, "MEDIUM"))
            self.assertEqual(mi["unknown_cwe_weight"], w.cwe_weights["_UNKNOWN_"])
            self.assertEqual(mi["components"]["before"]["by_severity"]["high"], 2)          # f1 + f6 (rejected f5 is not counted)
            self.assertEqual(mi["components"]["after"]["by_severity"], {"critical": 1, "high": 1, "medium": 1, "low": 1, "informational": 0})
            self.assertEqual(mi["formula"], RM.T[lang]["sdi_formula"])
            self.assertNotIn("\n", mi["formula"])
            t = RR.render_texts(m, TEXT_FORMATS)
            for fmt in ("html", "md"):
                self.assertIn(RR.H[lang]["sdi_inputs"], t[fmt])
                self.assertIn(mi["formula"], t[fmt].replace("\\", ""))
            self.assertIn("CWE-89", t["md"].split(RR.H[lang]["sdi_inputs"])[1])
            self.assertEqual(json.loads(t["json"])["security_drift"]["method_inputs"], mi)
            self.assertEqual(json.loads(t["sarif"])["runs"][0]["properties"]["security_drift"]["method_inputs"], mi)
        src = _io.oread(os.path.join(ROOT, "alharazin_security", "reportmodel.py"), encoding="utf-8")
        self.assertNotIn("SEVERITY_MULTIPLIERS", src)                                       # read through Weights(), never duplicated


def E_(s):
    import html as _h
    return _h.escape(s)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--write-demo":
        r = RR.render_all(rich_model(demo=True), sys.argv[2], RR.FORMATS if browser() else TEXT_FORMATS)   # 0.6.0: every section filled
        print(json.dumps(r, indent=2))
        sys.exit(0 if r["ok"] else 4)
    unittest.main()


class PdfLeakCheckScope(unittest.TestCase):
    """CI 49333362299 (Linux, Python 3.11): the Arabic PDF was refused because random bytes in an embedded font stream matched a
    credential pattern. The leak check must read the PDF's text parts (dictionaries, metadata, text streams) and skip binary streams,
    while a credential in a text stream is still found."""

    def _pdf(self, body: bytes) -> bytes:
        import zlib
        return b"%PDF-1.4\n1 0 obj\n<< /Length 9 >>\nstream\n" + zlib.compress(body) + b"\nendstream\nendobj\n%%EOF\n"

    def test_binary_stream_noise_is_not_a_credential_but_text_is(self):
        import random
        rk, rn = random.Random(7), random.Random(3)
        key = "AKIA" + "".join(rk.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))   # synthetic, built at run time
        noise = bytes(rn.randrange(256) for _ in range(4096))
        binary = noise[:2000] + key.encode() + noise[2000:]
        self.assertNotIn(key, RR.pdf_streams_text(self._pdf(binary)))
        self.assertIn(key, RR.pdf_streams_text(self._pdf(b"BT /F1 12 Tf (" + key.encode() + b") Tj ET\n")))
        self.assertIn(key, RR.pdf_streams_text(b"%PDF-1.4\n1 0 obj\n<< /URI (" + key.encode() + b") >>\nendobj\n"))


class VerifierKFindings(unittest.TestCase):
    """Independent five-format verification of 0.5.0rc1 (agent K): SARIF run properties carry the executive summary and coverage
    (spec section 5); no doubled period in SARIF messages; chart bar colours >= 3:1 on white (WCAG 1.4.11); numbers isolated LTR in RTL
    tables; the Arabic remediation label avoids the forbidden word for certification."""

    def test_sarif_run_properties_and_messages(self):
        with tempfile.TemporaryDirectory() as d:
            RR.render_all(fixture_model(), d, ["sarif"])
            run = json.load(open(os.path.join(d, "alharazin-report.sarif"), encoding="utf-8"))["runs"][0]
        self.assertIn("executive_summary", run["properties"])
        self.assertIn("units_total", run["properties"]["coverage"])
        self.assertFalse(any(".." in r["message"]["text"] for r in run["results"]))

    def test_bar_colours_and_ltr_numbers_and_arabic_label(self):
        def lum(h):
            c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
            return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
        for k, col in RR._BAR.items():
            self.assertGreaterEqual(1.05 / (lum(col) + 0.05), 3.0, k)
        self.assertIn("direction:ltr", RR.CSS if hasattr(RR, "CSS") else open(RR.__file__, encoding="utf-8").read())
        self.assertNotIn("معتمد", json.dumps(RM.ENUM if hasattr(RM, "ENUM") else {}, ensure_ascii=False))


class PresentationInvariants(unittest.TestCase):
    """Owner review 2026-12-14 23:03 (presentation only): first-page executive figures in every format, severity / confidence /
    remediation status / scoped verification as four distinct labelled concepts, Arabic typography, and the honesty invariants
    (an incomplete assessment never renders as complete; a non-comparable or baseline-less SDI never renders as a delta)."""

    OV_KEYS = ("total_findings", "corrected_scoped", "unresolved", "false_positives", "confirmed_with_evidence", "assessment_completeness",
               "sdi_comparison")

    def not_comparable(self, lang="en"):
        cur, base, fix, ledger = docs()
        base["tools"][0]["version"] = "1.98.0"
        return RM.build_model(cur, baseline_doc=base, fix_report=fix, coverage_ledger=ledger, lang=lang, report_id=RID, generated_at=GEN)

    def test_first_page_executive_overview_in_every_format(self):
        for lang in ("en", "ar"):
            m = fixture_model(lang=lang)
            ov = m["summary"]["overview"]
            c = m["summary"]["counts"]
            self.assertEqual(tuple(ov), self.OV_KEYS)
            self.assertEqual((ov["total_findings"], ov["corrected_scoped"], ov["unresolved"], ov["false_positives"], ov["confirmed_with_evidence"]),
                             (c["total"], c["by_remediation"]["corrected"], c["unresolved"], c["by_remediation"]["false_positive"],
                              c["by_confidence"]["confirmed"]))
            self.assertEqual((ov["total_findings"], ov["corrected_scoped"], ov["unresolved"], ov["false_positives"], ov["confirmed_with_evidence"]),
                             (6, 1, 4, 1, 1))
            self.assertEqual(ov["assessment_completeness"]["status"], "partial")
            self.assertTrue(ov["assessment_completeness"]["reason"])
            self.assertEqual(ov["sdi_comparison"]["status"], "comparable")
            self.assertEqual(ov["sdi_comparison"]["delta"], m["security_drift"]["delta"])
            t = RR.render_texts(m, TEXT_FORMATS)
            L = RR.H[lang]
            page1_html = t["html"].split('<section id="s2"')[0]
            page1_md = t["md"].split("## 2. ")[0]
            for k in ("overview", "ov_total", "ov_corrected", "ov_unresolved", "ov_fp", "ov_confirmed", "ov_completeness", "ov_sdi"):
                self.assertIn(RR.E(L[k]), page1_html, (lang, k))
                self.assertIn(RR._md(L[k]), page1_md, (lang, k))
            self.assertEqual(json.loads(t["json"])["summary"]["overview"], ov)
            self.assertEqual(json.loads(t["sarif"])["runs"][0]["properties"]["executive_overview"], ov)

    def test_confidence_never_reuses_a_severity_word(self):
        for lang in ("en", "ar"):
            sev = {RM.label(lang, s) for s in RM.SEVERITIES}
            conf = {RM.conf_label(lang, c) for c in RM.CONFIDENCES}
            self.assertEqual(sev & conf, set(), lang)
            m = fixture_model(lang=lang)
            hard = [f for f in m["findings"] if f["confidence"] == "informational"]
            self.assertTrue(hard)
            t = RR.render_texts(m, ["html", "md"])
            L = RR.H[lang]
            for f in hard:
                block = t["md"].split("### " + RR._mtitle(f))[1].split("\n\n")[1]
                self.assertIn(f"- **{RR._md(L['confidence'])}:** {RR._md(RM.conf_label(lang, 'informational'))}", block)
                self.assertNotIn(f"**{RR._md(L['confidence'])}:** {RR._md(RM.label(lang, 'informational'))}", t["md"])
        self.assertEqual(RM.CONFIDENCES, ("confirmed", "probable", "needs_validation", "informational"))   # stored JSON values unchanged

    def test_four_distinct_labelled_lines_in_finding_detail(self):
        for lang in ("en", "ar"):
            m = fixture_model(lang=lang)
            L = RR.H[lang]
            labels = [L[k] for k in ("severity", "confidence", "remediation", "verification")]
            self.assertEqual(len(set(labels)), 4)
            t = RR.render_texts(m, ["html", "md"])
            f = next(x for x in m["findings"] if x["verification"]["status"] == "passed_scoped")
            block = t["md"].split("### " + RR._mtitle(f))[1].split("\n\n")[1].split("\n")
            starts = [ln.split(":**")[0] for ln in block]
            for lab in labels:
                self.assertIn("- **" + RR._md(lab), starts, (lang, lab))
            ver = next(ln for ln in block if ln.startswith("- **" + RR._md(L["verification"]) + ":**"))
            self.assertEqual(ver, f"- **{RR._md(L['verification'])}:** {RR._md(RM.label(lang, 'passed_scoped'))}")    # verdict word alone
            scope = next(ln for ln in block if RR._md(L["ver_scope"]) in ln)
            self.assertIn(RR._mdr(f["verification"]["scope"]), scope)                             # full scope text kept, on its own line
            self.assertIn(RR._md(RM.T[lang]["h05"]), t["md"])                                     # H-05 restriction text kept
            art = t["html"].split(f'id="f-{f["id"]}"')[1].split("</article>")[0]
            for lab in labels + [L["ver_scope"]]:
                self.assertIn(f"<dt>{RR.E(lab)}</dt>", art)

    def test_incomplete_assessment_never_renders_complete(self):
        tools = [{"tool": "semgrep", "category": "sast", "status": "ok", "version": "1.99.0"},
                 {"tool": "bandit", "category": "sast", "status": "not_installed", "version": "unknown"}]
        cur, *_ = docs()
        for lang in ("en", "ar"):
            with self.assertRaises(RM.ReportError):      # an override cannot upgrade an incomplete assessment to complete
                RM.build_model(fdoc(cur["findings"], tools=tools), completion="complete", lang=lang, report_id=RID, generated_at=GEN)
            for st in ("partial", "failed", "budget_exhausted", "refused"):
                m = RM.build_model(fdoc(cur["findings"], tools=tools), completion=None if st == "partial" else st, lang=lang,
                                   report_id=RID, generated_at=GEN)
                self.assertEqual(m["assessment"]["completion_status"], st)
                self.assertEqual(m["summary"]["overview"]["assessment_completeness"]["status"], st)
                t = RR.render_texts(m, TEXT_FORMATS)
                L, done = RR.H[lang], RM.label(lang, "complete")
                for fmt in ("html", "md"):
                    first = t[fmt].split('<section id="s2"' if fmt == "html" else "## 2. ")[0]
                    vis = _visible(first, fmt).replace("*", "")
                    self.assertNotRegex(vis, re.escape(L["completion"]) + r"\s*:?\s*" + re.escape(done) + r"(?!\w)")
                    self.assertNotRegex(vis, re.escape(L["ov_completeness"]) + r"\s*\|?\s*" + re.escape(done) + r"(?!\w)")
                    self.assertIn(RM.label(lang, st), vis)
                self.assertNotEqual(json.loads(t["sarif"])["runs"][0]["properties"]["executive_overview"]["assessment_completeness"]["status"], "complete")
            forged = copy.deepcopy(m)                    # a re-rendered model edited to say complete with a scanner that did not run
            forged["assessment"]["completion_status"] = "complete"
            forged["summary"]["overview"] = RM.executive_overview(forged)
            self.assertTrue(RM.validate_model(forged))
            with self.assertRaises(RM.ReportError):
                RR.render_texts(forged, TEXT_FORMATS)

    def test_non_comparable_or_missing_baseline_sdi_is_never_a_delta(self):
        for lang in ("en", "ar"):
            m = self.not_comparable(lang)
            sd = m["security_drift"]
            self.assertEqual(sd["comparability"], "not_comparable")
            self.assertIsNone(sd["delta"])                                   # not a number anywhere, JSON and SARIF included
            raw = round(sd["current"]["value"] - sd["baseline"]["value"], 4)
            ov = m["summary"]["overview"]["sdi_comparison"]
            self.assertEqual((ov["status"], ov["delta"]), ("not_comparable", None))
            self.assertTrue(ov["reason"])
            t = RR.render_texts(m, TEXT_FORMATS)
            for fmt in ("html", "md"):
                self.assertNotIn(RR._nm(raw, lang, True), t[fmt])
                self.assertNotIn(RR._nm(-raw, lang, True), t[fmt])
                self.assertIn(RR._md(RM.T[lang]["ov_not_comparable"].split("{")[0].strip()) if fmt == "md" else
                              RR.E(RM.T[lang]["ov_not_comparable"].split("{")[0].strip()), t[fmt])
            self.assertNotIn(RR.E(RR.H[lang]["sdi_chart"]), t["html"])       # no before/after bars that read as an improvement
            for fmt in ("json", "sarif"):
                self.assertNotIn(f'"delta": {raw}', t[fmt])
            ov_txt = (t["html"].split('<section id="s2"')[0] + t["md"].split("## 2. ")[0]).lower()
            for word in ("improv", "reduced risk", "lower risk", "تحسّن", "انخفاض المخاطر"):
                self.assertNotIn(word, ov_txt)
            forged = copy.deepcopy(m)
            forged["security_drift"]["delta"] = raw
            self.assertTrue(RM.validate_model(forged))
            with self.assertRaises(RM.ReportError):
                RR.render_texts(forged, TEXT_FORMATS)
            cur, *_ = docs()
            nb = RM.build_model(cur, lang=lang, report_id=RID, generated_at=GEN)
            self.assertEqual(nb["summary"]["overview"]["sdi_comparison"]["status"], "no_baseline")
            tn = RR.render_texts(nb, ["html", "md"])
            self.assertIn(RR.E(RM.T[lang]["ov_no_baseline"]), tn["html"].split('<section id="s2"')[0])

    def test_arabic_typography(self):
        for m in (fixture_model(lang="ar"), self.not_comparable("ar")):
            t = RR.render_texts(m, ["html", "md", "json"])
            for fmt in ("html", "md"):
                vis = _visible(t[fmt], fmt)
                self.assertNotRegex(t[fmt], "[٠-٩۰-۹]")                    # one digit system: Latin digits
                self.assertNotIn(";", vis, fmt)                                               # Arabic semicolon
                self.assertNotRegex(vis, "[؀-ۿ][^\\S\\n]*,|,[^\\S\\n]*[؀-ۿ]")   # Arabic comma between Arabic words
                for old in ("محدد النطاق", "الخطورة", "إيجابي كاذب", "غائب تحت الماسح", "منصة التشغيل", "نطاق الاعتماد"):
                    self.assertNotIn(old, vis, (fmt, old))
            self.assertIn("الشدة", t["html"])
            self.assertIn("التحقق المحدود النطاق", t["html"])
            self.assertIn("حالة المعالجة", t["html"])
        md = RR.render_texts(fixture_model(lang="ar"), ["md"])["md"]
        d = fixture_model(lang="ar")["security_drift"]["delta"]
        self.assertIn("⁦" + RR._nm(d, "ar", True) + "⁩", md)           # signed numbers isolated left-to-right in RTL Markdown

    def test_arabic_forbidden_claims_lint(self):
        for claim in ("المشروع آمن.", "التطبيق آمن تماماً", "الشيفرة آمنة الآن", "أصبح المشروع آمناً", "النتيجة مضمونة", "نضمن سلامة المشروع",
                      "المشروع خالٍ من الثغرات", "الشيفرة خالية من الثغرات", "لا توجد ثغرات", "هذه ثغرة حقيقية", "إصدار مُعتمَد",
                      "المشروع متوافق مع المعايير"):
            self.assertTrue(RM.lint_claims(claim), claim)
        for ok in ("هذا ليس حكماً أمنياً على المشروع", "تقرير التقييم الأمني والمعالجة", "بيانات اعتماد مضمَّنة في الشيفرة", "مكوّن بثغرات معروفة",
                   "ولا يعني هذا أن المشروع خالٍ من العيوب.", "ما يتضمنه التقرير", "الثغرات المرشَّحة تحتاج إلى تحقق"):
            self.assertEqual(RM.lint_claims(ok), [], ok)
        for m in (fixture_model(lang="ar"), fixture_model(lang="ar", demo=True), self.not_comparable("ar")):
            t = RR.render_texts(m, TEXT_FORMATS)
            for fmt in TEXT_FORMATS:
                self.assertEqual(RM.lint_claims(t[fmt]), [], fmt)        # the whole Arabic output, not only the lint copy
        m = fixture_model(lang="ar")
        m["summary"]["headline"] = "المشروع آمن تماماً."
        with self.assertRaises(RM.ReportError):
            RR.render_texts(m, ["html"])

    def test_no_coverage_ledger_is_never_complete(self):
        cur, _, _, ledger = docs()
        for lang in ("en", "ar"):
            m = RM.build_model(fdoc(cur["findings"]), lang=lang, report_id=RID, generated_at=GEN)    # every scanner ran, no ledger
            self.assertEqual(m["assessment"]["completion_status"], "partial")
            self.assertEqual(m["summary"]["overview"]["assessment_completeness"]["reason"], RM.T[lang]["no_ledger"])
            with self.assertRaises(RM.ReportError):
                RM.build_model(fdoc(cur["findings"]), completion="complete", lang=lang, report_id=RID, generated_at=GEN)
            forged = copy.deepcopy(m)
            forged["assessment"]["completion_status"] = "complete"
            forged["summary"]["overview"] = RM.executive_overview(forged)
            self.assertTrue(RM.validate_model(forged))
            full = dict(ledger, units=[dict(u, status="covered") for u in ledger["units"]])
            ok = RM.build_model(fdoc(cur["findings"]), coverage_ledger=full, lang=lang, report_id=RID, generated_at=GEN)
            self.assertEqual(ok["assessment"]["completion_status"], "complete")                     # positive control
