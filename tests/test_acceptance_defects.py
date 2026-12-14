"""Engine defects found by the live product acceptance run 20261214-1711-17ad29b (D2, D3, D4). Offline: no registry access."""
import json, os, shutil, stat, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security import _io, auditio as A, provenance as PV
from alharazin_security.playbooks import forbidden_for
from alharazin_security.repair import diff_gates
from alharazin_security.scan import scan

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "fixtures", "product-acceptance", "primary")
SQLI = forbidden_for({"CWE-89"})


def flagged(line):
    return [label for pat, label in SQLI if pat.search(line)]


def git(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def git_repo(path):
    for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "init"]):
        git(path, *a)
    return git(path, "rev-parse", "HEAD")


class D2BoundParameterGate(unittest.TestCase):
    ACCEPTED = [  # bound parameters; a formatted string is only a parameter VALUE
        '    rows = conn.execute("SELECT id, owner, title, body FROM notes WHERE owner = ? AND title LIKE ? ORDER BY id", (owner, f"%{term}%")).fetchall()',
        '    rows = conn.execute("SELECT id FROM notes WHERE owner = ? AND title LIKE ?", [owner, "%" + term + "%"]).fetchall()',
        '    cur.execute("SELECT id FROM notes WHERE title LIKE %s", ("%{}%".format(term),))',
        '    cur.execute("SELECT id FROM notes WHERE title LIKE %(t)s", {"t": f"%{term}%"})',
        "    rows = conn.execute(\"SELECT id FROM notes WHERE owner = ? AND title LIKE '%' || ? || '%' ORDER BY id\", (owner, term)).fetchall()",
        "cur.execute('SELECT ?', (name,))",
        '    rows = conn.cursor().execute("SELECT id FROM notes WHERE title LIKE ?", (f"%{term}%",)).fetchall()',
        '    rows = conn.execute(',
        '        (owner, f"%{term}%"),',
    ]
    REJECTED = [  # query TEXT built from variables, in the call or on a line of its own
        '    rows = conn.execute(f"SELECT id FROM notes WHERE owner = \'{owner}\'").fetchall()',
        '    rows = conn.execute(f"SELECT id FROM notes WHERE owner = ? AND x = {x}", (owner,)).fetchall()',
        '    rows = conn.execute("SELECT id FROM notes WHERE owner = \'%s\'" % owner).fetchall()',
        '    rows = conn.execute("SELECT id FROM notes WHERE owner = \'{}\'".format(owner)).fetchall()',
        '    rows = conn.execute("SELECT id FROM notes WHERE owner = \'" + owner + "\'").fetchall()',
        '    rows = conn.execute("SELECT id FROM notes WHERE owner = ?" + extra, (owner,)).fetchall()',
        "cur.execute('SELECT %s' % safe)",
        "cur.execute(f'SELECT {name}')",
        # assembled in a variable on a prior line
        '    sql = f"SELECT id FROM notes WHERE owner = \'{owner}\'"',
        '    sql = "SELECT id FROM notes WHERE owner = \'%s\'" % owner',
        '    sql = "SELECT id FROM notes WHERE owner = \'{}\'".format(owner)',
        '    sql = "SELECT id FROM notes WHERE owner = \'" + owner + "\'"',
        '    sql += " AND title LIKE \'%" + term + "%\'"',
        '        f"SELECT id FROM notes WHERE owner = \'{owner}\'",',
        # ambiguous: query text not a literal and a formatted string in the call -> stays rejected (fail closed)
        '    rows = conn.execute(sql, (owner, f"%{term}%")).fetchall()',
        '    rows = conn.execute("SELECT 1", (f"{x}",)).fetchall()',   # literal without placeholders
    ]

    def test_bound_parameter_value_is_not_query_text(self):
        for line in self.ACCEPTED:
            self.assertEqual(flagged(line), [], line)

    def test_query_text_built_from_variables_still_rejected(self):
        for line in self.REJECTED:
            self.assertIn("query text still built from variables", flagged(line), line)

    def test_acceptance_patch_passes_diff_gates(self):
        t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, t, True)
        repo = os.path.join(t, "r"); os.makedirs(os.path.join(repo, "notesapp"))
        src = _io.oread(os.path.join(FIXTURE, "notesapp", "db.py"), encoding="utf-8")
        _io.owrite(src, os.path.join(repo, "notesapp", "db.py"), "w")
        head = git_repo(repo)
        old = [ln for ln in src.splitlines() if "def search_notes" in ln]
        self.assertTrue(old)
        bad_line = [ln for ln in src.splitlines() if "conn.execute(f\"SELECT" in ln and "LIKE" in ln][0]
        good = '    rows = conn.execute("SELECT id, owner, title, body FROM notes WHERE owner = ? AND title LIKE ? ORDER BY id", (owner, f"%{term}%")).fetchall()'
        _io.owrite(src.replace(bad_line, good), os.path.join(repo, "notesapp", "db.py"), "w")
        self.assertEqual(diff_gates(repo, head, {"notesapp/db.py"}, [], [], 50, forbidden=SQLI), [])
        # the same gate still rejects the injection moved into a variable on a prior line
        moved = "    sql = f\"SELECT id, owner, title, body FROM notes WHERE owner = '{owner}'\"\n    rows = conn.execute(sql).fetchall()"
        _io.owrite(src.replace(bad_line, moved), os.path.join(repo, "notesapp", "db.py"), "w")
        fails = diff_gates(repo, head, {"notesapp/db.py"}, [], [], 50, forbidden=SQLI)
        self.assertTrue(any("query text still built from variables" in f for f in fails), fails)


FAKE_SEMGREP = r'''#!{py}
import json, os, sys
a = sys.argv[1:]
if a and a[0] == "--version":
    print("1.0.0"); sys.exit(0)
cfgs = [a[i + 1] for i, x in enumerate(a) if x == "--config"]
with open({log!r}, "a") as fh:
    fh.write(json.dumps({{"cwd": os.getcwd(), "configs": cfgs}}) + "\n")
if any(c.startswith("p/") for c in cfgs) and os.environ.get("FAKE_OFFLINE") == "1":
    sys.stderr.write("Failed to download configuration from https://semgrep.dev/c/p/security-audit (network unreachable)\n")
    sys.exit(2)
out = a[a.index("-o") + 1]
local = [c for c in cfgs if not c.startswith("p/")]
rid = "sql-text-built-with-string-formatting" if local else "python.registry.rule"
res = [{{"ruleId": rid, "level": "error", "message": {{"text": "sql"}},
         "locations": [{{"physicalLocation": {{"artifactLocation": {{"uri": "notesapp/db.py"}}, "region": {{"startLine": 24}}}}}}]}}]
doc = {{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "semgrep", "rules": [{{"id": rid, "properties": {{"tags": ["CWE-89: SQL Injection"]}}}}]}}}},
        "invocations": [{{"executionSuccessful": True}}], "results": res}}]}}
open(out, "w").write(json.dumps(doc))
sys.exit(0)
'''


class D3RepoSemgrepConfig(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t, True)
        self.repo = os.path.join(self.t, "repo")
        shutil.copytree(FIXTURE, self.repo, ignore=shutil.ignore_patterns("payments.py"))
        git_repo(self.repo)
        bindir = os.path.join(self.t, "bin"); os.mkdir(bindir)
        self.log = os.path.join(self.t, "calls.jsonl")
        exe = os.path.join(bindir, "semgrep")
        _io.owrite(FAKE_SEMGREP.format(py=sys.executable, log=self.log), exe, "w")
        os.chmod(exe, 0o755)
        self.env = {"PATH": bindir + os.pathsep + os.environ.get("PATH", "")}

    def run_scan(self, offline=False, **kw):
        old = {k: os.environ.get(k) for k in ("PATH", "FAKE_OFFLINE")}
        os.environ["PATH"] = self.env["PATH"]; os.environ["FAKE_OFFLINE"] = "1" if offline else "0"
        try:
            return scan(self.repo, tools=["semgrep"], **kw)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def calls(self):
        return [json.loads(x) for x in _io.oread(self.log, encoding="utf-8").splitlines()] if os.path.exists(self.log) else []

    def test_repo_config_added_to_defaults(self):
        doc = self.run_scan()
        t = doc["tools"][0]
        self.assertEqual(t["status"], "ok", t)
        self.assertEqual(t["configs"], ["p/security-audit", "p/owasp-top-ten", ".semgrep.yml"])
        cfgs = [c["configs"] for c in self.calls()]
        self.assertEqual(cfgs[0], ["p/security-audit", "p/owasp-top-ten"])        # defaults unchanged, own invocation
        self.assertEqual(cfgs[1], [".semgrep.yml"])                              # repo rules: separate invocation, relative name
        self.assertEqual({f["rule_id"] for f in doc["findings"]}, {"python.registry.rule", "sql-text-built-with-string-formatting"})
        self.assertNotIn(self.repo, json.dumps(t["configs"]))

    def test_offline_registry_failure_recorded_and_local_rules_still_run(self):
        doc = self.run_scan(offline=True)
        t = doc["tools"][0]
        self.assertEqual(t["status"], "failed", t)                  # the default rule sets did not run: never shown as ok
        self.assertIn("p/security-audit", t["note"])
        inv = {tuple(i["configs"]): i["status"] for i in t["invocations"]}
        self.assertEqual(inv[("p/security-audit", "p/owasp-top-ten")], "failed")
        self.assertEqual(inv[(".semgrep.yml",)], "ok")
        self.assertEqual([f["rule_id"] for f in doc["findings"]], ["sql-text-built-with-string-formatting"])
        self.assertTrue(any(g["kind"] == "tool_failed" and g.get("tool") == "semgrep" for g in doc["coverage_gaps"]))

    def test_symlinked_repo_config_is_ignored_and_said(self):
        real = os.path.join(self.t, "rules.yml")
        os.replace(os.path.join(self.repo, ".semgrep.yml"), real)
        os.symlink(real, os.path.join(self.repo, ".semgrep.yml"))
        doc = self.run_scan()
        t = doc["tools"][0]
        self.assertEqual(t["configs"], ["p/security-audit", "p/owasp-top-ten"])
        self.assertEqual(len(self.calls()), 1)
        self.assertIn("ignored", t["note"])

    def test_oversized_repo_config_is_ignored(self):
        _io.owrite("#" * (2 << 20), os.path.join(self.repo, ".semgrep.yml"), "w")
        t = self.run_scan()["tools"][0]
        self.assertEqual(t["configs"], ["p/security-audit", "p/owasp-top-ten"])
        self.assertIn("ignored", t["note"])

    def test_explicit_config_is_not_extended(self):
        t = self.run_scan(opts={"semgrep_config": [os.path.join(self.repo, ".semgrep.yml")]})["tools"][0]
        self.assertEqual(t["configs"], [".semgrep.yml"])
        self.assertEqual(len(self.calls()), 1)


class D4StaleScannerInput(unittest.TestCase):
    CAND = {"audit": {"target": ".", "started_at": "2026-12-14T00:00:00Z", "validation_environment": "none", "hunted_cwes": [862]},
            "candidates": [{"file": "notesapp/app.py", "line": 1, "cwe": "CWE-862", "severity": "high", "rule_id": "missing-authz", "title": "No check",
                            "message": "m", "evidence": {"reasoning": "r", "reproduction_evidence": "none yet", "validation_limitations": "code reading only",
                                                         "affected_component": "f()"}, "verifier": {"verdict": "needs_validation", "notes": "n"}}]}

    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t, True)
        self.repo = os.path.join(self.t, "repo")
        shutil.copytree(FIXTURE, self.repo, ignore=shutil.ignore_patterns("payments.py"))
        git_repo(self.repo)
        self.out = os.path.join(self.repo, "sdi-drift-out")
        os.makedirs(self.out)

    def put_scan(self, run):
        doc = {"schema": "sdi-findings/1", "run": run,
               "tools": [{"tool": "semgrep", "category": "sast", "status": "ok", "version": "1", "command": "semgrep", "ruleset_hash": "", "config_hash": "",
                          "rules_total": 1, "finding_count": 1, "duration_s": 0, "note": "", "cwe_coverage": [89]}],
               "findings": [{"id": "semgrepbefore1", "tool": "semgrep", "category": "sast", "rule_id": "sql-text-built-with-string-formatting",
                             "cwe": "CWE-89", "severity": "HIGH", "file": "notesapp/db.py", "line": 24, "message": "sql", "verdict": "needs_validation",
                             "corroborated_by": [], "owasp_top10_2021": [], "owasp_top10_2025": [], "cwe_top25_2025": False, "evidence": {}, "triage_reason": ""}],
               "coverage_gaps": [], "metrics": {}}
        _io.jdump(doc, os.path.join(self.out, "findings.json"), "w")

    def report(self):
        cand = json.loads(json.dumps(self.CAND))
        cand["audit"]["source_ref"] = git(self.repo, "rev-parse", "HEAD")
        A.submit(self.repo, "candidates", json.dumps(cand).encode())
        return A.report(self.repo, provenance=PV.collect(self.repo), stdout_only=True)

    def test_scan_of_another_tree_is_refused(self):
        from alharazin_security.findings import tree_hash
        before = tree_hash(self.repo)
        sha = git(self.repo, "rev-parse", "HEAD")
        # the repair: the tree changes after the scan
        p = os.path.join(self.repo, "notesapp", "db.py")
        _io.owrite(_io.oread(p, encoding="utf-8") + "\n# fixed\n", p, "w")
        git(self.repo, "commit", "-qam", "fix")
        self.put_scan({"target": self.repo, "source_ref": sha, "input_hash": before, "scan_root": "."})
        r = self.report()
        state = dict(r["inputs"])["scanner findings.json (from `alharazin-security scan`)"]
        self.assertIn("STALE", state)
        self.assertIn("NOT MERGED", state)
        self.assertNotIn("sql-text-built-with-string-formatting", r["report_text"])

    def test_scan_of_this_tree_is_merged_and_bound(self):
        from alharazin_security.findings import tree_hash
        self.put_scan({"target": self.repo, "source_ref": git(self.repo, "rev-parse", "HEAD"), "input_hash": tree_hash(self.repo), "scan_root": "."})
        r = self.report()
        state = dict(r["inputs"])["scanner findings.json (from `alharazin-security scan`)"]
        self.assertTrue(state.startswith("present, merged"), state)
        self.assertIn("bound", state)
        self.assertIn("sql-text-built-with-string-formatting", r["report_text"])

    def test_scan_without_binding_is_flagged_unbound(self):
        self.put_scan({"target": self.repo})
        state = dict(self.report()["inputs"])["scanner findings.json (from `alharazin-security scan`)"]
        self.assertIn("present, merged", state)
        self.assertIn("UNBOUND", state)

    def test_scan_commit_binding_mismatch_is_refused(self):
        self.put_scan({"target": self.repo, "source_ref": "0" * 40})
        state = dict(self.report()["inputs"])["scanner findings.json (from `alharazin-security scan`)"]
        self.assertIn("STALE", state)

    def test_candidates_from_another_commit_are_flagged_in_inputs(self):
        self.put_scan({"target": self.repo})
        cand = json.loads(json.dumps(self.CAND)); cand["audit"]["source_ref"] = "1" * 40
        A.submit(self.repo, "candidates", json.dumps(cand).encode())
        r = A.report(self.repo, provenance=PV.collect(self.repo), stdout_only=True)
        self.assertIn("MISMATCH", dict(r["inputs"])["candidates.json"])


# ---------------------------------------------------------------------------------------------------------------------------------
# Live-acceptance run 20261214-1755-c8b2789: D11 (fix-plan refused because of the tool's own in-repo output) and D14 (fix-plan --target
# rejected the audit finding id). Fake scanner and repo from test_fix / test_fix_check.
sys.path.insert(0, os.path.dirname(__file__))
import io  # noqa: E402
from contextlib import redirect_stderr, redirect_stdout  # noqa: E402
import test_fix_check as TFC  # noqa: E402  (module import: importing the class would re-run its tests here)
from alharazin_security.cli import main as cli_main  # noqa: E402


def quiet(argv):
    o, e = io.StringIO(), io.StringIO()
    with redirect_stdout(o), redirect_stderr(e):
        rc = cli_main(argv)
    return rc, o.getvalue(), e.getvalue()


class _PlanFixture(unittest.TestCase):
    setUp = TFC.FixCheck.setUp

    def plan(self, *extra, out=None):
        py = sys.executable
        rc, o, e = quiet(["fix-plan", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                          "--sandbox", "off", "--out", out or self.out, "--json", *extra])
        return rc, (json.loads(o) if rc == 0 else None), e

    def own_output(self):
        """What `audit --out sdi-drift-out/...` leaves in the checkout: untracked files under the tool's own output root."""
        d = os.path.join(self.repo, "sdi-drift-out", "audit")
        os.makedirs(d, exist_ok=True)
        _io.owrite("# report\n", os.path.join(self.repo, "sdi-drift-out", "REPORT.md"), "w")
        _io.owrite("{}\n", os.path.join(d, "coverage-ledger.json"), "w")
        return d


class D11FixPlanOwnOutput(_PlanFixture):
    def test_own_output_root_in_repo_does_not_block_the_plan(self):
        self.own_output()
        for out in (os.path.join(self.repo, "sdi-drift-out", "fix"), self.out):
            with self.subTest(out=out):
                rc, r, e = self.plan(out=out)
                self.assertEqual(rc, 0, e)
                self.assertEqual(r["plan"]["base"], self.base)

    def test_fix_commit_never_commits_the_own_output_root(self):
        self.own_output()
        rc, r, e = self.plan("--create-branch")
        self.assertEqual(rc, 0, e)
        p = os.path.join(self.repo, "app.py")
        _io.owrite(_io.oread(p).replace(*TFC.GOOD), p, "w")
        rc, o, e = quiet(["fix-commit", "--plan", r["path"], "--plan-sha256", r["sha256"]])
        self.assertEqual(rc, 0, e)
        self.assertEqual(TFC.g(self.repo, "show", "--name-only", "--format=", "HEAD").split(), ["app.py"])

    def test_other_untracked_or_modified_files_still_refuse(self):
        self.own_output()
        _io.owrite("x = 1\n", os.path.join(self.repo, "stray.py"), "w")
        rc, r, e = self.plan()
        self.assertEqual(rc, 2); self.assertIn("uncommitted changes", e); self.assertIn("stray.py", e); self.assertNotIn("REPORT.md", e)
        os.remove(os.path.join(self.repo, "stray.py"))
        p = os.path.join(self.repo, "app.py")
        _io.owrite(_io.oread(p) + "\n", p, "w")
        rc, r, e = self.plan()
        self.assertEqual(rc, 2); self.assertIn("app.py", e)

    def test_tracked_or_symlinked_output_root_is_not_excluded(self):
        os.makedirs(os.path.join(self.repo, "sdi-drift-out"))
        _io.owrite("a\n", os.path.join(self.repo, "sdi-drift-out", "kept.txt"), "w")
        TFC.g(self.repo, "add", "-A"); TFC.g(self.repo, "commit", "-qm", "track output")
        _io.owrite("b\n", os.path.join(self.repo, "sdi-drift-out", "kept.txt"), "w")
        rc, r, e = self.plan()
        self.assertEqual(rc, 2); self.assertIn("sdi-drift-out/kept.txt", e)
        TFC.g(self.repo, "rm", "-rqf", "sdi-drift-out"); TFC.g(self.repo, "commit", "-qm", "untrack")
        elsewhere = os.path.join(self.t, "elsewhere")
        os.makedirs(elsewhere)
        _io.owrite("z\n", os.path.join(elsewhere, "z.txt"), "w")
        os.symlink(elsewhere, os.path.join(self.repo, "sdi-drift-out"))
        rc, r, e = self.plan()
        self.assertEqual(rc, 2); self.assertIn("sdi-drift-out", e)

    def test_nested_sdi_drift_out_is_not_excluded(self):
        os.makedirs(os.path.join(self.repo, "pkg", "sdi-drift-out"))
        _io.owrite("x\n", os.path.join(self.repo, "pkg", "sdi-drift-out", "a.txt"), "w")
        rc, r, e = self.plan()
        self.assertEqual(rc, 2); self.assertIn("pkg/sdi-drift-out/a.txt", e)


class D14FixPlanAuditTargetId(_PlanFixture):
    AUDIT_ID = "265376aa8d00540a"

    def audit_doc(self, findings, where=None):
        d = where or self.own_output()
        doc = {"schema": "sdi-findings/1", "run": {}, "tools": [], "coverage_gaps": [], "metrics": {},
               "findings": [dict({"tool": "manual", "category": "manual", "severity": "HIGH", "message": "m", "verdict": "needs_validation",
                                  "evidence": {}}, **f) for f in findings]}
        p = os.path.join(d, "findings.json")
        _io.jdump(doc, p)
        return p

    def test_audit_id_resolves_to_the_scanner_finding_and_is_recorded(self):
        self.audit_doc([{"id": self.AUDIT_ID, "file": "app.py", "line": 16, "cwe": "CWE-798", "rule_id": "hardcoded-password"}])
        rc, r, e = self.plan("--target", self.AUDIT_ID)
        self.assertEqual(rc, 0, e)
        plan = r["plan"]
        self.assertEqual(len(plan["targets"]), 1)
        sid = plan["targets"][0]["id"]
        self.assertNotEqual(sid, self.AUDIT_ID)
        self.assertEqual(plan["target_map"], [{"audit_id": self.AUDIT_ID, "scanner_id": sid, "basis": "location"}])

    def test_explicit_findings_document_outside_the_repo(self):
        d = os.path.join(self.t, "audit-out")
        os.makedirs(d)
        p = self.audit_doc([{"id": self.AUDIT_ID, "file": "app.py", "line": 40, "cwe": "CWE-798", "rule_id": "x"}], where=d)
        rc, r, e = self.plan("--target", self.AUDIT_ID, "--findings", p)
        self.assertEqual(rc, 0, e)
        self.assertEqual(r["plan"]["target_map"][0]["basis"], "file_cwe")

    def test_ambiguous_or_unmatched_audit_id_is_refused_with_candidates(self):
        _io.owrite("PASSWORD = 'a'\nPASSWORD = 'b'\n", os.path.join(self.repo, "two.py"), "w")
        TFC.g(self.repo, "add", "two.py"); TFC.g(self.repo, "commit", "-qm", "two")
        self.audit_doc([{"id": "amb1", "file": "two.py", "line": 1, "cwe": "CWE-798", "rule_id": "r"},
                        {"id": "none1", "file": "other.py", "line": 3, "cwe": "CWE-79", "rule_id": "r"}])
        rc, r, e = self.plan("--target", "amb1")
        self.assertEqual(rc, 2); self.assertIn("ambiguous", e); self.assertIn("amb1", e)
        self.assertEqual(len(__import__("re").findall(r"\b[0-9a-f]{16}\b", e.split("amb1", 1)[1])), 2, e)
        rc, r, e = self.plan("--target", "none1")
        self.assertEqual(rc, 2); self.assertIn("none1", e); self.assertIn("no scanner finding", e)
        rc, r, e = self.plan("--target", "nowhere")
        self.assertEqual(rc, 2); self.assertIn("not present in the baseline scan", e); self.assertIn("scanner finding ids", e)

    def test_scanner_id_target_unchanged(self):
        rc, r, e = self.plan()
        sid = r["plan"]["targets"][0]["id"]
        rc, r, e = self.plan("--target", sid)
        self.assertEqual(rc, 0, e)
        self.assertEqual([t["id"] for t in r["plan"]["targets"]], [sid])
        self.assertEqual(r["plan"].get("target_map", []), [])


# ---------------------------------------------------------------------------------------------------------------------------------
# Live-acceptance run 20261214-1834-e58d1a3, D16: the after-repair audit-report looked only in the before-scan location (correctly refused
# as stale) and the host had to `merge` by hand. Supported flow: scan into sdi-drift-out/after-scan, audit-report --scan <that>/findings.json
# into sdi-drift-out/after; without --scan the out-dir's parent and the out-dir itself are searched for a scan bound to this tree.
SCAN_STATE = "scanner findings.json (from `alharazin-security scan`)"


class D16AfterRepairScanAggregation(D4StaleScannerInput):
    def setUp(self):
        super().setUp()
        from alharazin_security.findings import tree_hash
        self.before_hash, self.before_sha = tree_hash(self.repo), git(self.repo, "rev-parse", "HEAD")
        p = os.path.join(self.repo, "notesapp", "db.py")
        _io.owrite(_io.oread(p, encoding="utf-8") + "\n# fixed\n", p, "w")
        git(self.repo, "commit", "-qam", "fix")
        # the before scan stays where the first audit read it: stale for the repaired tree
        self.put_scan({"target": self.repo, "source_ref": self.before_sha, "input_hash": self.before_hash, "scan_root": "."})

    def put_at(self, rel, run=None, tools=None):
        from alharazin_security.findings import tree_hash
        d = os.path.join(self.repo, rel)
        os.makedirs(d, exist_ok=True)
        self.put_scan(run or {"target": self.repo, "source_ref": git(self.repo, "rev-parse", "HEAD"), "input_hash": tree_hash(self.repo), "scan_root": "."})
        doc = _io.jload(os.path.join(self.out, "findings.json"))
        doc["findings"][0]["rule_id"] = "after-scan-rule"
        if tools:
            doc["tools"][0]["tool"] = tools
        _io.jdump(doc, os.path.join(d, "findings.json"), "w")
        self.put_scan({"target": self.repo, "source_ref": self.before_sha, "input_hash": self.before_hash, "scan_root": "."})
        return os.path.join(d, "findings.json")

    def after_report(self, out_dir, scan=None):
        cand = json.loads(json.dumps(self.CAND))
        cand["audit"]["source_ref"] = git(self.repo, "rev-parse", "HEAD")
        A.submit(self.repo, "candidates", json.dumps(cand).encode(), out_dir)
        return A.report(self.repo, out_dir, provenance=PV.collect(self.repo), stdout_only=True, scan=scan)

    def test_explicit_scan_of_this_tree_is_merged(self):
        p = self.put_at("sdi-drift-out/after-scan")
        r = self.after_report("sdi-drift-out/after", scan=p)
        state = dict(r["inputs"])[SCAN_STATE]
        self.assertTrue(state.startswith("present, merged"), state)
        self.assertIn("--scan", state)
        self.assertIn("after-scan-rule", r["report_text"])

    def test_explicit_stale_scan_is_refused(self):
        with self.assertRaises(A.AuditIOError) as cm:
            self.after_report("sdi-drift-out/after", scan=os.path.join(self.out, "findings.json"))
        self.assertIn("STALE", str(cm.exception))
        self.assertEqual(cm.exception.code, 2)

    def test_explicit_scan_symlink_or_missing_is_refused(self):
        p = self.put_at("sdi-drift-out/after-scan")
        link = os.path.join(self.out, "link.json")
        os.symlink(p, link)
        for bad in (link, p + ".missing"):
            with self.assertRaises(A.AuditIOError):
                self.after_report("sdi-drift-out/after", scan=bad)

    def test_out_dir_parent_and_out_dir_are_searched(self):
        self.put_at("sdi-drift-out/after")
        r = self.after_report("sdi-drift-out/after/audit")
        state = dict(r["inputs"])[SCAN_STATE]
        self.assertTrue(state.startswith("present, merged"), state)
        self.assertIn("after-scan-rule", r["report_text"])
        shutil.rmtree(os.path.join(self.repo, "sdi-drift-out", "after"))
        self.put_at("sdi-drift-out/after2")
        r = self.after_report("sdi-drift-out/after2")
        self.assertTrue(dict(r["inputs"])[SCAN_STATE].startswith("present, merged"))

    def test_only_stale_scans_still_reported_stale_and_audit_output_is_not_a_scan(self):
        r = self.after_report("sdi-drift-out/after/audit")
        self.assertIn("STALE, NOT MERGED", dict(r["inputs"])[SCAN_STATE])
        self.put_at("sdi-drift-out/after/audit", tools="sdi-drift-audit")   # an earlier audit-report output in the out-dir is not scanner output
        r = A.report(self.repo, "sdi-drift-out/after/audit", provenance=PV.collect(self.repo), stdout_only=True)
        self.assertIn("STALE, NOT MERGED", dict(r["inputs"])[SCAN_STATE])
        self.put_at("sdi-drift-out/after", run={"target": self.repo})           # unbound documents are never picked up from the extra places
        r = A.report(self.repo, "sdi-drift-out/after/audit", provenance=PV.collect(self.repo), stdout_only=True)
        self.assertIn("STALE, NOT MERGED", dict(r["inputs"])[SCAN_STATE])

    def test_cli_scan_flag(self):
        p = self.put_at("sdi-drift-out/after-scan")
        cand = json.loads(json.dumps(self.CAND)); cand["audit"]["source_ref"] = git(self.repo, "rev-parse", "HEAD")
        A.submit(self.repo, "candidates", json.dumps(cand).encode(), "sdi-drift-out/after")
        rc, o, e = quiet(["audit-report", "--repo", self.repo, "--out-dir", "sdi-drift-out/after", "--scan", p])
        self.assertEqual(rc, 0, e)
        self.assertIn("present, merged", o)
        self.assertTrue(os.path.isfile(os.path.join(self.repo, "sdi-drift-out", "after", "findings.json")))
        rc, o, e = quiet(["audit-report", "--repo", self.repo, "--out-dir", "sdi-drift-out/after", "--scan", os.path.join(self.out, "findings.json")])
        self.assertEqual(rc, 2)
        self.assertIn("STALE", e)


if __name__ == "__main__":
    unittest.main()
