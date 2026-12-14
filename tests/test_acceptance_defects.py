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


if __name__ == "__main__":
    unittest.main()
