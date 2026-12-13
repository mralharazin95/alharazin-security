"""alharazin_security.triage: every rule has a positive and a negative case; nothing is ever deleted or confirmed."""
import json, os, shutil, tempfile, unittest

from alharazin_security import triage as TR


def rec(i, tool, rule, cwe, file, line, verdict="needs_validation", msg=""):
    return {"id": i, "tool": tool, "rule_id": rule, "cwe": cwe, "file": file, "line": line, "verdict": verdict, "severity": "LOW", "message": msg,
            "corroborated_by": []}


class Triage(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.repo, True)

    def w(self, name, text):
        p = os.path.join(self.repo, name); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def run_t(self, findings):
        doc = {"findings": findings}
        before = len(findings)
        notes = TR.triage(doc, self.repo)
        self.assertEqual(len(doc["findings"]) + len(doc["raw_signals"]), before)      # nothing deleted
        self.assertFalse(any(f.get("verdict") == "confirmed" for f in doc["findings"] + doc["raw_signals"] if f.get("tool") != "manual"))
        return doc, notes

    def ids(self, xs):
        return sorted(x["id"] for x in xs)

    # T1
    def test_import_only_corroborates_the_sink_in_the_same_file(self):
        self.w("a.py", "import pickle\n\ndef f(d):\n    return pickle.loads(d)\n")
        doc, _ = self.run_t([rec("imp", "bandit", "B403", "CWE-502", "a.py", 1, msg="Consider possible security implications associated with pickle module."),
                             rec("sink", "bandit", "B301", "CWE-502", "a.py", 4)])
        self.assertEqual(self.ids(doc["findings"]), ["sink"]); self.assertEqual(doc["raw_signals"][0]["triage"]["corroborates"], "sink")
        self.assertIn("bandit:B403@1", doc["findings"][0]["corroborated_by"])

    def test_import_only_without_a_sink_is_raw_not_a_finding(self):
        doc, notes = self.run_t([rec("imp", "bandit", "B404", "CWE-78", "b.py", 1, msg="... subprocess module.")])
        self.assertEqual(doc["findings"], []); self.assertEqual(doc["raw_signals"][0]["triage"]["rule"], "T1 import-only"); self.assertTrue(notes)

    # T2 / T3 / T4
    def test_constant_argv_is_raw(self):
        self.w("c.py", "import subprocess\nsubprocess.run(['git', 'status'], check=True)\n")
        doc, _ = self.run_t([rec("x", "bandit", "B603", "CWE-78", "c.py", 2)])
        self.assertEqual(doc["raw_signals"][0]["triage"]["rule"], "T2 const-argv")

    def test_values_after_double_dash_are_raw(self):
        self.w("d.py", "import subprocess\ndef f(p):\n    return subprocess.run(['ls', '--', p])\n")
        doc, _ = self.run_t([rec("x", "bandit", "B603", "CWE-78", "d.py", 3)])
        self.assertEqual(doc["raw_signals"][0]["triage"]["rule"], "T3 dashdash")

    def test_tainted_argv_without_double_dash_stays_and_becomes_argument_injection(self):
        self.w("e.py", "import subprocess\ndef f(host):\n    subprocess.run(['ping', '-c', '1', host])\n")
        doc, _ = self.run_t([rec("x", "bandit", "B603", "CWE-78", "e.py", 3)])
        [f] = doc["findings"]
        self.assertEqual(f["cwe"], "CWE-88"); self.assertEqual(f["evidence"]["triage"]["reclassified_from"], "CWE-78")

    def test_shell_true_is_never_triaged(self):
        self.w("s.py", "import subprocess\ndef f(h):\n    subprocess.run('ping ' + h, shell=True)\n")
        doc, _ = self.run_t([rec("x", "bandit", "B602", "CWE-78", "s.py", 3), rec("y", "bandit", "B603", "CWE-78", "s.py", 3)])
        self.assertEqual(self.ids(doc["findings"]), ["x", "y"])                               # both kept: shell=True is never settled, and two
        self.assertEqual(doc["raw_signals"], [])                                               # rules of one tool are never merged (re-review)

    # T5
    def test_partial_path_is_raw_only_when_nothing_controls_path(self):
        self.w("p.py", "import subprocess\ndef f(h):\n    subprocess.run(['ping', h])\n")
        doc, _ = self.run_t([rec("x", "bandit", "B607", "CWE-78", "p.py", 3)])
        self.assertEqual(doc["raw_signals"][0]["triage"]["rule"], "T5 partial-path")
        self.w("q.py", "import os\nos.environ['PATH'] = '/tmp/x:' + os.environ['PATH']\n")
        doc, _ = self.run_t([rec("x", "bandit", "B607", "CWE-78", "p.py", 3)])
        self.assertEqual(self.ids(doc["findings"]), ["x"])

    def test_partial_path_with_env_argument_is_kept(self):
        self.w("p.py", "import subprocess\ndef f(h, e):\n    subprocess.run(['ping', h], env=e)\n")
        doc, _ = self.run_t([rec("x", "bandit", "B607", "CWE-78", "p.py", 3)])
        self.assertEqual(self.ids(doc["findings"]), ["x"])

    # T6
    def test_scanner_duplicate_of_an_agent_claim_is_merged_into_the_claim(self):
        self.w("e.py", "import subprocess\ndef f(host):\n    subprocess.run(['ping', '-c', '1', host])\n")
        doc, _ = self.run_t([rec("scan", "bandit", "B603", "CWE-78", "e.py", 3), rec("agent", "sdi-drift-audit", "argv", "CWE-88", "e.py", 3)])
        self.assertEqual(self.ids(doc["findings"]), ["agent"]); self.assertEqual(doc["raw_signals"][0]["triage"]["duplicate_of"], "agent")

    def test_different_cwe_or_distant_lines_are_not_duplicates(self):
        doc, _ = self.run_t([rec("a", "semgrep", "r1", "CWE-89", "f.js", 10), rec("b", "semgrep", "r2", "CWE-79", "f.js", 10),
                             rec("c", "semgrep", "r3", "CWE-89", "f.js", 13)])
        self.assertEqual(self.ids(doc["findings"]), ["a", "b", "c"])

    # never touched
    def test_confirmed_rejected_agent_nonpython_and_unparsable_are_left_alone(self):
        self.w("bad.py", "def (:\n")
        fs = [rec("conf", "bandit", "B404", "CWE-78", "a.py", 1, verdict="confirmed"), rec("rej", "bandit", "B404", "CWE-78", "a.py", 1, verdict="rejected"),
              rec("agent", "sdi-drift-audit", "x", "CWE-639", "a.py", 9), rec("js", "bandit", "B603", "CWE-78", "x.js", 1),
              rec("bad", "bandit", "B603", "CWE-78", "bad.py", 1), rec("esc", "bandit", "B603", "CWE-78", "../etc/x.py", 1)]
        doc = {"findings": fs}; TR.triage(doc, self.repo)
        self.assertEqual(self.ids(doc["findings"]), ["agent", "bad", "conf", "esc", "js", "rej"]); self.assertEqual(doc["raw_signals"], [])

    def test_symlink_outside_the_repo_is_not_read(self):
        out = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, out, True)
        with open(os.path.join(out, "o.py"), "w") as f:
            f.write("import subprocess\nsubprocess.run(['true'])\n")
        os.symlink(os.path.join(out, "o.py"), os.path.join(self.repo, "l.py"))
        doc, _ = self.run_t([rec("x", "bandit", "B603", "CWE-78", "l.py", 2)])
        self.assertEqual(self.ids(doc["findings"]), ["x"])

    # ---- regressions from the independent review of v1 (acceptance/hardening/10-qa)
    def test_dependency_findings_are_never_merged(self):
        fs = [rec(f"d{i}", "pip-audit", f"PYSEC-{i}", "CWE-1395", "requirements.txt", 0) for i in range(3)]
        doc, _ = self.run_t(fs)
        self.assertEqual(self.ids(doc["findings"]), ["d0", "d1", "d2"])

    def test_adjacent_distinct_sinks_are_not_merged_and_severity_is_kept(self):
        doc, _ = self.run_t([rec("a", "semgrep", "sqli1", "CWE-89", "f.py", 10), rec("b", "semgrep", "sqli2", "CWE-89", "f.py", 11)])
        self.assertEqual(self.ids(doc["findings"]), ["a", "b"])
        crit = dict(rec("s", "semgrep", "sqli", "CWE-89", "g.py", 10)); crit["severity"] = "CRITICAL"
        doc, _ = self.run_t([rec("ag", "sdi-drift-audit", "x", "CWE-89", "g.py", 10), crit])
        [kept] = doc["findings"]
        self.assertEqual((kept["id"], kept["severity"]), ("ag", "CRITICAL"))

    def test_executable_env_cwd_and_kwargs_keep_the_finding(self):
        self.w("k.py", "import subprocess\ndef f(e, x, kw):\n    subprocess.run(['tool'], executable=x)\n    subprocess.run(['tool'], env=e)\n"
                       "    subprocess.run(['./tool'], cwd=x)\n    subprocess.run(['tool'], **kw)\n")
        doc, _ = self.run_t([rec(f"k{i}", "bandit", "B603", "CWE-78", "k.py", i) for i in (3, 4, 5, 6)])
        self.assertEqual(self.ids(doc["findings"]), ["k3", "k4", "k5", "k6"])

    def test_wrappers_and_interpreters_are_never_settled_or_relabelled(self):
        self.w("w.py", "import subprocess\ndef f(p, c):\n    subprocess.run(['/usr/bin/env', '--', p])\n    subprocess.run(['sh', '-c', '--', c])\n"
                       "    subprocess.run(['bash', '-c', c])\n    subprocess.run(['python3', '-c', c])\n")
        doc, _ = self.run_t([rec(f"w{i}", "bandit", "B603", "CWE-78", "w.py", i) for i in (3, 4, 5, 6)])
        self.assertEqual(self.ids(doc["findings"]), ["w3", "w4", "w5", "w6"])
        self.assertTrue(all(f["cwe"] == "CWE-78" for f in doc["findings"]))

    def test_two_calls_on_one_line_or_a_non_subprocess_run_decide_nothing(self):
        self.w("t.py", "import subprocess, shutil\ndef f(u, monitor):\n"
                       "    return subprocess.check_output(['grep', u, 'f']) if shutil.which('grep') else subprocess.call(['echo', 'no'])\n"
                       "    monitor.run(['health'])\n")
        doc, _ = self.run_t([rec("two", "bandit", "B603", "CWE-78", "t.py", 3), rec("mon", "bandit", "B603", "CWE-78", "t.py", 4)])
        self.assertEqual(self.ids(doc["findings"]), ["mon", "two"])

    def test_multiline_environ_update_counts_as_path_control(self):
        self.w("p.py", "import subprocess\ndef f(h):\n    subprocess.run(['ping', h])\n")
        self.w("cfg.py", "import os\nos.environ.update(\n    {\n        'PATH': '/tmp/x'\n    }\n)\n")
        doc, _ = self.run_t([rec("x", "bandit", "B607", "CWE-78", "p.py", 3)])
        self.assertEqual(self.ids(doc["findings"]), ["x"])

    def test_import_rules_that_are_weaknesses_stay(self):
        doc, _ = self.run_t([rec("c", "bandit", "B413", "CWE-327", "a.py", 1, msg="pyCrypto"), rec("t", "bandit", "B401", "CWE-319", "a.py", 2, msg="telnetlib")])
        self.assertEqual(self.ids(doc["findings"]), ["c", "t"])

    def test_null_evidence_does_not_crash(self):
        f = rec("n", "semgrep", "r", "CWE-79", "a.js", 3); f["evidence"] = None
        doc, _ = self.run_t([f])
        self.assertIsInstance(doc["findings"][0]["evidence"], dict)

    def test_stale_scanner_output_is_not_triaged(self):
        self.w("c.py", "import subprocess\nsubprocess.run(['git', 'status'])\n")
        doc = {"findings": [rec("x", "bandit", "B603", "CWE-78", "c.py", 2)]}
        notes = TR.triage(doc, self.repo, {"run": {"input_hash": "0" * 64}})
        self.assertEqual(self.ids(doc["findings"]), ["x"]); self.assertTrue(any("skipped" in n for n in notes))
        from alharazin_security.findings import tree_hash
        doc = {"findings": [rec("x", "bandit", "B603", "CWE-78", "c.py", 2)]}
        TR.triage(doc, self.repo, {"run": {"input_hash": tree_hash(self.repo)}})
        self.assertEqual(doc["findings"], [])

    def test_reclassified_metadata_is_consistent(self):
        self.w("e.py", "import subprocess\ndef f(host):\n    subprocess.run(['ping', '-c', '1', host])\n")
        f = rec("x", "bandit", "B603", "CWE-78", "e.py", 3); f["cwe_top25_2025"] = True
        doc, _ = self.run_t([f])
        [g] = doc["findings"]
        from alharazin_security.standards import in_cwe_top25
        self.assertEqual(g["cwe_top25_2025"], in_cwe_top25("CWE-88"))
        self.assertTrue(g["evidence"]["cwe_classification"]["basis"].startswith("triage-reclassified"))

    def test_stdin_input_to_a_constant_interpreter_keeps_the_finding(self):
        self.w("i.py", "import subprocess\ndef f(code):\n    subprocess.run(['python3'], input=code)\n")
        doc, _ = self.run_t([rec("x", "bandit", "B603", "CWE-78", "i.py", 3)])
        self.assertEqual(self.ids(doc["findings"]), ["x"])

    def test_constant_partial_path_is_kept_when_the_repository_touches_path(self):
        self.w("c.py", "import subprocess\nsubprocess.run(['git', 'status'])\n"); self.w("env.py", "import os\nos.environ['PATH'] = '/x'\n")
        doc, _ = self.run_t([rec("x", "bandit", "B607", "CWE-78", "c.py", 2)])
        self.assertEqual(self.ids(doc["findings"]), ["x"])

    def test_report_lists_raw_signals(self):
        from alharazin_security.scan import render_report
        doc = {"run": {"target": "t"}, "tools": [], "coverage_gaps": [], "findings": [],
               "metrics": {"by_category": {}, "unique_issues": 0, "total": 0, "corroborated": 0, "rejected": 0, "cwe_top25_2025_hits": 0, "owasp_top10_2021": {}},
               "raw_signals": [dict(rec("r", "bandit", "B404", "CWE-78", "a.py", 1), triage={"rule": "T1 import-only", "reason": "module import"})]}
        self.assertIn("Raw scanner signals not promoted to findings (1)", render_report(doc))


if __name__ == "__main__":
    unittest.main()


class Pipeline(unittest.TestCase):
    def test_stages_tracks_duplicates_and_dependency_applicability(self):
        doc = {"findings": [
            {"id": "a", "tool": "sdi-drift-audit", "rule_id": "r1", "cwe": "CWE-362", "file": "p.java", "line": 37, "verdict": "needs_validation", "severity": "LOW", "corroborated_by": []},
            {"id": "b", "tool": "sdi-drift-audit", "rule_id": "r2", "cwe": "CWE-362", "file": "p.java", "line": 37, "verdict": "needs_validation", "severity": "LOW", "corroborated_by": []},
            {"id": "d", "tool": "osv-scanner", "rule_id": "GHSA-x", "cwe": "CWE-1395", "category": "dependencies", "file": "pom.xml", "line": 0, "verdict": "needs_validation", "severity": "HIGH", "corroborated_by": []},
            {"id": "r", "tool": "semgrep", "rule_id": "md5", "cwe": "CWE-328", "file": "u.go", "line": 11, "verdict": "rejected", "severity": "LOW", "corroborated_by": [],
             "evidence": {"review": {"verifier": {"verdict": "rejected"}}}},
            {"id": "c", "tool": "semgrep", "rule_id": "sqli", "cwe": "CWE-89", "file": "s.py", "line": 3, "verdict": "needs_validation", "severity": "HIGH", "corroborated_by": ["bandit:B608@3"]}]}
        TR.triage(doc, tempfile.mkdtemp())
        f = {x["id"]: x for x in doc["findings"]}
        self.assertEqual(len(f), 5)                                                      # nothing merged or dropped
        self.assertEqual(f["b"]["evidence"]["possible_duplicate_of"], "a")
        self.assertEqual(f["a"]["evidence"]["track"], "business_logic"); self.assertEqual(f["d"]["evidence"]["track"], "dependency")
        self.assertIn("not analysed", f["d"]["evidence"]["applicability"])
        self.assertEqual(f["r"]["evidence"]["pipeline_stage"], "criticized"); self.assertEqual(f["r"]["evidence"]["criticism"], "rejected")
        self.assertEqual(f["c"]["evidence"]["pipeline_stage"], "correlated"); self.assertEqual(f["a"]["evidence"]["pipeline_stage"], "contextual")
