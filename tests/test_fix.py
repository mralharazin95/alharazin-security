import json, os, subprocess, sys, tempfile, textwrap, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security import _io
from alharazin_security.cli import main
from alharazin_security.repair import verify_ledger

SCANNER = textwrap.dedent('''
    import sys, os, json
    src, out = sys.argv[1:3]
    rules = [{"id": "hardcoded", "properties": {"tags": ["CWE-798"]}}, {"id": "sqli", "properties": {"tags": ["CWE-89"]}}]
    res, arts = [], []
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for fn in files:
            if not fn.endswith(".py"): continue
            path = os.path.relpath(os.path.join(root, fn), src); arts.append({"location": {"uri": path}})
            for n, line in enumerate(open(os.path.join(root, fn)).read().splitlines(), 1):
                if "nosec" in line: continue
                for rid, pat in (("hardcoded", "PASSWORD = '"), ("sqli", "'SELECT ' +")):
                    if pat in line:
                        res.append({"ruleId": rid, "level": "error", "message": {"text": "found " + rid},
                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": path},
                                    "region": {"startLine": n, "snippet": {"text": line.strip()}}}}]})
    json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "fake", "version": "1", "rules": rules}},
               "invocations": [{"executionSuccessful": True}], "artifacts": arts, "results": res}]}, open(out, "w"))
''')

APP = "import os\n\n\ndef a():\n    return 1\n\n\ndef b():\n    return 2\n\n\ndef c():\n    return 3\n\n\nPASSWORD = 'hunter2'\n"
TEST = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nassert app.a() == 1 and app.c() == 3\n"

AGENTS = {
 "good": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\"); open(p,'w').write(s)",
 "noop": "pass",
 "nosec": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"'hunter2'\",\"'hunter2'  # nosec\"); open(p,'w').write(s)",
 "delete": "open(sys.argv[1]+'/app.py','w').write('')",
 "tamper": "p=sys.argv[1]+'/tests/check.py'; open(p,'w').write('print(1)\\n')",
 "inject": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"Q = 'SELECT ' + os.environ['X']\"); open(p,'w').write(s)",
 "hide": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PW = 'hunter2'\\nPASSWORD = PW\"); open(p,'w').write(s)",
 "symlink": "os.symlink('/etc/passwd', sys.argv[1]+'/link.py')",
 "chmod": "os.chmod(sys.argv[1]+'/app.py', 0o755)",
 "good_added": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\"); open(p,'w').write(s); open(sys.argv[1]+'/helper.py','w').write('H = 1\\n')",
 "commit": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\"); open(p,'w').write(s); import subprocess; subprocess.run(['git','-c','user.name=x','-c','user.email=x@x','commit','-qam','sneaky'],cwd=sys.argv[1])",
}

class FixTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.repo = os.path.join(self.t, "repo"); os.makedirs(os.path.join(self.repo, "tests"))
        _io.owrite(APP, os.path.join(self.repo, "app.py"), "w")
        _io.owrite(TEST, os.path.join(self.repo, "tests", "check.py"), "w")
        self.scanner = os.path.join(self.t, "scanner.py"); _io.owrite(SCANNER, self.scanner, "w")
        for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "init"]):
            subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        self.out = os.path.join(self.t, "out")

    def agent(self, name):
        p = os.path.join(self.t, f"agent_{name}.py"); _io.owrite("import sys, os\n" + AGENTS[name] + "\n", p, "w"); return p

    def run_fix(self, name, rounds=1, extra=()):
        py = sys.executable
        rc = main(["fix", *extra, "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}",
                   "--test-cmd", f"{py} tests/check.py", "--agent-cmd", f"{py} {self.agent(name)} {{src}}",
                   "--max-rounds", str(rounds), "--sandbox", "off", "--out", self.out])
        return rc, _io.jload(os.path.join(self.out, "fix-report.json"))

    def branch_has_commit(self, res):
        r = subprocess.run(["git", "log", "--oneline", f"main..{res['branch']}"], cwd=self.repo, capture_output=True, text=True)
        return bool(r.stdout.strip())


    # closure review, round 11: a known mismatch never reaches the tests, and nothing is recorded before the committed tree is bound
    def test_mismatch_before_staging_skips_the_tests(self):
        from unittest import mock
        from alharazin_security import repair as RP
        mark = os.path.join(self.t, "TESTS_RAN"); py = sys.executable
        probe = os.path.join(self.t, "probe.py")                                   # marks only a test run on the PATCHED tree (not the baseline)
        _io.owrite(f"if 'environ.get' in open('app.py').read():\n    open({mark!r}, 'w').write('x')\n", probe, "w")
        real = RP.patch_digest; calls = []
        def fake(wt, *a, **k):
            calls.append(1)
            return real(wt, *a, **k) if len(calls) != 2 else "tampered"        # 2nd call = right after staging
        with mock.patch.object(RP, "patch_digest", side_effect=fake):
            main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}",
                  "--test-cmd", f"{py} {probe}", "--agent-cmd", f"{py} {self.agent('good')} {{src}}",
                  "--max-rounds", "1", "--sandbox", "off", "--out", self.out])
        res = _io.jload(os.path.join(self.out, "fix-report.json"))
        self.assertEqual(res["accepted_rounds"], 0)
        self.assertFalse(os.path.exists(mark), "tests ran on a patch already known not to be the graded one")

    def test_tree_mismatch_is_rejected_before_the_ledger_records_anything(self):
        from unittest import mock
        from alharazin_security import repair as RP
        real = RP.git
        def fake(args, cwd, check=True):
            return "0" * 40 + "\n" if args == ["rev-parse", "HEAD^{tree}"] else real(args, cwd, check)
        with mock.patch.object(RP, "git", side_effect=fake):
            rc, res = self.run_fix("good", extra=("--no-clean-verify",))
        self.assertEqual(res["accepted_rounds"], 0, res["rounds"])
        led = [json.loads(l) for l in open(os.path.join(self.out, "ledger.jsonl")) if l.strip()]
        self.assertEqual([e.get("verdict") for e in led if e.get("event") == "round"], ["rejected"])
        self.assertFalse(self.branch_has_commit(res))

    # closure review, round 9: what is committed is what was graded; submodules are refused; nested repositories are rejected
    def test_round_rejected_when_tests_change_the_patch(self):
        py = sys.executable
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}",
                   "--test-cmd", f"{py} -c \"open('app.py','a').write('X = 1\\n')\"", "--agent-cmd", f"{py} {self.agent('good')} {{src}}",
                   "--max-rounds", "1", "--sandbox", "off", "--out", self.out])
        res = _io.jload(os.path.join(self.out, "fix-report.json"))
        self.assertEqual(res["accepted_rounds"], 0, res["rounds"])
        self.assertFalse(self.branch_has_commit(res))

    def test_repository_with_a_submodule_is_refused(self):
        mark = os.path.join(self.t, "RAN"); sub = os.path.join(self.repo, "vendor")
        subprocess.run(["git", "init", "-q", sub], check=True, capture_output=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "s"], cwd=sub, check=True, capture_output=True)
        prog = os.path.join(self.t, "prog.sh"); _io.owrite(f"#!/bin/sh\ntouch {mark}\n", prog, "w"); os.chmod(prog, 0o755)
        subprocess.run(["git", "config", "core.fsmonitor", prog], cwd=sub, check=True)   # the submodule's OWN configuration
        subprocess.run(["git", "add", "vendor"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "add submodule"], cwd=self.repo, check=True, capture_output=True, stdin=subprocess.DEVNULL)
        if os.path.exists(mark):
            os.remove(mark)
        subprocess.run(["git", "status", "--porcelain"], cwd=self.repo, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        self.assertTrue(os.path.exists(mark), "positive control: plain git status runs the submodule's own fsmonitor")
        os.remove(mark)
        py = sys.executable
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                   "--agent-cmd", f"{py} {self.agent('good')} {{src}}", "--max-rounds", "1", "--sandbox", "off", "--out", self.out])
        self.assertNotEqual(rc, 0)
        self.assertFalse(os.path.exists(os.path.join(self.out, "fix-report.json")))      # refused before any round
        self.assertFalse(os.path.exists(mark), "a submodule's own git configuration ran a host program")

    def test_agent_adding_a_nested_repository_is_rejected(self):
        AGENTS["nested"] = ("p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\"); open(p,'w').write(s);"
                            " import subprocess; d=sys.argv[1]+'/vend'; subprocess.run(['git','init','-q',d]); open(d+'/x.py','w').write('X = 1\\n');"
                            " subprocess.run(['git','-c','user.name=x','-c','user.email=x@x','-C',d,'add','-A']);"
                            " subprocess.run(['git','-c','user.name=x','-c','user.email=x@x','-C',d,'commit','-qm','n']);"
                            f" subprocess.run(['git','-C',d,'config','core.fsmonitor',{os.path.join(self.t, 'nprog.sh')!r}])")
        mark = os.path.join(self.t, "NESTED_RAN"); _io.owrite(f"#!/bin/sh\ntouch {mark}\n", os.path.join(self.t, "nprog.sh"), "w")
        os.chmod(os.path.join(self.t, "nprog.sh"), 0o755)
        rc, res = self.run_fix("nested", extra=("--allow", "vend*"))
        self.assertEqual(res["accepted_rounds"], 0, res["rounds"])
        self.assertIn("nested git repository", " ".join(res["rounds"][0]["gate_failures"]))
        self.assertFalse(os.path.exists(mark), "the nested repository's own git configuration ran a host program")

    def test_good_fix_accepted(self):
        rc, res = self.run_fix("good")
        self.assertEqual(rc, 0, res)
        self.assertEqual(res["remaining_targets"], 0); self.assertEqual(res["accepted_rounds"], 1)
        self.assertTrue(self.branch_has_commit(res)); self.assertTrue(res["ledger_verified"])
        self.assertLess(res["score_after"], res["score_before"])
        self.assertIn("os.environ", subprocess.run(["git", "show", f"{res['branch']}:app.py"], cwd=self.repo, capture_output=True, text=True).stdout)
        # the user's own tree is untouched and still clean
        self.assertIn("hunter2", _io.oread(os.path.join(self.repo, "app.py")))
        self.assertEqual(subprocess.run(["git", "status", "--porcelain"], cwd=self.repo, capture_output=True, text=True).stdout.replace("sdi-drift-out/", "").strip(), "")
        self.assertTrue(os.path.exists(os.path.join(self.out, "report.html")))

    def assert_rejected(self, name, needle):
        rc, res = self.run_fix(name)
        self.assertEqual(rc, 1, res); self.assertEqual(res["accepted_rounds"], 0)
        self.assertFalse(self.branch_has_commit(res))
        self.assertIn(needle, " ".join(res["rounds"][0]["gate_failures"]), res["rounds"][0])
        self.assertTrue(res["verdict"].startswith("NOT FIXED"))
        return res

    def test_fix_round_digest_binds_added_files(self):
        # MR2 (Codex R2): `fix` rounds recorded digest v1, so an accepted commit rewritten with other added-file content still verified
        from alharazin_security.repairverify import verify
        rc, res = self.run_fix("good_added", extra=("--allow", "helper.py"))
        self.assertEqual(rc, 0, res)
        rep = os.path.join(self.out, "fix-report.json")
        self.assertTrue(verify(self.repo, rep)["ok"], verify(self.repo, rep))
        g = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True, text=True)
        g("checkout", "-q", res["branch"]); _io.owrite("H = 2  # swapped after acceptance\n", os.path.join(self.repo, "helper.py"), "w")
        g("add", "helper.py"); g("commit", "-q", "--amend", "--no-edit"); g("checkout", "-q", "main")
        self.assertFalse(verify(self.repo, rep)["ok"])

    def test_noop_rejected(self): self.assert_rejected("noop", "still present")
    def test_suppression_rejected(self): self.assert_rejected("nosec", "suppression marker")
    def test_deletion_rejected(self): self.assert_rejected("delete", "suspicious deletion")
    def test_test_tampering_rejected(self): self.assert_rejected("tamper", "protected file")
    def test_new_finding_rejected(self):
        res = self.assert_rejected("inject", "new finding")
        self.assertGreater(res["repair_induced_drift"], 0)
    def test_symlink_rejected(self): self.assert_rejected("symlink", "symlink")
    def test_mode_change_rejected(self): self.assert_rejected("chmod", "mode change")
    def test_agent_commit_rejected(self): self.assert_rejected("commit", "git history")

    def test_ledger_tamper_detected(self):
        self.run_fix("good")
        p = os.path.join(self.out, "ledger.jsonl"); txt = _io.oread(p)
        self.assertTrue(verify_ledger(p))
        _io.owrite(txt.replace('"accepted"', '"rejected"'), p, "w")
        self.assertFalse(verify_ledger(p))

    def test_dirty_tree_refused(self):
        _io.owrite("# edit\n", os.path.join(self.repo, "app.py"), "a")
        self.assertEqual(main(["fix", "--repo", self.repo, "--scan-cmd", "x", "--test-cmd", "x", "--agent-cmd", "x", "--out", self.out]), 2)

    def test_red_baseline_refused(self):
        _io.owrite("assert False\n", os.path.join(self.repo, "tests", "check.py"), "w")
        subprocess.run(["git", "commit", "-qam", "red"], cwd=self.repo, check=True, capture_output=True)
        self.assertEqual(self.run_fix_rc("good"), 2)

    def run_fix_rc(self, name):
        py = sys.executable
        return main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                     "--agent-cmd", f"{py} {self.agent(name)} {{src}}", "--sandbox", "off", "--out", self.out])

    SEC = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nif app.PASSWORD == 'hunter2':\n    print('SDI-EVIDENCE-OUTCOME {\"fingerprint\": \"t1\", \"outcome\": \"boundary_violated\"}')\n    sys.exit(1)\n"

    def run_sec(self, name, extra=None, body=None):
        py = sys.executable
        _io.owrite(self.SEC, os.path.join(self.repo, "tests", "sec.py"), "w")
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "sec test"], cwd=self.repo, check=True, capture_output=True)
        pb = os.path.join(self.t, "pr.md")
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                   "--agent-cmd", f"{py} {self.agent(name)} {{src}}", "--max-rounds", "1", "--sandbox", "off", "--out", self.out,
                   "--security-test-cmd", extra or f"{py} tests/sec.py", "--pr-body", pb])
        rp = os.path.join(self.out, "fix-report.json")
        return rc, (_io.jload(rp) if os.path.exists(rp) else {}), pb

    def test_security_test_backs_good_fix_and_pr_body(self):
        rc, res, pb = self.run_sec("good")
        self.assertEqual(rc, 0, res); self.assertTrue(res["test_backed"])
        txt = _io.oread(pb)
        self.assertIn("mutation-checked", txt); self.assertIn("Reviewer checklist", txt); self.assertIn("CWE-798", txt)
        self.assertIn("does not prove", txt); self.assertNotIn("hunter2", txt)

    def test_security_test_rejects_hidden_secret_that_fools_scanner(self):
        rc, res, pb = self.run_sec("hide")
        self.assertEqual(rc, 1, res); self.assertEqual(res["accepted_rounds"], 0)
        self.assertIn("security test still fails", " ".join(res["rounds"][0]["gate_failures"]))
        self.assertIn("NOT FIXED", _io.oread(pb))

    def test_security_test_must_fail_on_baseline(self):
        rc, res, pb = self.run_sec("good", extra=f"{sys.executable} -c pass")
        self.assertEqual(rc, 2)

    def test_pr_body_without_security_test_says_scanner_only(self):
        py = sys.executable; pb = os.path.join(self.t, "pr.md")
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                   "--agent-cmd", f"{py} {self.agent('good')} {{src}}", "--max-rounds", "1", "--sandbox", "off", "--out", self.out, "--pr-body", pb])
        self.assertEqual(rc, 0); self.assertIn("scanner-only", _io.oread(pb))

    def test_round_with_a_force_added_ignored_file_fails_verification(self):
        # MR3 (Codex R3, high): verify-repair checked ignored additions only for fix-check, not for fix rounds
        from alharazin_security.repairverify import verify
        _io.owrite("*.log\n", os.path.join(self.repo, ".gitignore"), "w")
        subprocess.run(["git", "add", ".gitignore"], cwd=self.repo, check=True); subprocess.run(["git", "commit", "-qm", "ignore"], cwd=self.repo, check=True)
        rc, res = self.run_fix("good")
        self.assertEqual(rc, 0, res)
        rep = os.path.join(self.out, "fix-report.json")
        g = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True, text=True)
        g("checkout", "-q", res["branch"]); _io.owrite("x\n", os.path.join(self.repo, "hidden.log"), "w")
        g("add", "-f", "hidden.log"); g("commit", "-q", "--amend", "--no-edit"); g("checkout", "-q", "main")
        chk = {c["check"]: c["ok"] for c in verify(self.repo, rep)["checks"]}
        self.assertFalse(chk["round 1 adds no file hidden by an ignore rule"])
        # MR4 (Codex R4): judged in the round's own tree, not the verifier's checkout (main drops the rule afterwards)
        _io.owrite("\n", os.path.join(self.repo, ".gitignore"), "w"); g("commit", "-qam", "drop rule")
        chk = {c["check"]: c["ok"] for c in verify(self.repo, rep)["checks"]}
        self.assertFalse(chk["round 1 adds no file hidden by an ignore rule"])

    def test_fix_report_branch_is_bound_to_the_ledger(self):
        # MR4 (Codex R4, high): replacing the report's branch with its original commit SHA let a moved branch verify
        from alharazin_security.repairverify import verify
        rc, res = self.run_fix("good")
        self.assertEqual(rc, 0, res)
        rep = os.path.join(self.out, "fix-report.json"); d = _io.jload(rep)
        sha = subprocess.run(["git", "rev-parse", res["branch"]], cwd=self.repo, capture_output=True, text=True).stdout.strip()
        d["branch"] = sha; _io.jdump(d, rep, "w")
        self.assertFalse(verify(self.repo, rep)["ok"])

    def test_round_commit_rebased_onto_an_earlier_ancestor_fails(self):
        # MR5 (Codex R5, high): same tree and digest, but the commit's parent is not the recorded base
        from alharazin_security.repairverify import verify
        _io.owrite("# second\n", os.path.join(self.repo, "NOTES.md"), "w")
        g = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True, text=True).stdout.strip()
        g("add", "NOTES.md"); g("commit", "-qm", "second")
        rc, res = self.run_fix("good")
        self.assertEqual(rc, 0, res)
        rep = os.path.join(self.out, "fix-report.json")
        c = g("rev-parse", res["branch"]); tree = g("rev-parse", c + "^{tree}")
        moved = g("commit-tree", tree, "-p", res["base"] + "^", "-m", "rewritten")
        g("update-ref", "refs/heads/" + res["branch"], moved)
        chk = {k["check"]: k["ok"] for k in verify(self.repo, rep)["checks"]}
        self.assertFalse(chk["round 1 commit sits directly on the previous one"])


if __name__ == "__main__":
    unittest.main()
