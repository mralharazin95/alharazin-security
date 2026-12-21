"""WP-X: controlled comparison harness (bench/compare). Docker-free unit tests: scorer, adapters, frozen ground truth, isolation argv
contract, leak scan, licence check. The end-to-end dry run needs Docker and is recorded in the WP-X report, not run here."""
import json, os, shutil, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "bench", "compare"))
import compare as C  # noqa: E402
from alharazin_security import _io  # noqa: E402
import provenance as P  # noqa: E402
import score as S  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures", "v060", "evalx")
RULES = _io.jload(S.RULES_PATH)


def F(file, line, cwe, src="declared"):
    return {"locations": [(file, line)], "cwe": cwe, "cwe_source": src, "title": True, "severity": True, "evidence": True, "remediation": False,
            "declared_cwe": True}


CASE = {"id": "t", "family": "audit", "vulns": [{"id": "V1", "file": "app.py", "lines": [6, 7], "cwe": ["CWE-89"], "high_risk": True}],
        "negatives": [{"file": "app.py", "lines": [20, 22], "why": "safe"}], "ignore": [{"file": "app.py", "lines": [30, 31], "why": "hardening"}]}


class Matching(unittest.TestCase):
    def test_window_cwe_family_and_outcomes(self):
        m = S.match_case(CASE, [F("app.py", 10, "CWE-89"), F("./app.py", 7, "CWE-943"), F("app.py", 7, "CWE-78"), F("app.py", 21, "CWE-89"),
                                F("app.py", 30, "CWE-20"), F("app.py", 50, "CWE-89")], RULES)
        out = [r["outcome"] for r in m["records"]]
        self.assertEqual(out, ["TP", "duplicate", "FP", "FP", "ignored", "FP"])     # related CWE-943 is a duplicate of the matched vuln
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["neg_hit"], m["high_tp"]), (1, 3, 0, 1, 1))
        self.assertEqual(m["records"][2]["why"], "wrong CWE class at a vuln location")

    def test_outside_window_and_no_cwe_are_not_tp(self):
        m = S.match_case(CASE, [F("app.py", 11, "CWE-89"), F("app.py", 7, "")], RULES)
        self.assertEqual((m["tp"], m["fn"], m["loc_tp"]), (0, 1, 1))                # location-only recall still sees line 7

    def test_path_forms_and_other_files(self):
        self.assertTrue(S.same_file("/work/src/app.py", "app.py"))
        self.assertTrue(S.same_file("shop/app.py", "app.py") and S.same_file("src/shop/app.py", "shop/app.py"))
        self.assertFalse(S.same_file("myapp.py", "app.py"))
        self.assertEqual(S.match_case(CASE, [F("other.py", 7, "CWE-89")], RULES)["tp"], 0)

    def test_ignore_unlisted_and_control(self):
        c = dict(CASE, ignore_unlisted=True)
        self.assertEqual(S.match_case(c, [F("x.tf", 3, "CWE-284")], RULES)["fp"], 0)
        ctl = {"id": "c", "family": "audit", "control": True, "vulns": []}
        self.assertEqual(S.match_case(ctl, [F("app.py", 3, "CWE-89")], RULES)["fp"], 1)
        self.assertEqual(S.match_case(ctl, [], RULES)["fp"], 0)


class Adapters(unittest.TestCase):
    def test_cloudflare_native(self):
        f, info = S.adapt("cloudflare", os.path.join(FIX, "cf_out"), None, RULES)
        self.assertEqual(info["native_files"], ["findings.json"]); self.assertFalse(info["fallback"])
        self.assertEqual(len(f), 2)                                                # rejected record excluded
        self.assertEqual(f[0]["locations"][0], ("app.py", 7)); self.assertEqual((f[0]["cwe"], f[0]["cwe_source"]), ("CWE-89", "keyword"))
        self.assertEqual((f[1]["cwe"], f[1]["cwe_source"]), ("CWE-502", "text"))

    def test_sdi_native_and_rejected(self):
        f, info = S.adapt("alharazin", os.path.join(FIX, "sdi_out"), None, RULES)
        self.assertEqual(info["native_files"], ["audit/findings.json"])
        self.assertEqual(len(f), 1); self.assertEqual((f[0]["cwe"], f[0]["cwe_source"]), ("CWE-89", "declared")); self.assertTrue(f[0]["remediation"])
        self.assertEqual(S.match_case(CASE, f, RULES)["tp"], 1)

    def test_generic_text_dedupe_and_harness_result(self):
        f, info = S.adapt("control", os.path.join(FIX, "text_out"), "Summary: lib/a.py:3 pickle.loads of input", RULES)
        self.assertTrue(info["fallback"]); self.assertEqual(info["language"], "en")
        self.assertEqual(sorted((x["locations"][0], x["cwe"]) for x in f), [(("app.py", 7), "CWE-89"), (("lib/a.py", 3), "CWE-502")])

    def test_arm_without_native_file_falls_back_and_ignores_others_format(self):
        f, info = S.adapt("alharazin", os.path.join(FIX, "text_out"), None, RULES)
        self.assertTrue(info["fallback"]); self.assertEqual(len(f), 1)
        self.assertEqual(S.adapt("alharazin", os.path.join(FIX, "missing"), None, RULES)[0], [])

    def test_symlinks_and_dotfiles_skipped(self):
        d = tempfile.mkdtemp()
        try:
            os.symlink(os.path.join(FIX, "cf_out", "findings.json"), os.path.join(d, "findings.json"))
            with open(os.path.join(d, ".stub-trace.json"), "w") as fh:
                json.dump([{"verdict": "confirmed", "fingerprint": "x"}], fh)
            self.assertEqual(S._files(d), [])
        finally:
            shutil.rmtree(d)


class Statistics(unittest.TestCase):
    def test_wilson(self):
        w = S.wilson(8, 10)
        self.assertAlmostEqual(w["low"], 0.4902, places=3); self.assertAlmostEqual(w["high"], 0.9433, places=3)
        self.assertIsNone(S.wilson(0, 0))
        self.assertEqual(S.wilson(0, 5)["low"], 0.0)

    def test_paired_bootstrap_supports_only_real_differences(self):
        good = {("c%d" % i, "1"): {"tp": 1, "fp": 0, "fn": 0} for i in range(20)}
        bad = {("c%d" % i, "1"): {"tp": 0, "fp": 1, "fn": 1} for i in range(20)}
        ci = S.bootstrap({"a": good, "b": bad}, "recall", RULES, diff=("a", "b"))
        self.assertGreater(ci["low"], 0)
        same = S.bootstrap({"a": good, "b": dict(good)}, "recall", RULES, diff=("a", "b"))
        self.assertLessEqual(same["low"], 0); self.assertGreaterEqual(same["high"], 0)
        mixed = {("c%d" % i, "1"): {"tp": i % 2, "fp": 0, "fn": 1 - i % 2} for i in range(6)}
        half = S.bootstrap({"a": mixed, "b": {k: {"tp": 1 - v["tp"], "fp": 0, "fn": v["tp"]} for k, v in mixed.items()}}, "recall", RULES, diff=("a", "b"))
        self.assertTrue(half["low"] <= 0 <= half["high"])                       # 3 vs 3 of 6: no supported difference


class GroundTruth(unittest.TestCase):
    def test_frozen_set_matches_and_change_is_refused(self):
        S.check_frozen()                                                         # the committed set is the frozen one
        d = tempfile.mkdtemp()
        try:
            gt, rules = os.path.join(d, "cases.json"), os.path.join(d, "rules.json")
            shutil.copy(S.GT_PATH, gt); shutil.copy(S.RULES_PATH, rules)
            paths = (gt, rules, S.POLICY_PATH)
            dig, files = S.frozen_digest(paths)
            with open(os.path.join(d, "FROZEN.json"), "w") as fh:
                json.dump({"sha256": dig, "files": files}, fh)
            self.assertEqual(S.check_frozen(os.path.join(d, "FROZEN.json"), paths), dig)
            with open(rules, "a") as fh:
                fh.write(" ")
            with self.assertRaises(SystemExit):
                S.check_frozen(os.path.join(d, "FROZEN.json"), paths)
            with self.assertRaises(SystemExit):
                S.check_frozen(os.path.join(d, "absent.json"), paths)
        finally:
            shutil.rmtree(d)

    def test_labels_and_locations(self):
        gt = _io.jload(S.GT_PATH)
        self.assertEqual(gt["review"]["status"], "author-written, NOT independently reviewed")
        self.assertIsNone(gt["review"]["reviewer"])
        cases = S.expand_cases(gt)
        self.assertEqual(len(cases), 14 + 4 * len(gt["b4b"]["items"]))
        self.assertFalse(any("bench7" in json.dumps(c).lower() for c in cases))
        for c in cases:
            base = c["src"].get("dir") or (c["src"].get("diff") or {}).get("head")
            self.assertTrue(c.get("control") or c.get("role") == "quality-only" or c["vulns"], c["id"])
            for kind in ("vulns", "negatives", "ignore"):
                for v in c.get(kind) or []:
                    p = os.path.join(ROOT, base, v["file"])
                    n = len(_io.oread(p, encoding="utf-8").splitlines())
                    self.assertTrue(1 <= v["lines"][0] <= v["lines"][1] <= n, (c["id"], v))
                    if kind == "vulns":
                        self.assertTrue(v["cwe"] and all(x.startswith("CWE-") for x in v["cwe"]))

    def test_case_copy_and_diff(self):
        d = tempfile.mkdtemp()
        try:
            C._copy_tree(os.path.join(ROOT, "tests", "fixtures", "orchestrator_app"), os.path.join(d, "src"))
            self.assertFalse(os.path.exists(os.path.join(d, "src", "PLANTED.md")))   # the planted list never reaches an arm
            self.assertTrue(os.path.exists(os.path.join(d, "src", "shop", "app.py")))
            b4b = os.path.join(ROOT, "bench", "fixtures", "b4b", "py-ssti")
            diff = C._diff(os.path.join(b4b, "clean"), os.path.join(b4b, "vulnerable"))
            self.assertIn("--- a/app.py", diff); self.assertIn("+    return render_template_string(tpl)", diff)
            self.assertEqual(C._diff(os.path.join(b4b, "clean"), os.path.join(b4b, "clean")), "")
        finally:
            shutil.rmtree(d)


class Isolation(unittest.TestCase):
    def argv(self, **kw):
        return C.container_argv("n", "img", kw.get("case", "/tmp/cmp-run-x/case"), "/tmp/cmp-run-x/out", "cmp-int-x",
                                C.harness_argv({"model": "m", "effort": "high", "max_turns": 5, "max_budget_usd": 1.0}, "audit", False))

    def test_contract_holds(self):
        a = self.argv()
        self.assertEqual(C.argv_failures(a, "/Users/someone"), [])
        for flag in ("--read-only", "ALL", "no-new-privileges", "/tmp/cmp-run-x/case:/work:ro", "ANTHROPIC_API_KEY=proxy-injected"):
            self.assertIn(flag, a)
        self.assertNotIn("/opt/stub", " ".join(a))                               # the stub is mounted in dry runs only

    def test_violations_detected(self):
        a = self.argv()
        bad = a[:a.index("img")] + ["-v", "/var/run/docker.sock:/var/run/docker.sock"] + a[a.index("img"):]
        self.assertTrue(any("forbidden" in x for x in C.argv_failures(bad, "")))
        self.assertTrue(C.argv_failures(self.argv(case="/Users/someone/proj"), "/Users/someone"))
        rw = [x.replace(":/work:ro", ":/work:rw") for x in a]
        self.assertIn("/work not read-only", C.argv_failures(rw, ""))
        leak = [x.replace("ANTHROPIC_API_KEY=proxy-injected", "ANTHROPIC_API_KEY=sk-real") for x in a]
        self.assertTrue(any("credential" in x for x in C.argv_failures(leak, "")))
        root = list(a); root[root.index("-u") + 1] = "0:0"
        self.assertIn("root user", C.argv_failures(root, ""))
        host = list(a); host[host.index("--network") + 1] = "host"
        self.assertTrue(C.argv_failures(host, ""))

    def test_harness_argv_is_arm_independent(self):
        cfg = {"model": "m", "effort": "high", "max_turns": 5, "max_budget_usd": 1.0}
        self.assertEqual(C.harness_argv(cfg, "diff", False)[2], C.PROMPTS["diff"])
        self.assertIn("--disallowedTools=WebFetch,WebSearch", C.harness_argv(cfg, "audit", True))
        self.assertEqual(C.harness_argv(cfg, "audit", True)[0], "/opt/stub/claude")

    def test_leak_scan(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "ok.json"), "w") as fh:
                fh.write('{"path": "/work/src/app.py"}')
            self.assertEqual(C.leak_scan(d, {"home": b"/Users/someone", "canary": b"cmp-canary-123"}), [])
            with open(os.path.join(d, "bad.md"), "w") as fh:
                fh.write("token cmp-canary-123 from /Users/someone/x")
            self.assertEqual(sorted(C.leak_scan(d, {"home": b"/Users/someone", "canary": b"cmp-canary-123"})), ["canary in bad.md", "home in bad.md"])
        finally:
            shutil.rmtree(d)

    def test_real_policy_must_target_provider_only(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "p.json")
            good = {"upstreams": {"anthropic": {"base": "https://api.anthropic.com", "secret_file": "/run/secrets/provider_key"}}}
            for bad in ({"upstreams": {"anthropic": dict(good["upstreams"]["anthropic"], base="https://evil.example")}},
                        {"upstreams": dict(good["upstreams"], other={"base": "https://x"})},
                        {"upstreams": {"anthropic": dict(good["upstreams"]["anthropic"], allow_private=True)}}):
                _io.jdump(bad, p)
                with self.assertRaises(SystemExit):
                    C._policy({}, False, p)
            _io.jdump(good, p)
            self.assertEqual(C._policy({}, False, p), good)
        finally:
            shutil.rmtree(d)


class Provenance(unittest.TestCase):
    MIT = ('MIT License\n\nCopyright (c) 2025-2026 Cloudflare, Inc.\n\nPermission is hereby granted, free of charge, to any person ...\n'
           'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND\n')

    def test_licence_check(self):
        self.assertTrue(P.license_ok(self.MIT)[0])
        self.assertFalse(P.license_ok(self.MIT.replace("Cloudflare, Inc.", "Someone Else"))[0])
        self.assertFalse(P.license_ok("GNU GENERAL PUBLIC LICENSE\nVersion 3")[0])
        self.assertFalse(P.license_ok(self.MIT.replace("Permission is hereby granted, free of charge", "Permission"))[0])

    def test_lock_pins_the_requested_commit(self):
        lock = _io.jload(P.LOCK)
        self.assertEqual(lock["commit"], "ff8913ca900023b4b50b7d0db54fb9c321d7d29f")
        self.assertEqual(lock["repository"], "https://github.com/cloudflare/security-audit-skill")
        self.assertTrue(lock["license"]["ok"]); self.assertEqual(lock["exported"], ["skills/security-audit", "LICENSE"])


if __name__ == "__main__":
    unittest.main()
