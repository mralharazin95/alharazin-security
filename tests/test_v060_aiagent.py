"""WP-L (matrix row 37, AI / agent security): surfaces, review units and deterministic candidates for AI applications, positive and negative.
Fixtures are synthetic, project-owned and never executed (tests/fixtures/v060/aiagent)."""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from alharazin_security import aisec as AI, audit as A, passes as P, routing as RT, unitreview as UR

FIX = os.path.join(ROOT, "tests", "fixtures", "v060", "aiagent")


def _files(root):
    return sorted(os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/") for dp, _, fs in os.walk(root) for f in fs)


def _run(name):
    r = os.path.join(FIX, name)
    return AI.analyze(r, _files(r))


def _rules(a, kind=None):
    return sorted((c["rule_id"], c["file"], c["line"]) for c in a["candidates"] if kind is None or c["kind"] == kind)


class Python(unittest.TestCase):
    def test_positive_candidates_with_source_to_sink_evidence(self):
        a = _run("py_vuln")
        self.assertEqual(_rules(a, "vulnerability"), [
            ("ai-dynamic-dispatch", "app/agent.py", 32), ("ai-output-code", "app/agent.py", 25), ("ai-output-command", "app/agent.py", 22),
            ("ai-output-command", "app/tools.py", 11), ("ai-output-fetch", "app/tools.py", 17), ("ai-output-html", "app/rag.py", 12),
            ("ai-output-sql", "app/agent.py", 24), ("ai-secret-in-prompt", "app/agent.py", 19)])
        self.assertEqual(_rules(a, "hardening"), [("ai-no-output-cap", "app/agent.py", 20), ("ai-unbounded-loop", "app/agent.py", 29)])
        cmd = next(c for c in a["candidates"] if c["rule_id"] == "ai-output-command" and c["file"] == "app/tools.py")
        self.assertEqual(cmd["source"]["kind"], "tool-argument")
        self.assertEqual(cmd["evidence"], "tool-argument at app/tools.py:9 -> command at app/tools.py:11")
        sql = next(c for c in a["candidates"] if c["rule_id"] == "ai-output-sql")
        self.assertEqual((sql["source"]["kind"], sql["source"]["line"], sql["cwe"]), ("model-output", 20, "CWE-89"))
        self.assertIn("LLM05", sql["owasp_llm"])
        for c in a["candidates"]:
            self.assertEqual(c["verdict"], "needs_validation")
            self.assertIs(c["confirmed"], False)
            self.assertTrue(c["title_ar"])
        pay = next(t for t in a["tools"] if t["name"] == "send_payment")
        self.assertEqual((pay["credential_params"], pay["confirmation_or_allowlist"]), (["api_key"], False))
        self.assertIn("side-effect", [e["class"] for e in pay["side_effects"]])
        rag = [p for p in a["prompt_sites"] if p["file"] == "app/rag.py"]
        self.assertTrue(all(p["untrusted_sources"] == ["retrieved-document"] for p in rag))

    def test_negative_controls_give_no_candidate(self):
        a = _run("py_safe")
        self.assertEqual(_rules(a), [])                    # allow-list, confirmation, schema parse, bound SQL, escape, bounded loop, output cap
        states = sorted((f["sink"], f["state"].split(" at ")[0]) for f in a["output_flows"])
        self.assertEqual(states, [("argument", "allow-list check seen"), ("path", "confirmation-like call")])
        kinds = {s["kind"] for s in a["surfaces"]}
        self.assertLessEqual({"mcp-server", "output-schema-parse", "tool-definition", "agent-loop"}, kinds)
        self.assertTrue(all(t["confirmation_or_allowlist"] for t in a["tools"]))


class TypeScript(unittest.TestCase):
    def test_positive(self):
        a = _run("ts_vuln")
        self.assertEqual(_rules(a, "vulnerability"), [
            ("ai-dynamic-dispatch", "src/agent.ts", 33), ("ai-output-code", "src/agent.ts", 17), ("ai-output-command", "src/agent.ts", 24),
            ("ai-output-html", "src/agent.ts", 15), ("ai-output-sql", "src/agent.ts", 16), ("ai-secret-in-prompt", "src/agent.ts", 12)])
        self.assertEqual(_rules(a, "hardening"), [("ai-no-output-cap", "src/agent.ts", 10), ("ai-unbounded-loop", "src/agent.ts", 29)])
        self.assertTrue(all(c["basis"] == "lexical" for c in a["candidates"]))
        self.assertNotIn("OPENAI_API_KEY", json.dumps(a["candidates"]))   # a client constructor key is not prompt text

    def test_negative(self):
        a = _run("ts_safe")
        self.assertEqual(_rules(a), [])
        self.assertEqual(sorted(f["state"] for f in a["output_flows"]), ["confirmation or allow-list in the tool body",
                                                                         "confirmation or allow-list in the tool body",
                                                                         "sanitiser or encoder on the sink line"])
        self.assertEqual([p["untrusted_sources"] for p in a["prompt_sites"]], [[]])   # the assigned variable is not its own source


class SafetyAndLimits(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_secret_value_is_never_reported(self):
        fake = "ghp_" + "Q7" * 18                                         # synthetic, built at run time
        self.w("a.py", "from openai import OpenAI\nc = OpenAI()\nprompt = f\"token " + fake + " {q}\"\n")
        a = AI.analyze(self.d, ["a.py"])
        self.assertEqual([c["rule_id"] for c in a["candidates"]], ["ai-secret-in-prompt"])
        self.assertNotIn(fake, json.dumps(a))
        self.assertNotIn(fake[:12], json.dumps(a))

    def test_target_code_is_never_executed_and_links_oversize_are_skipped(self):
        marker = os.path.join(self.d, "executed")
        self.w("app.py", f"from openai import OpenAI\nopen({marker!r}, 'w').write('x')\nraise SystemExit(3)\n")
        self.w("big.py", "from openai import OpenAI\n" + "x = 1\n" * (AI.MAX_BYTES // 6 + 10))
        os.symlink(os.path.join(FIX, "py_vuln", "app", "agent.py"), os.path.join(self.d, "link.py"))
        a = AI.analyze(self.d, ["app.py", "big.py", "link.py"])
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(a["candidates"], [])
        self.assertTrue(any("big.py" in x and "not examined" in x for x in a["limitations"]))
        self.assertNotIn("link.py", a["sdks"])                          # O_NOFOLLOW: a symlink is never read

    def test_non_ai_code_is_left_alone(self):
        self.w("web.py", "import subprocess\nfrom flask import request\ndef f():\n    subprocess.run(request.args['c'], shell=True)\n")
        self.w("ui.ts", "const x = req.body.html;\ndocument.body.innerHTML = x;\n")
        a = AI.analyze(self.d, ["web.py", "ui.ts"])
        self.assertEqual((a["candidates"], a["surfaces"], AI.review_units(a)), ([], [], []))
        self.assertEqual(P.ai_security({"ai_analysis": a}), [])


class Integration(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def copy(self, name):
        r = os.path.join(self.d, name)
        shutil.copytree(os.path.join(FIX, name), r)
        return r

    def test_recon_signals_routing_and_units(self):
        repo = self.copy("py_vuln")
        arch = A.recon(repo)
        self.assertEqual(arch["ai_analysis"]["counts"]["candidates"], 8)
        self.assertLessEqual({"llm-calls", "tool-calls"}, set(arch["signals"]))
        plan = RT.plan(arch, A.select_playbooks(arch), {p["id"]: p for p in A.load_playbooks()})
        hunters = {h["id"]: h for h in plan["hunters"]}
        self.assertEqual(hunters["llm-app"]["basis"], "flow/logic evidence")
        self.assertIn("excessive-agency", hunters["agent-tools"]["attack_classes"])
        units = P.ai_security(arch)
        by = {u["attack_class"]: u for u in units}
        self.assertEqual(sorted(by), ["ai-output-handling", "ai-prompt-injection", "ai-rag-retrieval", "ai-sensitive-data", "ai-tool-authorization"])
        self.assertIn("app/tools.py", by["ai-prompt-injection"]["files"])   # untrusted sources paired with the capabilities they could reach
        for u in units:
            self.assertRegex(u["id"], UR.UNIT_ID)
            self.assertEqual(u["pass"], "unit")
            self.assertLessEqual(len(u["pass_context"]["guidance"]), AI.GUIDANCE_CAP)
        self.assertEqual(len(by["ai-tool-authorization"]["lead_refs"]), 4)

    def test_planner_gives_ai_units_with_ai_question_guidance_and_summary(self):
        repo = self.copy("py_vuln")
        st = UR.plan(repo, os.path.join(self.d, "out"))
        ai = [u for u in st["units"] if str(u["attack_class"]).startswith("ai-")]
        self.assertEqual(len(ai), 5)
        for u in ai:
            pk = st["packets"][u["id"]]
            self.assertEqual(pk["question"], P.QUESTIONS["aisec"])
            self.assertTrue(pk["attack_class_guidance"])
            self.assertTrue(pk["attack_class_guidance_basis"]["mapped"])
        summ = st["inventory"]["ai_security"]
        self.assertEqual((summ["counts"]["candidates"], summ["counts"]["hardening"]), (8, 2))
        self.assertTrue(all(c["verdict"] == "needs_validation" for c in summ["candidates"]))
        self.assertEqual(st["inventory"]["analysis_integration"]["ai_units_added"], 5)
        first = [u for u in st["units"] if u.get("pass") == "unit" and u["id"] in st["packets"] and u["state"] != "context_incomplete"]
        self.assertTrue(set(u["id"] for u in ai) <= set(u["id"] for u in first))
        self.assertEqual(st["estimate"]["stages"]["reviewers"]["expected"], len(first))   # AI units are counted by the estimator and budget

    def test_focus_class_selects_ai_units_only(self):
        repo = self.copy("py_vuln")
        st = UR.plan(repo, os.path.join(self.d, "out"), "focused", focus_classes=["ai-tool-authorization"])
        sel = [u for u in st["units"] if u["state"] != "not_selected"]
        self.assertEqual([u["attack_class"] for u in sel], ["ai-tool-authorization"])

    def test_safe_app_plans_review_units_but_no_candidates(self):
        repo = self.copy("py_safe")
        st = UR.plan(repo, os.path.join(self.d, "out"))
        self.assertEqual(st["inventory"]["ai_security"]["candidates"], [])
        self.assertEqual(sorted(u["attack_class"] for u in st["units"] if str(u["attack_class"]).startswith("ai-")),
                         ["ai-output-handling", "ai-tool-authorization"])


class CatalogData(unittest.TestCase):
    def test_owasp_llm_and_cwe_mapping(self):
        pbs = {p["id"]: p for p in A.load_playbooks()}
        doms = A.load_class_catalog()["domains"]
        self.assertIn("LLM05 Improper Output Handling", doms["llm-app"]["owasp_llm"])
        self.assertIn("LLM06 Excessive Agency", doms["agent-tools"]["owasp_llm"])
        from alharazin_security import orchestrate as O
        self.assertIn("LLM06 Excessive Agency", O.class_guidance("agent-tools"))   # reaches the hunter prompt
        self.assertLessEqual({78, 89, 79, 918, 1427}, set(pbs["llm-app"]["cwes"]))
        self.assertIn(470, pbs["agent-tools"]["cwes"])
        titles = {e["title"] for v in A.load_class_catalog()["classes"].values() for e in v}
        self.assertLessEqual({"Model output reaching an execution or query sink", "Side-effecting tool without bound approval",
                              "Model-chosen dispatch by name", "Unbounded model consumption"}, titles)
        for rule, (cwe, owasp, sev, kind, en, ar) in AI.RULES.items():
            self.assertTrue(cwe.startswith("CWE-") and en and ar and set(owasp) <= set(AI.OWASP_LLM), rule)
            self.assertEqual(kind == "hardening", rule in ("ai-no-output-cap", "ai-unbounded-loop"))


if __name__ == "__main__":
    unittest.main()
