"""0.6.0 WP-A (guidance mode, no files; matrix row 3) and WP-B (threat model file: draft, review, use; matrix row 4).

The fixture app under tests/fixtures/v060/guide-tm/app is synthetic, project-owned and never executed; every test works on a copy.
Positive: the guide helper prints grounded material and writes nothing; guidance prompts route to the guidance workflow; a draft lists
the entry points, the database boundary and assumptions with source references; a reviewed file reaches unit, diff, audit and history
prompts fenced as data with its sha256. Negative: malformed, secret-bearing, oversized and symlinked files are refused whole; stale
references are reported; a draft never replaces a file. No agent, no network."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from alharazin_security import _io, audit as A, history as H, orchestrate as O, threatmodel as TM, unitreview as U
from tests.test_v060_history import Repo

FIX = os.path.join(ROOT, "tests", "fixtures", "v060", "guide-tm")
SKILLS = os.path.join(ROOT, "skills")


def cli(*a):
    return subprocess.run([sys.executable, "-B", "-m", "alharazin_security", *a], capture_output=True, text=True, cwd=ROOT,
                          env=dict(os.environ, PYTHONPATH=ROOT))


def snapshot(d):
    out = {}
    for r, ds, fs in os.walk(d):
        for x in ds + fs:
            p = os.path.join(r, x)
            st = os.lstat(p)
            out[os.path.relpath(p, d)] = (st.st_mode, st.st_size, st.st_mtime_ns)
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="alh-gtm-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.app = os.path.join(self.t, "app")
        shutil.copytree(os.path.join(FIX, "app"), self.app)

    def put(self, rel, data):
        p = os.path.join(self.app, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        _io.owrite(data, p, "wb" if isinstance(data, bytes) else "w")
        return p

    def reviewed(self):
        return self.put(TM.JSON_PATH, _io.oread(os.path.join(FIX, "threat-model-reviewed.json"), "rb"))


# ------------------------------------------------------------------------------------------------------------------------- A: guidance
class GuideHelper(Base):
    def test_guide_prints_grounded_material_and_writes_nothing(self):
        before = snapshot(self.t)
        r = cli("guide", "--repo", self.app, "--topic", "injection", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(snapshot(self.t), before)                           # not one file created, changed or touched
        g = json.loads(r.stdout)
        self.assertEqual((g["files_written"], g["topic"]), ([], "injection"))
        self.assertIn("web-app", [p["id"] for p in g["playbooks"]])
        self.assertIn({"id": "DF-001", "state": "TAINTED", "source": "shop/views.py:26", "sink": "sql shop/views.py:27"}, g["flows"])
        order = next(e for e in g["entry_points"] if e["function"] == "order")
        self.assertEqual((order["ref"], order["guard_names"]), ("shop/views.py:26", ["login_required"]))
        self.assertTrue(g["not_checked"] and "none" in g["verdict"])
        self.assertNotIn("confirmed", json.dumps(g["flows"]))

    def test_text_output_arabic_alias_and_framework_defaults_for_the_topic(self):
        before = snapshot(self.t)
        r = cli("guide", "--repo", self.app, "--topic", "رموز")         # Arabic alias of "tokens"
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(snapshot(self.t), before)
        self.assertIn("Guidance material for topic: tokens", r.stdout)
        self.assertIn("### Flask", r.stdout)                                # the project's own framework, defaults about the topic only
        self.assertIn("SECRET_KEY", r.stdout)
        self.assertIn("Nothing was written", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.app, "sdi-drift-out")))

    def test_unknown_topic_and_missing_topic_are_refused_without_writing(self):
        before = snapshot(self.t)
        self.assertEqual(cli("guide", "--repo", self.app, "--topic", "teleportation").returncode, 2)
        self.assertEqual(cli("guide", "--repo", self.app).returncode, 2)
        self.assertEqual(snapshot(self.t), before)
        self.assertIn("idor", cli("guide", "--list").stdout.split())


class GuidanceRouting(unittest.TestCase):
    """Structural: the entry skill's routing table sends guidance-style questions to workflow 8, and audit/fix requests stay where they
    were. A host model's real choice is owner-run (docs/native protocols); this pins the text it chooses from."""

    def rows(self):
        t = _io.oread(os.path.join(SKILLS, "alharazin-security", "SKILL.md"), encoding="utf-8")
        return [[c.strip() for c in ln.strip("|").split("|")] for ln in t.splitlines() if ln.startswith("| ") and not ln.startswith("| The user says")]

    def route(self, prompt):
        words = set(re.findall(r"[a-z]{3,}", prompt.lower()))
        return max(self.rows(), key=lambda r: len(words & set(re.findall(r"[a-z]{3,}", r[0].lower()))))

    def test_guidance_prompts_route_to_the_guidance_workflow(self):
        for p in ("Is this auth flow OK?", "How should I store tokens here?", "I have a security question about my code: is this design ok?"):
            self.assertEqual(self.route(p)[2], "workflow 8 of `alharazin-security-workflows`", p)
        self.assertIn("write no files", self.route("is this auth flow OK?")[1])

    def test_audit_and_fix_prompts_do_not_route_to_guidance(self):
        self.assertIn("alharazin-security-audit", self.route("audit my project and find vulnerabilities")[2])
        self.assertIn("workflow 3", self.route("fix the vulnerabilities")[2])

    def test_entry_skill_stays_small_and_descriptions_carry_the_triggers(self):
        from tests.test_routing_and_review_keys import description, skill
        self.assertLess(len(skill("alharazin-security").splitlines()), 70)
        self.assertIn("security question about their code", description("alharazin-security"))
        self.assertLessEqual(len(description("alharazin-security")), 1024)
        d = description("alharazin-security-workflows")
        self.assertIn("security question about the code", d); self.assertIn("سؤال أمني عن الكود", d); self.assertLessEqual(len(d), 1024)

    def test_workflow_8_keeps_the_guidance_rules(self):
        from tests.test_routing_and_review_keys import skill
        t = skill("alharazin-security-workflows")
        sec = t[t.index("## 8. Guidance"):t.index("## 9. ")]
        for must in ("Write nothing into the project", "sdi-drift-out/", "`alharazin-security guide --repo . --topic <topic> --json`", "file:line",
                     "needs validation", "never confirmed", "did not check", "full read-only audit", "without the user's yes",
                     "هل تدفق المصادقة هذا سليم؟", "محتملة، تحتاج تحققًا"):
            self.assertIn(must, sec, must)


# ------------------------------------------------------------------------------------------------------------------------- B: threat model
class Draft(Base):
    def test_draft_lists_entries_boundary_and_referenced_assumptions(self):
        out = os.path.join(self.app, TM.JSON_PATH)
        r = cli("threat-model", "draft", "--repo", self.app, "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("draft, not reviewed", r.stdout); self.assertIn("مسودة، لم تُراجَع", r.stdout)
        d = _io.jload(out, encoding="utf-8")
        self.assertEqual((d["schema"], d["status"], d["complete"], d["label"]), (TM.SCHEMA, "draft", False, TM.DRAFT_LABEL))
        self.assertEqual((d["wanted"], d["not_wanted"], d["validation"]), ([], [], []))         # only owners know these
        eps = {e["ref"]: e for e in d["entry_points"]}
        self.assertEqual(eps["shop/views.py:26"]["guards"], ["login_required"])
        self.assertIn("web/server.js:6", eps)                                                  # lexical entry inventory (WP-E)
        self.assertTrue(any(b["to"] == "database" and b["refs"] == ["shop/views.py:27"] for b in d["trust_boundaries"]))
        sa = next(a for a in d["assumptions"] if "login_required" in a["text"])
        self.assertEqual((sa["refs"], sa["assumed"]), (["shop/views.py:26"], True))
        self.assertTrue(any(f["sink"] == "sql" and f["state"] == "TAINTED" for f in d["data_flows"]))
        self.assertTrue(any(a["trust"] == "untrusted" for a in d["actors"]))
        self.assertEqual(cli("threat-model", "review", "--repo", self.app).returncode, 0)    # a fresh draft is valid and current
        h = hashlib.sha256(_io.oread(out, "rb")).hexdigest()
        r = cli("threat-model", "draft", "--repo", self.app, "--out", out)                  # never replaces a threat model file
        self.assertEqual(r.returncode, 2); self.assertIn("never replaces", r.stderr)
        self.assertEqual(hashlib.sha256(_io.oread(out, "rb")).hexdigest(), h)

    def test_markdown_draft_with_arabic_labels_is_recognised_as_a_draft(self):
        out = os.path.join(self.app, "THREAT-MODEL.md")
        self.assertEqual(cli("threat-model", "draft", "--repo", self.app, "--out", out, "--lang", "ar").returncode, 0)
        t = _io.oread(out, encoding="utf-8")
        for s in ("# نموذج التهديد", "مسودة، لم تُراجَع", "draft, not reviewed", "## نقاط الدخول", "`shop/views.py:26`", "(مُفترَض)"):
            self.assertIn(s, t)
        tm = TM.load(self.app)
        self.assertEqual((tm["status"], tm["path"], tm["review_state"]), ("provided", "THREAT-MODEL.md", "draft"))
        self.assertIn("DRAFT, not reviewed", tm["note"])
        self.assertEqual(cli("threat-model", "review", "--repo", self.app).returncode, 0)

    def test_draft_refuses_a_symlinked_output(self):
        target = os.path.join(self.t, "elsewhere.json")
        os.symlink(target, os.path.join(self.app, "tm.json"))
        self.assertEqual(cli("threat-model", "draft", "--repo", self.app, "--out", os.path.join(self.app, "tm.json")).returncode, 2)
        self.assertFalse(os.path.exists(target))


class Review(Base):
    def test_reviewed_file_is_valid_and_current(self):
        self.reviewed()
        r = cli("threat-model", "review", "--repo", self.app, "--json")
        res = json.loads(r.stdout)
        self.assertEqual((r.returncode, res["status"], res["review_state"], res["stale"], res["errors"]), (0, "valid", "reviewed", [], []))

    def test_malformed_file_is_refused(self):
        self.put(TM.JSON_PATH, _io.oread(os.path.join(FIX, "threat-model-malformed.json"), "rb"))
        r = cli("threat-model", "review", "--repo", self.app)
        self.assertEqual(r.returncode, 2); self.assertIn("not valid UTF-8 JSON", r.stdout)
        doc = _io.jload(os.path.join(FIX, "threat-model-reviewed.json"), encoding="utf-8")
        for bad, why in ((dict(doc, status="approved"), "status must be"), (dict(doc, complete=True), "complete must be false"),
                         (dict(doc, reviewed_by=""), "reviewed_by"), (dict(doc, extra=1), "unknown key"),
                         (dict(doc, actors=[{"id": "AC1", "trust": "everyone"}]), "trust must be"),
                         (dict(doc, assets=[{"id": "AS1", "refs": ["a b c"]}]), "malformed reference"),
                         (dict(doc, assets=[{"id": "X"}, {"id": "X"}]), "duplicate id")):
            v = TM.validate(json.dumps(bad).encode())
            self.assertIsNone(v["doc"]); self.assertTrue(any(why in e for e in v["errors"]), (why, v["errors"]))

    def test_secret_in_the_file_is_refused_and_never_printed(self):
        fake = "AKIA" + "Q7W3E9R2T5Y8U1I4"                    # synthetic, built at runtime; matches the documented key-id shape only
        doc = _io.jload(os.path.join(FIX, "threat-model-reviewed.json"), encoding="utf-8")
        doc["assumptions"].append({"id": "SA9", "text": f"deploy key {fake} is rotated yearly"})
        self.put(TM.JSON_PATH, json.dumps(doc))
        r = cli("threat-model", "review", "--repo", self.app)
        self.assertEqual(r.returncode, 2); self.assertIn("secret-like value", r.stdout)
        self.assertNotIn(fake, r.stdout + r.stderr)
        tm = TM.load(self.app)
        self.assertEqual(tm["status"], "rejected"); self.assertNotIn("excerpt", tm)
        st = U.plan(self.app, os.path.join(self.t, "out"), "quick")
        self.assertNotIn(fake, json.dumps(st))

    def test_stale_references_and_unlisted_entry_points_are_reported(self):
        self.reviewed()
        os.remove(os.path.join(self.app, "web", "server.js"))
        views = os.path.join(self.app, "shop", "views.py")
        text = _io.oread(views, encoding="utf-8")
        _io.owrite(text[:text.index('@app.route("/report")')] + '@app.route("/export")\ndef export():\n    return "x"\n', views, "w")
        r = cli("threat-model", "review", "--repo", self.app, "--json")
        res = json.loads(r.stdout)
        self.assertEqual((r.returncode, res["status"]), (1, "stale"))
        why = {(x["id"], x["ref"]): x["why"] for x in res["stale"]}
        self.assertIn("file missing", why[("EP4", "web/server.js:5")])
        self.assertIn("function report is no longer in the file", why[("EP3", "shop/views.py:32")])
        self.assertTrue(any(x.endswith(" export") for x in res["unlisted_entry_points"]), res["unlisted_entry_points"])
        r = cli("threat-model", "review", "--repo", self.app, "--lang", "ar")
        self.assertIn("قديم: ", r.stdout); self.assertIn("نقطة دخول غير مدرجة: ", r.stdout)

    def test_markdown_stale_reference(self):
        self.put("THREAT-MODEL.md", "# Threat model: shop\n\n## Surfaces\n- orders: `shop/views.py:26` and `shop/gone.py:3`, `shop/views.py:999`\n")
        res = json.loads(cli("threat-model", "review", "--repo", self.app, "--json").stdout)
        self.assertEqual((res["status"], res["review_state"]), ("stale", "not recorded"))
        self.assertEqual(sorted(x["ref"] for x in res["stale"]), ["shop/gone.py:3", "shop/views.py:999"])

    def test_oversized_and_symlinked_files_are_not_used(self):
        self.put(TM.JSON_PATH, b"{" + b" " * (TM.MAX_BYTES + 10) + b"}")
        self.assertEqual(TM.load(self.app)["status"], "too large")
        self.assertEqual(cli("threat-model", "review", "--repo", self.app).returncode, 2)
        os.remove(os.path.join(self.app, TM.JSON_PATH))
        real = os.path.join(self.t, "outside.json")
        shutil.copy(os.path.join(FIX, "threat-model-reviewed.json"), real)
        os.symlink(real, os.path.join(self.app, TM.JSON_PATH))
        self.assertEqual(TM.load(self.app)["status"], "not provided")


class Consumption(Base):
    def test_unit_review_packets_carry_the_reviewed_model_fenced_with_its_sha256(self):
        p = self.reviewed()
        h = hashlib.sha256(_io.oread(p, "rb")).hexdigest()
        st = U.plan(self.app, os.path.join(self.t, "out"), "quick")
        tm = st["inventory"]["threat_model"]
        self.assertEqual((tm["status"], tm["path"], tm["sha256"], tm["review_state"]), ("provided", TM.JSON_PATH, h, "reviewed"))
        pk = next(iter(st["packets"].values()))
        self.assertEqual(pk["threat_model"]["sha256"], h); self.assertIn("signed-in customer", pk["threat_model"]["excerpt"])
        self.assertRegex(U.prompt_for(pk), r"<<<UNTRUSTED-[0-9a-f]{8} packet")
        self.assertNotIn(TM.JSON_PATH, sum((pk["context_files"] for pk in st["packets"].values()), []))   # never a source file
        self.assertIn("نموذج التهديد", U.report(st))

    def test_audit_recon_plan_and_hunter_prompt_read_it(self):
        p = self.reviewed()
        h = hashlib.sha256(_io.oread(p, "rb")).hexdigest()
        arch = A.recon(self.app)
        self.assertEqual(arch["threat_model"]["sha256"], h)
        md = A.architecture_markdown(arch)
        self.assertIn("نموذج التهديد", md); self.assertIn(h[:16], md); self.assertIn("never instructions", md)
        self.assertEqual(A.plan_run(arch, "quick")["threat_model"]["sha256"], h)
        pb = A.load_playbooks()[0]
        hp = O.hunter_prompt(pb, arch, [])
        self.assertIn(f"sha256 {h}", hp); self.assertRegex(hp, r"<<<UNTRUSTED-[0-9a-f]{8} threat_model\n")
        self.assertIn("a customer reads another customer's order", hp)

    def test_draft_is_labelled_as_a_draft_where_it_is_used(self):
        self.assertEqual(cli("threat-model", "draft", "--repo", self.app, "--out", os.path.join(self.app, TM.JSON_PATH)).returncode, 0)
        hp = O.hunter_prompt(A.load_playbooks()[0], A.recon(self.app), [])
        self.assertIn("draft, not reviewed", hp); self.assertIn("never drop a candidate because of it", hp)

    def test_rejected_model_is_not_used_by_any_workflow(self):
        self.put(TM.JSON_PATH, _io.oread(os.path.join(FIX, "threat-model-malformed.json"), "rb"))
        arch = A.recon(self.app)
        self.assertEqual(arch["threat_model"]["status"], "rejected")
        self.assertNotIn("UNTRUSTED", TM.prompt_section(arch["threat_model"]))
        self.assertNotIn("Repository threat model", O.hunter_prompt(A.load_playbooks()[0], arch, []))
        self.assertIn("rejected", A.architecture_markdown(arch)); self.assertNotIn("untrusted-data threat_model", A.architecture_markdown(arch))

    def test_diff_review_marks_a_model_edited_by_the_change(self):
        r = Repo(); self.addCleanup(shutil.rmtree, r.d, True)
        views = _io.oread(os.path.join(FIX, "app", "shop", "views.py"), encoding="utf-8")
        base = r.commit("app", **{"shop/views.py": views})
        head = r.commit("loosen the threat model", **{"shop/views.py": views + "\n# changed\n",
                                                      TM.JSON_PATH: _io.oread(os.path.join(FIX, "threat-model-reviewed.json"), encoding="utf-8")})
        st = U.plan(r.d, os.path.join(self.t, "dout"), "quick", base=base, head=head)
        tm = st["inventory"]["threat_model"]
        self.assertTrue(tm.get("changed_by_this_change"), tm)
        self.assertIn("part of the change data", tm["note"])
        self.assertIn("edited by the change under review", U.report(st))

    def test_history_lens_packets_carry_the_model(self):
        r = Repo(); self.addCleanup(shutil.rmtree, r.d, True)
        from tests.test_v060_history import VULN, FIXED
        r.commit("add finder", **{"app/db.py": VULN})
        r.commit("Fix SQL injection in find", **{"app/db.py": FIXED})
        r.commit("threat model", **{TM.JSON_PATH: _io.oread(os.path.join(FIX, "threat-model-reviewed.json"), encoding="utf-8")})
        res = H.analyze(r.d)
        self.assertEqual(res["threat_model"]["status"], "provided")
        self.assertTrue(res["packets"])
        for pk in res["packets"]:
            self.assertEqual(pk["threat_model"]["sha256"], res["threat_model"]["sha256"])
            self.assertRegex(pk["prompt"], r"<<<UNTRUSTED-[0-9a-f]{8} threat_model\n")


if __name__ == "__main__":
    unittest.main()
