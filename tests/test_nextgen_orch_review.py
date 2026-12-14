"""Regression tests for the independent Codex review of the orchestrator (acceptance/orchestrator/review/codex-orch1-review.md).
Each test reproduces the reviewer's scenario; on the reviewed commit 69c7fe0 they fail (fail-before log in the evidence tree)."""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alharazin_security import orchestrate as O  # noqa: E402
from alharazin_security import unitreview as U  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "orchestrator_app")
AGENT = os.path.join(HERE, "orch_fake_agent.py")


def agent(mode, delay=0.0, name=None):
    return O.CommandAdapter([sys.executable, AGENT, mode, str(delay)], name=name or f"fake-{mode}", model="none", provider="test-subprocess")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(FIX, self.repo)
        self.out = os.path.join(self.tmp, "out")

    def tearDown(self):
        for d, ds, fs in os.walk(self.tmp):
            os.chmod(d, 0o700)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def plan(self, profile="quick", **kw):
        return U.plan(self.repo, self.out, profile, **kw)

    def sel(self, st):
        return [u for u in st["units"] if u["state"] not in ("not_selected", "context_incomplete")]

    def ok(self, st, uid, **over):
        p = st["packets"][uid]
        d = {"unit_id": uid, "packet_sha256": p["sha256"], "result": "no_candidate", "reviewed_paths": p["context_files"], "candidates": [], "limitations": ""}
        d.update(over)
        return d


class OR01_02_Paths(Base):
    def test_state_with_traversal_id_is_refused(self):
        st = self.plan()
        st["units"][0]["id"] = "../../victim"
        U.save(st, self.out)
        with self.assertRaises(ValueError):
            U.load(self.out)

    def test_outputs_never_follow_a_planted_symlink(self):
        victim = os.path.join(self.tmp, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("keep")
        os.makedirs(self.out)
        os.symlink(victim, os.path.join(self.out, "orchestration.json"))
        os.symlink(victim, os.path.join(self.out, "REPORT.md"))
        st = self.plan()
        U.write_output(self.out, "REPORT.md", U.report(st))
        with open(victim) as fh:
            self.assertEqual(fh.read(), "keep")
        self.assertFalse(os.path.islink(os.path.join(self.out, "orchestration.json")))

    def test_symlinked_output_directory_is_refused(self):
        real = os.path.join(self.tmp, "elsewhere")
        os.makedirs(real)
        os.symlink(real, self.out)
        with self.assertRaises(ValueError):
            self.plan()


class OR03_04_Completeness(Base):
    def test_unit_whose_own_files_exceed_the_cap_is_never_clean(self):
        for n in ("big1.py", "big2.py"):
            with open(os.path.join(self.repo, "shop", n), "w") as fh:
                fh.write("x = 1\n" * 140_000)          # ~840 KB each: two exceed the 1.5 MB cap
        st = U.plan(self.repo, self.out, "quick")
        u = {"id": "CU-" + "a" * 12, "pass": "unit", "subsystem": "shop", "entry_point": "e", "trust_boundary": "t", "attack_class": "general-review",
             "files": ["shop/big1.py", "shop/big2.py"], "state": "not_run"}
        st["units"].append(u)
        U.make_packet(st, u)
        self.assertEqual(u["state"], "context_incomplete")
        self.assertNotIn(u["id"], U.pending(st, "reviewer"))
        doc = self.ok(st, u["id"], reviewed_paths=st["packets"][u["id"]]["context_files"])
        self.assertEqual(U.validate_result(doc, st["packets"][u["id"]], self.repo, "r")[0], "malformed")
        self.assertEqual(U.account(st)["coverage_status"], "incomplete")

    def test_source_changed_after_planning_is_stale_not_clean(self):
        st = self.plan()
        uid = self.sel(st)[0]["id"]
        with open(os.path.join(self.repo, "shop", "app.py"), "a") as fh:
            fh.write("\n# changed after planning\n")
        U.execute(st, "reviewer", agent("clean"), parallel=1, only=[uid])
        self.assertEqual(st["results"][uid]["state"], "stale_context")
        self.assertIn(uid, U.pending(st, "reviewer"))

    def test_altered_dispatched_context_is_not_accepted(self):
        st = self.plan()
        ids = U.dispatch(st, self.out, "reviewer")
        uid = ids[0]
        d = os.path.join(self.out, "dispatch", "reviewer", uid)
        f = os.path.join(d, "context", "shop", "app.py")
        os.chmod(os.path.dirname(f), 0o700)
        os.chmod(f, 0o600)
        with open(f, "w") as fh:
            fh.write("def nothing(): pass\n")
        with open(os.path.join(d, "reply.txt"), "w") as fh:
            fh.write("<<<SDI-JSON\n" + json.dumps(self.ok(st, uid)) + "\nSDI-JSON>>>")
        U.ingest(st, self.out, "reviewer")
        self.assertEqual(st["results"][uid]["state"], "stale_context")


class OR05_06_Confidentiality(Base):
    def test_secret_file_content_never_reaches_a_prompt(self):
        with open(os.path.join(self.repo, "secrets.json"), "w") as fh:
            fh.write('{"note": "MARKER-7731", "mw": "django.middleware.csrf.CsrfViewMiddleware"}\n')
        with open(os.path.join(self.repo, "requirements.txt"), "w") as fh:
            fh.write("django==5.0\n")
        st = self.plan()
        for p in st["packets"].values():
            self.assertNotIn("MARKER-7731", U.prompt_for(p))
            self.assertNotIn("secrets.json", json.dumps(p))

    def test_hard_linked_and_symlinked_files_are_not_copied(self):
        os.link(os.path.join(self.repo, "shop", "auth.py"), os.path.join(self.tmp, "outside-link"))
        os.symlink("/etc/hosts", os.path.join(self.repo, "shop", "hosts.py"))
        self.assertIsNone(U._read_beneath(self.repo, "shop/auth.py"))      # two links now
        self.assertIsNone(U._read_beneath(self.repo, "shop/hosts.py"))
        self.assertIsNone(U._read_beneath(self.repo, "../repo/shop/app.py"))
        snap, _, _ = U._ctx_snapshot(self.repo, ["shop/auth.py", "shop/hosts.py", "shop/app.py"])
        try:
            got = sorted(os.path.relpath(os.path.join(d, f), snap) for d, _, fs in os.walk(snap) for f in fs)
            self.assertEqual(got, ["shop/app.py"])
        finally:
            shutil.rmtree(snap)


class OR08_09_Contract(Base):
    def setUp(self):
        super().setUp()
        self.st = self.plan()
        self.uid = self.sel(self.st)[0]["id"]
        self.p = self.st["packets"][self.uid]

    def test_missing_fields_and_bad_link_evidence_are_malformed(self):
        for doc in ({k: v for k, v in self.ok(self.st, self.uid).items() if k != "limitations"},
                    {k: v for k, v in self.ok(self.st, self.uid).items() if k != "candidates"},
                    self.ok(self.st, self.uid, link_evidence=7),
                    self.ok(self.st, self.uid, link_evidence=[{"candidate_id": "x", "holds": True}])):
            self.assertEqual(U.validate_result(doc, self.p, self.repo, "r")[0], "malformed", doc)

    def test_chain_needs_evidence_for_every_link_and_bad_doc_cannot_crash_accounting(self):
        u = {"id": "PX-CHAI-" + "b" * 10, "pass": "chain", "subsystem": "shop", "entry_point": "e", "trust_boundary": "t", "attack_class": "c",
             "files": ["shop/app.py"], "state": "not_run", "pass_context": {"links": [{"id": "grp-1"}, {"id": "grp-2"}]}}
        self.st["units"].append(u)
        p = U.make_packet(self.st, u)
        doc = self.ok(self.st, u["id"], link_evidence=[])
        self.assertEqual(U.validate_result(doc, p, self.repo, "r")[0], "malformed")
        bad = self.ok(self.st, u["id"], link_evidence=[{"holds": True, "evidence": "x"}])
        U._record(self.st, "reviewer", u["id"], p, bad, {"ok": True}, "r")
        self.assertEqual(self.st["results"][u["id"]]["state"], "malformed")
        self.assertEqual(U.account(self.st)["chains"][0]["status"], "speculative")   # no KeyError

    def test_oversized_host_reply_is_not_truncated_into_a_valid_one(self):
        U.dispatch(self.st, self.out, "reviewer")
        good = "<<<SDI-JSON\n" + json.dumps(self.ok(self.st, self.uid)) + "\nSDI-JSON>>>"
        with open(os.path.join(self.out, "dispatch", "reviewer", self.uid, "reply.txt"), "w") as fh:
            fh.write(good + " " * (O.MAX_OUTPUT + 10) + "<<<SDI-JSON\n{}\nSDI-JSON>>>")
        U.ingest(self.st, self.out, "reviewer")
        self.assertEqual(self.st["results"][self.uid]["state"], "malformed")

    def test_truncated_agent_output_is_a_failure(self):
        flood = O.CommandAdapter([sys.executable, "-c", "import sys; sys.stdout.write('x' * %d)" % (O.MAX_OUTPUT + 1000)], name="flood")
        U.execute(self.st, "reviewer", flood, parallel=1, only=[self.uid])
        self.assertIn(self.st["results"][self.uid]["state"], ("failed", "timeout"))


class OR10_11_Critic_Cancel(Base):
    def test_agree_with_missed_is_contradictory_and_not_independent_agreement(self):
        st = self.plan("standard")
        uid = self.sel(st)[0]["id"]
        U.execute(st, "reviewer", agent("clean", name="same"), parallel=1, only=[uid])
        c = U.critic_packet(st, uid)
        cand = {"file": "shop/app.py", "line": 1, "cwe": "CWE-89", "severity": "HIGH", "rule_id": "x", "title": "t", "message": "m", "kind": "vulnerability"}  # full shape (M-06)
        for k in ("affected_component", "root_cause", "lower_trust_principal", "security_boundary", "affected_resource", "source_trace",
                  "preconditions", "existing_mitigations", "demonstrated_impact", "validation_limitations", "reproduction_evidence"):
            cand[k] = "x"
        doc = {"unit_id": uid, "packet_sha256": c["sha256"], "verdict": "agree", "missed": [cand], "disputed_candidate_ids": [], "reason": ""}
        verdict, notes, missed = U.validate_critic(doc, c, self.repo, "c")
        self.assertEqual((verdict, len(missed)), ("disagree", 1))      # codex-orch2: contradiction kept as disagree, evidence preserved
        self.assertTrue(notes)
        U.execute(st, "critic", agent("agree", name="same"), parallel=1, only=[uid])      # same adapter name: not independent
        self.assertIn(uid, U.account(st)["clean_without_independent_agreement"])

    def test_result_of_an_invocation_cancelled_while_running_is_discarded(self):
        st = self.plan()
        uid = self.sel(st)[0]["id"]
        ev = threading.Event()
        inner = agent("clean")

        class Canceller(O.Adapter):
            name, model, provider = "canceller", "none", "test"

            def invoke(self, role, prompt, cwd, timeout):
                ev.set()
                return inner.invoke(role, prompt, cwd, timeout)
        U.execute(st, "reviewer", Canceller(), parallel=1, cancel=ev, only=[uid])
        self.assertEqual(st["results"][uid]["state"], "cancelled")


class OR12_13_Selection_Retry(Base):
    def test_passes_respect_focus_paths(self):
        os.makedirs(os.path.join(self.repo, "other"))
        with open(os.path.join(self.repo, "other", "a.py"), "w") as fh:
            fh.write("from flask import Flask\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef get_x():\n    pass\n\n"
                     "@app.route('/x', methods=['DELETE'])\ndef delete_x():\n    pass\n")
        st = U.plan(self.repo, self.out, "focused", focus_paths=["shop/"])
        U.build_passes(st, ["entry-inconsistency", "lifecycle"])
        for u in st["units"]:
            if u.get("pass") != "unit":
                self.assertTrue(all(f.startswith("shop/") for f in u["files"]), u)
        self.assertTrue(st.get("pass_units_outside_selection"))

    def test_budget_skipped_unit_can_be_dispatched_and_ingested(self):
        st = self.plan()
        ids = [u["id"] for u in self.sel(st)][:2]
        U.execute(st, "reviewer", agent("clean"), parallel=1, max_invocations=1, only=ids)
        skipped = next(i for i in ids if st["results"][i]["state"] == "budget_skipped")
        self.assertIn(skipped, U.dispatch(st, self.out, "reviewer"))
        with open(os.path.join(self.out, "dispatch", "reviewer", skipped, "reply.txt"), "w") as fh:
            fh.write("<<<SDI-JSON\n" + json.dumps(self.ok(st, skipped)) + "\nSDI-JSON>>>")
        U.ingest(st, self.out, "reviewer")
        self.assertEqual(st["results"][skipped]["state"], U.CLEAN)


if __name__ == "__main__":
    unittest.main()
