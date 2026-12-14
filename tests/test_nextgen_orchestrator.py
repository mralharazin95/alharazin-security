"""Unit-review orchestrator (next-generation cycle). Reviewers in these tests are REAL child processes (tests/orch_fake_agent.py) launched
through orchestrate.CommandAdapter, so parallelism, timeouts, failures and budget are exercised for real; only the model is absent."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alharazin_security import orchestrate as O  # noqa: E402
from alharazin_security import passes as P  # noqa: E402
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
        shutil.rmtree(self.tmp, ignore_errors=True)

    def plan(self, profile="quick", **kw):
        return U.plan(self.repo, self.out, profile, **kw)

    def sel(self, st):
        return [u for u in st["units"] if u["state"] != "not_selected"]


class Planning(Base):
    def test_plan_is_deterministic_and_every_unit_has_a_packet(self):
        a, b = self.plan("standard"), U.plan(self.repo, self.out + "2", "standard")
        self.assertEqual([u["id"] for u in a["units"]], [u["id"] for u in b["units"]])
        self.assertEqual({k: p["sha256"] for k, p in a["packets"].items()}, {k: p["sha256"] for k, p in b["packets"].items()})
        for u in self.sel(a):
            p = a["packets"][u["id"]]
            self.assertEqual(u["state"], "not_run")
            self.assertTrue(set(f for f in u["files"]) <= set(p["context_files"]))
            self.assertEqual(p["output_contract"], U.CONTRACT)

    def test_packet_excludes_secret_files_and_unrelated_files(self):
        with open(os.path.join(self.repo, "shop", ".env"), "w") as fh:
            fh.write("TOKEN=synthetic-not-a-secret\n")
        os.makedirs(os.path.join(self.repo, "other"))
        with open(os.path.join(self.repo, "other", "unrelated.py"), "w") as fh:
            fh.write("x = 1\n")
        st = self.plan()
        for p in st["packets"].values():
            self.assertFalse(any(".env" in f for f in p["context_files"]))
            self.assertNotIn("other/unrelated.py", p["context_files"])

    def test_focus_and_threat_model(self):
        with open(os.path.join(self.repo, "THREAT_MODEL.md"), "w") as fh:
            fh.write("Anonymous internet users are untrusted.\n")
        st = U.plan(self.repo, self.out, "focused", focus_classes=["ssrf"])
        kept = self.sel(st)
        self.assertTrue(kept and all(u["attack_class"] == "ssrf" for u in kept))
        self.assertTrue(all(u.get("state_reason") == "outside --focus-class" for u in st["units"] if u["state"] == "not_selected"))
        self.assertEqual(st["inventory"]["threat_model"]["status"], "provided")
        self.assertIn("Anonymous", next(iter(st["packets"].values()))["threat_model"]["excerpt"])

    def test_estimate_is_labelled_and_separate_from_measured(self):
        st = self.plan()
        self.assertEqual(st["estimate"]["kind"], "estimate")
        self.assertIn("assumptions", st["estimate"])
        self.assertEqual(U.measured(st)["kind"], "measured")
        e = U.estimate(st, usd_per_mtok_in=1.0, usd_per_mtok_out=2.0)
        self.assertEqual(e["cost"]["basis"], "prices you supplied")


class Validation(Base):
    def setUp(self):
        super().setUp()
        self.st = self.plan()
        self.uid = self.sel(self.st)[0]["id"]
        self.p = self.st["packets"][self.uid]

    def ok(self, **over):
        d = {"unit_id": self.uid, "packet_sha256": self.p["sha256"], "result": "no_candidate", "reviewed_paths": self.p["context_files"],
             "candidates": [], "limitations": ""}
        d.update(over)
        return d

    def test_valid_clean(self):
        self.assertEqual(U.validate_result(self.ok(), self.p, self.repo, "r")[0], U.CLEAN)

    def test_never_clean_when_outside_the_contract(self):
        cases = [None, "text", self.ok(unit_id="CU-other"), self.ok(packet_sha256="0" * 64), self.ok(result="fine"),
                 self.ok(reviewed_paths=[]), self.ok(reviewed_paths=["shop/__init__.py"]),   # did not review the unit's own file
                 self.ok(reviewed_paths=self.p["context_files"] + ["../etc/passwd"]), self.ok(extra=1),
                 self.ok(result="candidate"), self.ok(candidates=[{"file": "shop/app.py"}])]
        for c in cases:
            st, errs, _ = U.validate_result(c, self.p, self.repo, "r")
            self.assertEqual(st, "malformed", c)
            self.assertTrue(errs)

    def test_candidate_must_be_in_context_and_is_never_confirmed(self):
        c = {"file": "shop/app.py", "line": 3, "cwe": "CWE-89", "severity": "HIGH", "rule_id": "x", "title": "t", "message": "m", "kind": "vulnerability"}
        for k in ("affected_component", "root_cause", "lower_trust_principal", "security_boundary", "affected_resource", "source_trace",
                  "preconditions", "existing_mitigations", "demonstrated_impact", "validation_limitations", "reproduction_evidence"):
            c[k] = "x"
        # codex-ver1 M-06: a reviewer that claims a verdict is outside the contract: the whole reply is malformed (stricter than before,
        # when the claimed "confirmed" was overwritten with needs_validation)
        self.assertEqual(U.validate_result(self.ok(result="candidate", candidates=[dict(c, verdict="confirmed")]), self.p, self.repo, "r")[0], "malformed")
        st, errs, cands = U.validate_result(self.ok(result="candidate", candidates=[c]), self.p, self.repo, "r")
        self.assertEqual(st, "reviewed_candidate", errs)
        self.assertEqual(cands[0]["verdict"], "needs_validation")
        self.assertEqual(cands[0]["source_revision"], self.p["source_revision"])
        c2 = dict(c, file="shop/missing.py")
        self.assertEqual(U.validate_result(self.ok(result="candidate", candidates=[c2]), self.p, self.repo, "r")[0], "malformed")


class Execution(Base):
    def test_genuine_parallel_child_processes(self):
        st = self.plan()
        ids = [u["id"] for u in self.sel(st)][:4]
        self.assertEqual(len(ids), 4)
        t0 = time.time()
        U.execute(st, "reviewer", agent("clean", 2.0), parallel=4, only=ids)
        wall = time.time() - t0
        self.assertLess(wall, 2.0 * 4 * 0.75, "four 2-second reviewers at parallel 4 must overlap")
        starts = sorted(e["started_offset_s"] for e in st["log"])
        self.assertLess(starts[-1] - starts[0], 1.5, "all four started before the first could have finished")
        self.assertTrue(all(st["results"][i]["state"] == U.CLEAN for i in ids))
        self.assertEqual(st["runs"][-1]["parallel"], 4)
        self.assertTrue(all(e["provenance"] == "orchestrator-launched" for e in st["log"]))

    def test_failure_isolation_and_states(self):
        st = self.plan()
        ids = [u["id"] for u in self.sel(st)][:4]
        U.execute(st, "reviewer", agent("fail"), parallel=2, only=ids[:1])
        U.execute(st, "reviewer", agent("garbage"), parallel=2, only=ids[1:2])
        U.execute(st, "reviewer", agent("wrongsha"), parallel=2, only=ids[2:3])
        U.execute(st, "reviewer", agent("clean"), parallel=2, only=ids[3:4])
        got = [st["results"][i]["state"] for i in ids]
        self.assertEqual(got, ["failed", "malformed", "malformed", U.CLEAN])

    def test_timeout_is_never_clean(self):
        st = self.plan()
        uid = self.sel(st)[0]["id"]
        U.execute(st, "reviewer", agent("clean", 5), parallel=1, timeout=1, only=[uid])
        self.assertEqual(st["results"][uid]["state"], "timeout")
        self.assertIn(uid, U.account(st)["open_units"])

    def test_budget_and_cancel(self):
        st = self.plan()
        ids = [u["id"] for u in self.sel(st)][:4]
        U.execute(st, "reviewer", agent("clean"), parallel=2, max_invocations=2, only=ids)
        self.assertEqual(sorted(st["results"][i]["state"] for i in ids), sorted([U.CLEAN, U.CLEAN, "budget_skipped", "budget_skipped"]))
        ev = threading.Event()
        ev.set()
        st2 = U.plan(self.repo, self.out + "c", "quick")
        i2 = [u["id"] for u in self.sel(st2)][:2]
        U.execute(st2, "reviewer", agent("clean"), parallel=2, cancel=ev, only=i2)
        self.assertEqual({st2["results"][i]["state"] for i in i2}, {"cancelled"})
        self.assertEqual(U.account(st2)["coverage_status"], "incomplete")

    def test_parallel_bounds(self):
        st = self.plan()
        for bad in (0, U.MAX_PARALLEL + 1, True, "2"):
            with self.assertRaises(ValueError):
                U.execute(st, "reviewer", agent("clean"), parallel=bad)


class Criticism(Base):
    def test_critic_disagreement_makes_clean_disputed_and_missed_is_kept(self):
        st = self.plan("standard")   # standard criticises clean units too; quick criticises candidates only
        ids = [u["id"] for u in self.sel(st)][:3]
        # codex-ver1 M-05: independence is by recorded model family, not adapter name, so reviewer and critic carry distinct known models
        U.execute(st, "reviewer", O.CommandAdapter([sys.executable, AGENT, "clean", "0"], name="fake-clean", model="alpha-1", provider="p1"),
                  parallel=3, only=ids)
        U.execute(st, "critic", O.CommandAdapter([sys.executable, AGENT, "agree", "0"], name="critic-a", model="beta-1", provider="p2"),
                  parallel=1, only=ids[:1])
        U.execute(st, "critic", agent("disagree", name="critic-b"), parallel=1, only=ids[1:2])
        U.execute(st, "critic", agent("missed", name="critic-c"), parallel=1, only=ids[2:3])
        states = {u["id"]: u["state"] for u in st["units"]}
        self.assertEqual(states[ids[0]], U.CLEAN)
        self.assertEqual(states[ids[1]], "disputed")
        self.assertEqual(states[ids[2]], "disputed")
        acc = U.account(st)
        self.assertTrue(any(m.get("found_by_critic") for g in acc["candidate_groups"] for m in g["members"]))
        self.assertTrue(st["criticism"][ids[0]]["independent_of_reviewer"])
        self.assertNotIn(ids[0], acc["clean_without_independent_agreement"])


class HostDispatch(Base):
    def test_dispatch_and_ingest_missing_and_bad_replies(self):
        st = self.plan()
        ids = U.dispatch(st, self.out, "reviewer")
        self.assertTrue(ids)
        d = os.path.join(self.out, "dispatch", "reviewer")
        for uid in ids:
            self.assertTrue(os.path.isfile(os.path.join(d, uid, "prompt.txt")))
            self.assertFalse(os.access(os.path.join(d, uid, "context", "shop", "app.py"), os.W_OK))
        good, bad = ids[0], ids[1]
        p = st["packets"][good]
        reply = {"unit_id": good, "packet_sha256": p["sha256"], "result": "no_candidate", "reviewed_paths": p["context_files"], "candidates": [], "limitations": ""}
        with open(os.path.join(d, good, "reply.txt"), "w") as fh:
            fh.write("<<<SDI-JSON\n" + json.dumps(reply) + "\nSDI-JSON>>>")
        with open(os.path.join(d, bad, "reply.txt"), "w") as fh:
            fh.write("looks fine to me")
        U.ingest(st, self.out, "reviewer")
        self.assertEqual(st["results"][good]["state"], U.CLEAN)
        self.assertEqual(st["results"][bad]["state"], "malformed")
        for uid in ids[2:]:
            self.assertEqual(st["results"][uid]["state"], "not_run")
        self.assertTrue(all(e["provenance"].startswith("host-reported") for e in st["log"]))
        self.assertEqual(U.account(st)["invocations"]["orchestrator_launched"], 0)


class Passes(Base):
    def test_entry_inconsistency_and_lifecycle_on_fixture(self):
        from alharazin_security import audit as A
        arch = A.recon(self.repo)
        ei = P.entry_inconsistency(arch)
        self.assertTrue(any(u["pass_context"]["resource"] == "item" and any("delete_item" == x["function"] for x in u["pass_context"]["unprotected"]) for u in ei))
        lc = P.lifecycle(self.repo, arch)
        # codex-ver1 L-01: compound resources keep their name (reset_token), so reset tokens are not merged with unrelated generic tokens
        reset = [u for u in lc if u["pass_context"]["resource"] == "reset_token" and any(o["function"] == "use_reset_token" for o in u["pass_context"]["operations"])]
        self.assertTrue(reset and any("no revoke/delete/expire" in f for f in reset[0]["pass_context"]["flags"]))

    def test_no_inconsistency_when_all_routes_are_protected(self):
        arch = {"entry_points_ast": [{"file": "a.py", "line": 1, "kind": "http-route", "function": "get_x", "decorators": ["app.route('/x')"], "authenticated_by": ["login_required"]},
                                     {"file": "a.py", "line": 5, "kind": "http-route", "function": "del_x", "decorators": ["app.route('/x')"], "authenticated_by": ["login_required"]}]}
        self.assertEqual(P.entry_inconsistency(arch), [])

    def test_chain_and_variant_units_and_chain_is_never_confirmed(self):
        st = self.plan()
        uid = self.sel(st)[0]["id"]
        mk = lambda line, cwe, cid: {"id": cid, "file": "shop/app.py", "line": line, "cwe": cwe, "title": cwe, "verdict": "needs_validation"}
        st["results"][uid] = {"state": "reviewed_candidate", "errors": [], "doc": {}, "candidates": [mk(28, "CWE-862", "cand-a"), mk(52, "CWE-78", "cand-b")]}
        added = U.build_passes(st, ["chain", "variant"])
        kinds = {u["pass"] for u in st["units"] if u["id"] in added}
        self.assertEqual(kinds, {"chain", "variant"})
        var = next(u for u in st["units"] if u["pass"] == "variant" and u["id"] in added)
        self.assertIn("shop/admin.py", var["files"])
        ch = next(u for u in st["units"] if u["pass"] == "chain")
        U.execute(st, "reviewer", agent("candidate"), parallel=1, only=[ch["id"]])
        acc = U.account(st)
        self.assertEqual(acc["chains"][0]["status"], "supported-links (not confirmed)")
        self.assertTrue(all(g["verdict"] == "needs_validation" for g in acc["candidate_groups"]))

    def test_chain_pairs_distinct_weaknesses_once(self):
        mk = lambda cid, line, cwe: {"id": cid, "file": "shop/app.py", "line": line, "cwe": cwe, "title": cwe, "verdict": "needs_validation", "unit_id": "u", "discovered_by": "x"}
        cands = [mk("c1", 28, "CWE-862"), mk("c2", 29, "CWE-862"), mk("c3", 45, "CWE-918"), mk("c4", 46, "CWE-918"), mk("c5", 52, "CWE-78")]
        units = P.chains(U.correlate(cands))
        pairs = [tuple(l["cwe"] for l in u["pass_context"]["links"]) for u in units]
        self.assertEqual(sorted(pairs), sorted([("CWE-862", "CWE-918"), ("CWE-862", "CWE-78"), ("CWE-918", "CWE-78")]))
        many = [mk(f"e{i}", 100 + 10 * i, "CWE-287") for i in range(6)] + [mk(f"i{i}", 400 + 10 * i, "CWE-89") for i in range(6)]
        capped = P.chains(U.correlate(many))
        self.assertEqual(len(capped), P.CHAIN_CAP)
        self.assertEqual(capped[0]["pass_context"]["cut_by_cap"], 36 - P.CHAIN_CAP)

    def test_variant_is_one_unit_per_weakness_not_per_report(self):
        mk = lambda cid, by: {"id": cid, "file": "shop/app.py", "line": 52, "cwe": "CWE-78", "title": "t", "verdict": "needs_validation", "unit_id": "u", "discovered_by": by}
        units = P.variant(self.repo, U.correlate([mk("c1", "a"), mk("c2", "b"), mk("c3", "c")]))
        self.assertEqual(len(units), 1)
        self.assertEqual([l["file"] for l in units[0]["pass_context"]["locations"]], ["shop/admin.py"])

    def test_chain_without_link_evidence_stays_speculative(self):
        st = self.plan()
        st["units"].append({"id": "PX-CHAI-1", "pass": "chain", "state": "reviewed_candidate", "files": [], "attack_class": "c", "entry_point": "e",
                            "pass_context": {"links": [{"id": "grp-a"}, {"id": "grp-b"}]}})
        st["results"]["PX-CHAI-1"] = {"state": "reviewed_candidate", "candidates": [], "errors": [], "doc": {"link_evidence": [{"candidate_id": "grp-a", "holds": True, "evidence": "x"}]}}
        self.assertEqual(U.account(st)["chains"][0]["status"], "speculative")


class Differential(Base):
    def git(self, *a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=self.repo, check=True, capture_output=True)

    def test_base_head_selects_only_affected_units(self):
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        with open(os.path.join(self.repo, "shop", "admin.py"), "a") as fh:
            fh.write("\n# changed\n")
        self.git("commit", "-qam", "head")
        st = U.plan(self.repo, self.out, "comprehensive", base="HEAD~1", head="HEAD")
        self.assertEqual(st["selection"]["differential"]["changed"], ["shop/admin.py"])
        sel = self.sel(st)
        self.assertTrue(sel and all("shop/admin.py" in u["files"] for u in sel))
        self.assertTrue(any(u["state_reason"] == "not affected by the change set" for u in st["units"] if u["state"] == "not_selected"))
        with self.assertRaises(ValueError):
            U.plan(self.repo, self.out, "standard", base="--output=/tmp/x", head="HEAD")


class Drift(Base):
    def test_drift_reports_introduced_and_not_seen(self):
        a, b = self.plan(), U.plan(self.repo, self.out + "b", "quick")
        ua, ub = self.sel(a)[0]["id"], self.sel(b)[0]["id"]
        c = {"id": "cand-x", "file": "shop/app.py", "line": 37, "cwe": "CWE-89", "title": "t", "severity": "HIGH"}
        a["results"][ua] = {"state": "reviewed_candidate", "candidates": [c], "errors": [], "doc": {}}
        b["results"][ub] = {"state": "reviewed_candidate", "candidates": [dict(c, id="cand-y", cwe="CWE-78", line=53)], "errors": [], "doc": {}}
        d = U.drift(a, b)
        self.assertEqual([g["cwe"] for g in d["introduced"]], ["CWE-78"])
        self.assertEqual([g["cwe"] for g in d["not_seen_after"]], ["CWE-89"])


class Cli(Base):
    def test_cli_plan_estimate_dispatch_report(self):
        from alharazin_security import cli
        self.assertEqual(cli.main(["orchestrate", "plan", "--repo", self.repo, "--out", self.out, "--profile", "quick"]), 0)
        self.assertEqual(cli.main(["orchestrate", "estimate", "--out", self.out]), 0)
        self.assertEqual(cli.main(["orchestrate", "dispatch", "--out", self.out]), 3)   # nothing reviewed yet: incomplete
        self.assertEqual(cli.main(["orchestrate", "ingest", "--out", self.out]), 3)
        with open(os.path.join(self.out, "REPORT.md")) as fh:
            rep = fh.read()
        self.assertIn("not_run", rep)
        self.assertIn("Coverage: **incomplete**", rep)


if __name__ == "__main__":
    unittest.main()
