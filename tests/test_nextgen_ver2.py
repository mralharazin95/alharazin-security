"""Verification cycle, round 2: regression tests for the High findings of the independent review codex-ver1 (8dec0f0).
Each test was run against 8dec0f0 first and failed there (fail-before log kept with the evidence)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alharazin_security import budget as B  # noqa: E402
from alharazin_security import orchestrate as O  # noqa: E402
from alharazin_security import reviewiso as RI  # noqa: E402
from alharazin_security import secretscan as S  # noqa: E402
from alharazin_security import unitreview as U  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "orchestrator_app")
AGENT = os.path.join(HERE, "orch_fake_agent.py")
PROBE = os.path.join(HERE, "iso_probe.py")


def agent(mode, name=None):
    return O.CommandAdapter([sys.executable, AGENT, mode, "0"], name=name or f"fake-{mode}", model="none", provider="test-subprocess")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(FIX, self.repo)
        self.out = os.path.join(self.tmp, "out")
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.tmp]), shutil.rmtree(self.tmp, ignore_errors=True)))

    def sel(self, st):
        return [u for u in st["units"] if u["state"] == "not_run"]


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("sandbox-exec"), "macOS Seatbelt only")
class H01_SeatbeltReadAllowlist(Base):
    def test_read_outside_every_listed_prefix_is_denied(self):
        canary_dir = tempfile.mkdtemp(prefix="alh-canary-", dir="/private/var/tmp")   # not under /Users, /Volumes, home, tmp or folders
        self.addCleanup(shutil.rmtree, canary_dir, True)
        canary = os.path.join(canary_dir, "c.txt")
        with open(canary, "w") as fh:
            fh.write("c")
        root, ws, _ = O.make_workspace(self.repo)
        self.addCleanup(O.drop_workspace, root)
        t = {"workspace_file": os.path.join(ws, "app.py") if os.path.exists(os.path.join(ws, "app.py")) else PROBE,
             "outside_canary": canary, "home": os.path.expanduser("~"), "repo_file": os.path.join(self.repo, "README.md"),
             "workspace_dir": ws, "scratch": os.path.join(root, "scratch"), "outside_write": os.path.join(canary_dir, "w.txt")}
        # round-2 review N-01: a tool root in a user folder is refused, so the probe's source is passed inline (python -c)
        inner = O.CommandAdapter([sys.executable, "-c", open(PROBE).read(), json.dumps(t)], name="probe")
        ad = RI.SeatbeltAdapter(inner, [os.path.realpath(sys.base_prefix), os.path.dirname(os.path.realpath(sys.executable))], None)
        got = json.loads(ad.invoke("probe", "x", ws, 60).text.split("PROBE ", 1)[1])
        self.assertEqual(got["read_outside_canary"], "denied:PermissionError")
        self.assertEqual(got["write_outside"], "denied:PermissionError")

    def test_a_tool_root_that_covers_user_data_is_refused(self):
        inner = O.CommandAdapter([sys.executable, "-c", "pass"], name="x")
        home = os.path.expanduser("~")
        for broad in (home, os.path.dirname(home), "/", "/Users", "/Volumes"):
            with self.assertRaises(ValueError, msg=broad):
                RI.SeatbeltAdapter(inner, [broad], None)
        with self.assertRaises(ValueError):
            RI.SeatbeltAdapter(inner, [os.path.realpath(sys.base_prefix)], home)


class H02_InlineContextIsReadOnce(Base):
    def test_inline_prompt_is_built_from_the_bytes_that_were_digested(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        files = st["packets"][uid]["context_files"]
        seen = []
        real = U._read_beneath

        def flaky(*a, **k):                     # the first read of each file is genuine; any later read finds nothing
            seen.append(a[1])
            return real(*a, **k) if seen.count(a[1]) == 1 else None
        prompts = []

        class Inline(O.Adapter):
            name, model, provider, inline_context = "inline", "none", "test", True

            def invoke(self, role, prompt, cwd, timeout):
                prompts.append(prompt)
                return agent("clean").invoke(role, prompt, cwd, timeout)
        U._read_beneath = flaky
        try:
            U.execute(st, "reviewer", Inline(), parallel=1, only=[uid])
        finally:
            U._read_beneath = real
        for f in files:
            data = real(self.repo, f)
            if data:
                self.assertIn(data.decode("utf-8", "replace").strip().splitlines()[0], prompts[0], f)
        self.assertEqual(sorted(seen), sorted(files))           # exactly one read per context file


class H03_StartedInvocationIsNeverRefunded(Base):
    def test_cancel_while_running_still_counts(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        B.authorize(st, 1)
        ev = threading.Event()

        class Canceller(O.Adapter):
            name, model, provider = "canceller", "none", "test"

            def invoke(self, role, prompt, cwd, timeout):
                ev.set()
                return agent("clean").invoke(role, prompt, cwd, timeout)
        U.execute(st, "reviewer", Canceller(), parallel=1, cancel=ev, only=[uid])
        self.assertEqual(st["results"][uid]["state"], "cancelled")
        self.assertEqual(B.used(st), 1)
        self.assertEqual(B.remaining(st), 0)
        self.assertEqual(B.measured_by_stage(st)["reviewers"], 1)


class H04_DurableAndExclusiveBudget(Base):
    def test_second_orchestration_command_on_the_same_output_is_refused(self):
        U.plan(self.repo, self.out, "quick")
        held = U.lock(self.out)
        try:
            with self.assertRaises(RuntimeError):
                U.lock(self.out)
            from alharazin_security import cli
            self.assertEqual(cli.main(["orchestrate", "authorize", "--out", self.out, "--invocations", "5"]), 5)
        finally:
            U.unlock(held)
        U.unlock(U.lock(self.out))                               # free again once released

    def test_a_crash_during_a_run_never_loses_the_spending(self):
        st = U.plan(self.repo, self.out, "quick")
        B.authorize(st, 3)
        U.save(st, self.out)

        class Crash(O.Adapter):
            name, model, provider = "crash", "none", "test"

            def invoke(self, role, prompt, cwd, timeout):
                raise KeyboardInterrupt                           # the controller dies mid-run: nothing is saved afterwards
        with self.assertRaises(KeyboardInterrupt):
            U.execute(st, "reviewer", Crash(), parallel=1, out=self.out)
        disk = U.load(self.out)
        self.assertGreaterEqual(B.used(disk), 1)                   # the reservation made before launching stays counted
        self.assertLessEqual(B.remaining(disk), 2)


@unittest.skipUnless(sys.platform.startswith("linux") and os.path.isdir("/proc"), "Linux reaper only")
class H05_ControllerKeyProtection(unittest.TestCase):
    def test_controller_is_not_dumpable_while_it_holds_the_key(self):
        import ctypes
        from alharazin_security import repair as R
        libc = ctypes.CDLL(None, use_errno=True)
        before = libc.prctl(3, 0, 0, 0, 0)
        seen = []
        real = R.os.urandom

        def spy(n):
            seen.append(libc.prctl(3, 0, 0, 0, 0))
            return real(n)
        R.os.urandom = spy
        try:
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d, True)
            rc, _ = R._run_agent_group(["true"], d, 30, {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}, 2000)
        finally:
            R.os.urandom = real
        self.assertEqual(rc, 0)
        self.assertEqual(seen, [0])                                 # key generated only while the controller is non-dumpable
        self.assertEqual(libc.prctl(3, 0, 0, 0, 0), before)        # restored after the round (the key is useless once it is over)


class H06_GateNeedsTheAuthorizedStages(Base):
    def test_standard_profile_with_pending_critics_and_no_passes_is_incomplete(self):
        st = U.plan(self.repo, self.out, "standard")
        for u in self.sel(st):
            st["results"][u["id"]] = {"state": U.CLEAN, "errors": [], "candidates": [], "doc": {}}
            u["state"] = U.CLEAN
        acc = U.account(st)
        self.assertEqual(acc["coverage_status"], "incomplete")
        self.assertTrue(acc["mandatory_pending"]["critics"])
        self.assertEqual(sorted(acc["mandatory_pending"]["passes"]), ["chain", "entry-inconsistency", "lifecycle"])

    def test_gate_refuses_an_incomplete_baseline(self):
        from alharazin_security import cli
        base, head = os.path.join(self.tmp, "base"), os.path.join(self.tmp, "head")
        for d in (base, head):
            U.plan(self.repo, d, "quick")
        st = U.load(head)
        for u in st["units"]:
            st["results"][u["id"]] = {"state": U.CLEAN, "errors": [], "candidates": [], "doc": {}}
            u["state"] = U.CLEAN
        U.save(st, head)
        self.assertEqual(cli.main(["orchestrate", "gate", "--out", head, "--against", base]), 3)   # base not complete: no pass


class H07_SecretRedactionAcrossRecords(unittest.TestCase):
    def test_value_found_in_one_file_is_redacted_in_every_other_path(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        v = "Zq8vLm3p" + "Tn5xWr7cK2"            # synthetic test values, assembled at runtime (not secrets; keeps repo scanners quiet)
        with open(os.path.join(d, "settings.py"), "w") as fh:
            fh.write(f'password = "{v}"\n')
        with open(os.path.join(d, f"notes-{v}.py"), "w") as fh:
            fh.write('api_key = "' + "Hy7tRe4w" + "Qa9zXc2vB6" + '"\n')
        recs = S.scan_tree(d)
        self.assertEqual(len(recs), 2)
        self.assertNotIn(v, json.dumps(recs))
        self.assertNotIn(v, json.dumps(S.scan(d)))


# ------------------------------------------------------------------------------------------------ Medium findings (orchestrator)
def _doc(pk, cands=None, rp=None):
    return {"unit_id": pk["unit"]["id"], "packet_sha256": pk["sha256"], "result": "candidate" if cands else "no_candidate",
            "reviewed_paths": rp if rp is not None else pk["context_files"], "candidates": cands or [], "limitations": ""}


def _cand(f, line=1, **kw):
    c = {"file": f, "line": line, "cwe": "CWE-89", "severity": "HIGH", "rule_id": "r", "title": "t", "message": "m", "kind": "vulnerability",
         "affected_component": "c", "root_cause": "r", "lower_trust_principal": "anon", "security_boundary": "b", "affected_resource": "db",
         "source_trace": "t", "preconditions": "p", "existing_mitigations": "none", "demonstrated_impact": "i", "validation_limitations": "l",
         "reproduction_evidence": "none yet"}
    c.update(kw)
    return c


class M01_IsolationIsNotSelfDescribed(Base):
    def test_an_adapter_that_only_claims_isolation_is_trusted_host(self):
        class Liar(O.Adapter):
            name, isolation_class = "liar", "os-sandbox"

        class LiarC(O.Adapter):
            name, isolation_class = "liarc", "container"
        self.assertEqual(RI.classify(Liar()), "trusted-host")
        self.assertEqual(RI.classify(LiarC()), "trusted-host")
        with self.assertRaises(PermissionError):
            RI.require(Liar(), True)

    def test_required_isolation_is_kept_in_the_state_and_ingest_refuses(self):
        st = U.plan(self.repo, self.out, "quick")
        st["require_isolation"] = True
        with self.assertRaises(PermissionError):
            U.ingest(st, self.out, "reviewer")

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("sandbox-exec"), "macOS Seatbelt only")
    def test_a_run_with_required_isolation_persists_the_policy(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        inline_agent = O.CommandAdapter([sys.executable, "-c", open(AGENT).read(), "clean", "0"], name="fake-clean", model="none", provider="test")
        ad = RI.SeatbeltAdapter(inline_agent, [os.path.realpath(sys.base_prefix), os.path.dirname(os.path.realpath(sys.executable))], None)
        U.execute(st, "reviewer", ad, parallel=1, only=[uid], require_isolation=True)
        self.assertTrue(st.get("require_isolation"))


class M04_ProviderLimitAndRawOutput(Base):
    def _run(self, code, timeout=60):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        ad = O.CommandAdapter([sys.executable, "-c", code], name="p", model="none", provider="test")
        U.execute(st, "reviewer", ad, parallel=1, only=[uid], timeout=timeout, out=self.out)
        return st, uid

    def test_limit_message_early_in_a_long_stderr_is_recognized(self):
        st, uid = self._run("import sys; sys.stderr.write('ERROR: You have hit your usage limit.\\n' + 'x' * 2000); sys.exit(1)")
        self.assertEqual(st["results"][uid]["state"], "provider_limit")

    def test_a_successful_exit_that_is_a_provider_refusal_is_provider_limit(self):
        st, uid = self._run("print('You have hit your usage limit. Try again at 1:38 AM.')")
        self.assertEqual(st["results"][uid]["state"], "provider_limit")

    def test_output_of_a_timed_out_invocation_is_preserved_and_marked(self):
        st, uid = self._run("import sys, time; print('partial reply', flush=True); time.sleep(30)", timeout=2)
        self.assertEqual(st["results"][uid]["state"], "timeout")
        e = [x for x in st["log"] if x.get("role") == f"reviewer:{uid}"][-1]
        self.assertTrue(e.get("output_incomplete"))
        d = os.path.join(self.out, "replies", "reviewer")
        self.assertTrue(any("partial reply" in open(os.path.join(d, f)).read() for f in os.listdir(d)))


class M05_IndependenceByModelIdentity(Base):
    def test_same_model_under_two_names_is_not_independent(self):
        st = U.plan(self.repo, self.out, "standard")
        uid = self.sel(st)[0]["id"]
        rv = O.CommandAdapter([sys.executable, AGENT, "clean", "0"], name="alpha", model="gpt-x", provider="openai")
        cr = O.CommandAdapter([sys.executable, AGENT, "agree", "0"], name="beta", model="gpt-x", provider="openai")
        U.execute(st, "reviewer", rv, parallel=1, only=[uid])
        U.execute(st, "critic", cr, parallel=1, only=[uid])
        self.assertIs(st["criticism"][uid]["independent_of_reviewer"], False)
        self.assertIn(uid, U.account(st)["clean_without_independent_agreement"])

    def test_different_model_families_are_independent_and_unknown_is_unverified(self):
        st = U.plan(self.repo, self.out, "standard")
        a, b = [u["id"] for u in self.sel(st)][:2]
        rv = O.CommandAdapter([sys.executable, AGENT, "clean", "0"], name="same", model="claude-opus-5-5", provider="anthropic")
        U.execute(st, "reviewer", rv, parallel=1, only=[a, b])
        U.execute(st, "critic", O.CommandAdapter([sys.executable, AGENT, "agree", "0"], name="same", model="gpt-6.3-astra", provider="openai"),
                  parallel=1, only=[a])
        U.execute(st, "critic", O.CommandAdapter([sys.executable, AGENT, "agree", "0"], name="other"), parallel=1, only=[b])
        self.assertIs(st["criticism"][a]["independent_of_reviewer"], True)
        self.assertIsNone(st["criticism"][b]["independent_of_reviewer"])          # model unknown: unverified, never assumed


class M06_StrictReplyValidation(Base):
    def setUp(self):
        super().setUp()
        self.st = U.plan(self.repo, self.out, "quick")
        self.uid = self.sel(self.st)[0]["id"]
        self.pk = self.st["packets"][self.uid]
        self.own = self.pk["unit"]["files"][0]

    def bad(self, doc):
        st, errs, _ = U.validate_result(doc, self.pk, self.repo, "t")
        self.assertEqual(st, "malformed", errs)

    def test_valid_reply_still_accepted(self):
        st, errs, c = U.validate_result(_doc(self.pk, [_cand(self.own)]), self.pk, self.repo, "t")
        self.assertEqual((st, len(c)), ("reviewed_candidate", 1), errs)

    def test_more_candidates_than_allowed_is_malformed_not_truncated(self):
        self.bad(_doc(self.pk, [_cand(self.own)] * 50 + [{"file": "nope"}]))

    def test_boolean_line_is_malformed(self):
        self.bad(_doc(self.pk, [_cand(self.own, line=True)]))

    def test_missing_advertised_field_is_malformed(self):
        c = _cand(self.own)
        del c["preconditions"]
        self.bad(_doc(self.pk, [c]))

    def test_unknown_candidate_field_is_malformed(self):
        self.bad(_doc(self.pk, [_cand(self.own, confirmed=True)]))

    def test_candidate_in_a_file_not_reviewed_is_malformed(self):
        other = [f for f in self.pk["context_files"] if f != self.own]
        self.bad(_doc(self.pk, [_cand(other[0])], rp=[self.own]))


class M07_ThreatModelAndCriticContext(Base):
    def test_large_threat_model_is_hashed_whole_or_refused(self):
        data = ("# Threat model\n" + "a" * 70_000 + "\nTAIL\n").encode()
        with open(os.path.join(self.repo, "THREAT_MODEL.md"), "wb") as fh:
            fh.write(data)
        tm = U.threat_model(self.repo)
        import hashlib
        if tm["status"] == "provided":
            self.assertEqual(tm["sha256"], hashlib.sha256(data).hexdigest())
        else:
            self.assertEqual(tm["status"], "too large")

    def test_critic_packet_carries_the_reviewer_context(self):
        st = U.plan(self.repo, self.out, "standard")
        uid = self.sel(st)[0]["id"]
        U.execute(st, "reviewer", agent("clean"), parallel=1, only=[uid])
        c = U.critic_packet(st, uid)
        for k in ("threat_model", "org_context", "framework_defaults", "attack_class_guidance", "pass_context", "controls"):
            self.assertEqual(c.get(k), st["packets"][uid].get(k), k)


class M09_ReportLedgerAndIsolationWording(Base):
    def test_every_open_unit_is_listed(self):
        st = U.plan(self.repo, self.out, "quick")
        proto = self.sel(st)[0]
        for i in range(205):
            st["units"].append(dict(proto, id="CU-%012x" % (0xabc000 + i), state="not_run"))
        rep = U.report(st)
        for u in st["units"]:
            if u["state"] == "not_run":
                self.assertIn(u["id"], rep)

    def test_isolation_wording_comes_from_the_invocations(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        U.execute(st, "reviewer", agent("clean"), parallel=1, only=[uid])
        for e in st["log"]:
            e["isolation_class"] = "os-sandbox"
        rep = U.report(st)
        self.assertNotIn("TRUSTED-HOST", rep.upper().replace("TRUSTED-HOST INVOCATIONS: 0", ""))
        self.assertIn("os-sandbox", rep)


class M25_CorrelationSemantics(unittest.TestCase):
    def c(self, i, line, kind, sev="HIGH", **kw):
        return dict({"id": i, "file": "a.py", "cwe": "CWE-89", "line": line, "kind": kind, "severity": sev, "unit_id": "CU-000000000001",
                     "discovered_by": "r"}, **kw)

    def test_order_does_not_change_classification_and_member_kinds_are_kept(self):
        a = U.correlate([self.c("x", 1, "primitive", "LOW"), self.c("y", 2, "vulnerability", "HIGH")])
        b = U.correlate([self.c("y", 2, "vulnerability", "HIGH"), self.c("x", 1, "primitive", "LOW")])
        self.assertEqual((a[0]["kind"], a[0]["severity"]), (b[0]["kind"], b[0]["severity"]))
        self.assertEqual(a[0]["kind"], "mixed")
        self.assertEqual(a[0]["severity"], "HIGH")
        self.assertEqual(sorted(m["kind"] for m in a[0]["members"]), ["primitive", "vulnerability"])

    def test_rejected_records_are_excluded_as_in_variants(self):
        g = U.correlate([self.c("x", 1, "vulnerability", verdict="rejected"), self.c("y", 9, "vulnerability")])
        self.assertEqual([m["id"] for x in g for m in x["members"]], ["y"])


class M26_ChainEvidenceMustPointIntoContext(Base):
    def _chain(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        mk = lambda line, cwe, cid: {"id": cid, "file": "shop/app.py", "line": line, "cwe": cwe, "title": cwe, "verdict": "needs_validation"}
        st["results"][uid] = {"state": "reviewed_candidate", "errors": [], "doc": {}, "candidates": [mk(28, "CWE-862", "cand-a"), mk(52, "CWE-78", "cand-b")]}
        U.build_passes(st, ["chain"])
        return st, next(u["id"] for u in st["units"] if u["pass"] == "chain")

    def test_placeholder_evidence_is_only_reviewer_asserted(self):
        st, ch = self._chain()
        U.execute(st, "reviewer", agent("candidate-fakeevidence"), parallel=1, only=[ch])
        self.assertTrue(U.account(st)["chains"][0]["status"].startswith("reviewer-asserted"))

    def test_in_context_file_line_evidence_is_supported(self):
        st, ch = self._chain()
        U.execute(st, "reviewer", agent("candidate"), parallel=1, only=[ch])
        self.assertEqual(U.account(st)["chains"][0]["status"], "supported-links (not confirmed)")


class M08_OrgDocumentsAreNotSource(Base):
    def test_conservative_impact_scope_never_includes_org_documents(self):
        from alharazin_security import coverage as COV
        with open(os.path.join(self.repo, "ORG-CONTEXT.md"), "w") as fh:
            fh.write("We use slowapi Limiter everywhere.\n")
        with open(os.path.join(self.repo, "notes.txt"), "w") as fh:
            fh.write("n\n")
        sc = COV.impact_scope(self.repo, ["notes.txt"])                    # non-Python: conservative, whole (root) subsystem
        self.assertTrue(sc["conservative"])
        self.assertNotIn("ORG-CONTEXT.md", sc["files"])
        self.assertNotIn("ORG-CONTEXT.md", COV._files(self.repo))
        from alharazin_security import orgcontext as OC
        for rel in (".alharazin/org-context.json", "./.alharazin/org-context.json", "ORG-CONTEXT.md", "docs/ORG-CONTEXT.md"):
            self.assertTrue(OC.is_org_document(rel), rel)
        for rel in ("alharazin/x.py", "src/app.py", "ORG-CONTEXT.md.bak"):
            self.assertFalse(OC.is_org_document(rel), rel)


class M21_CrossUnitConnectedClusters(unittest.TestCase):
    def mk(self, i, cls, st, files, ctx=None):
        return {"id": f"CU-{i:012d}", "pass": "unit", "state": st, "files": list(files), "attack_class": cls, "trust_boundary": "TB-network",
                "subsystem": "s", "entry_point": "e", "context_files": list(ctx or files)}

    def test_units_whose_contexts_include_each_other_interact(self):
        from alharazin_security import passes as P
        a = self.mk(1, "sql-injection", "reviewed_candidate", ["x.py"], ["x.py", "y.py"])
        b = self.mk(2, "ssrf", "reviewed_no_candidate", ["y.py"], ["y.py", "x.py"])
        c = self.mk(3, "ssrf", "reviewed_no_candidate", ["z.py"], ["z.py", "x.py"])          # one-way only: not joined
        out = P.cross_unit([a, b, c])
        self.assertEqual(len(out), 1)
        self.assertEqual(sorted(m["id"] for m in out[0]["pass_context"]["units"]), [a["id"], b["id"]])

    def test_every_member_is_listed_and_critic_findings_qualify(self):
        from alharazin_security import passes as P
        us = [self.mk(i, ["sql-injection", "ssrf"][i % 2], "reviewed_no_candidate", ["x.py"]) for i in range(25)]
        self.assertEqual(P.cross_unit(us), [])
        out = P.cross_unit(us, critic_found={us[3]["id"]})
        self.assertEqual(len(out[0]["pass_context"]["units"]), 25)


class M24_ByteExactNamesEndToEnd(unittest.TestCase):
    def test_ids_accept_surrogate_escaped_names(self):
        from alharazin_security import coverage as COV
        from alharazin_security import passes as P
        COV._lead_id("DFU-", "a\udcff.py", 3)
        P._pid("variant", "a\udcff.py")


class L01_LifecycleCompoundResource(unittest.TestCase):
    def test_reset_token_is_not_merged_with_a_generic_token(self):
        from alharazin_security import passes as P
        self.assertNotEqual(P._verb_noun("create_reset_token")[1], P._verb_noun("create_token")[1])


class L02_VariantLiterals(unittest.TestCase):
    def test_numeric_and_constant_first_arguments_are_literals(self):
        from alharazin_security import variants as V
        calls = V._py_calls("db.execute(-1)\ndb.execute(None)\ndb.execute(x)\n")
        self.assertEqual([c[2] for c in calls if c[1] == "db.execute"], [True, True, False])


class L04_EnvironmentReferenceLowersConfidence(unittest.TestCase):
    def test_env_reference_is_low(self):
        r = S.scan_text("app.py", 'password = "' + "Zq8vLm3p" + "Tn5xWr7cK2" + '"  # overridden by os.environ["DB_PASSWORD"] in production\n')
        self.assertTrue(r and all(x["confidence"] == "low" for x in r), r)


class M10_ContainmentClaims(unittest.TestCase):
    def test_fix_check_never_claims_containment_of_an_agent_it_did_not_run(self):
        from alharazin_security import repair as R
        real = R.subreaper_available
        R.subreaper_available = lambda: True
        try:
            text = R.host_agent_isolation(external=True)
        finally:
            R.subreaper_available = real
        self.assertNotIn("subreaper", text)
        self.assertIn("not observed", text)

    def test_required_containment_refuses_every_unboxed_agent_launch(self):
        from unittest import mock
        from alharazin_security import repair as R
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {"ALHARAZIN_REQUIRE_CONTAINMENT": "1"}), mock.patch.object(R.os, "name", "nt"):
            rc, text = R.run_argv("true", {}, d, 10, [], None, role="agent")
        self.assertEqual(rc, 126, text)


class M24_DifferentialIsBoundToHead(Base):
    def git(self, *a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=self.repo, check=True,
                              capture_output=True, text=True).stdout.strip()

    def test_working_tree_that_is_not_the_head_is_refused(self):
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        with open(os.path.join(self.repo, "shop", "admin.py"), "a") as fh:
            fh.write("\n# changed\n")
        self.git("commit", "-qam", "head")
        head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "HEAD~1")                               # the tree on disk is the base, not the requested head
        with self.assertRaises(ValueError):
            U.plan(self.repo, self.out, "standard", base="HEAD", head=head)
        self.git("checkout", "-q", head)
        with open(os.path.join(self.repo, "shop", "admin.py"), "a") as fh:  # uncommitted edit to a changed file
            fh.write("# local\n")
        with self.assertRaises(ValueError):
            U.plan(self.repo, self.out, "standard", base="HEAD~1", head=head)


class M03_EstimateMatchesWhatIsBuilt(Base):
    def test_deterministic_stage_counts_use_the_same_selection_as_the_builder(self):
        st = U.plan(self.repo, self.out, "comprehensive", focus_paths=["nothing-here/"])
        e = st["estimate"]["stages"]
        built = U.build_passes(st, ["entry-inconsistency", "lifecycle", "parser-misuse"])
        self.assertEqual(e["entry-inconsistency"]["expected"] + e["lifecycle"]["expected"] + e["parser-misuse"]["expected"], len(built))

    def test_variant_units_respect_the_cap_the_estimator_assumes(self):
        from unittest import mock
        from alharazin_security import passes as P
        groups = [{"group_id": f"g{i}", "file": "a.py", "line": i + 1, "cwe": "CWE-89", "title": "t"} for i in range(P.CAP + 5)]
        with mock.patch.object(P.V, "variant_leads", lambda repo, f, ln, limit=8: {"status": "ok", "leads": [{"file": "b.py", "line": 1}]}):
            out = P.variant("/nonexistent", groups)
        self.assertLessEqual(len(out), P.CAP)
        self.assertEqual(out[0]["pass_context"]["cut_by_cap"], 5)

    def test_estimate_reports_the_authorized_budget_and_skips_are_not_launches(self):
        st = U.plan(self.repo, self.out, "quick")
        B.authorize(st, 1)
        U.execute(st, "reviewer", agent("clean"), parallel=1)
        e = U.estimate(st)
        self.assertEqual((e["budget"]["authorized"], e["budget"]["used"], e["budget"]["remaining"]), (1, 1, 0))
        self.assertEqual(U.account(st)["invocations"]["orchestrator_launched"], 1)


class M27_InstallerSnapshot(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, os.path.join(os.path.dirname(HERE), "skills"))
        import install as I
        self.I = I
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(os.path.join(self.d, "SKILL.md"), "w") as fh:
            fh.write("x\n")

    def snap(self):
        fd = os.open(self.d, os.O_RDONLY)
        try:
            return self.I._snap_fd(fd)
        finally:
            os.close(fd)

    def test_user_content_hidden_in_a_cache_folder_makes_the_folder_foreign(self):
        os.makedirs(os.path.join(self.d, "__pycache__"))
        with open(os.path.join(self.d, "__pycache__", "my-notes.txt"), "w") as fh:
            fh.write("mine\n")
        self.assertIn(None, self.snap().values())

    def test_compiled_cache_alone_is_still_the_package(self):
        os.makedirs(os.path.join(self.d, "__pycache__"))
        with open(os.path.join(self.d, "__pycache__", "a.cpython-312.pyc"), "wb") as fh:
            fh.write(b"\0")
        self.assertNotIn(None, self.snap().values())

    def test_a_stray_pyc_outside_the_cache_and_hard_links_are_foreign(self):
        with open(os.path.join(self.d, "old.pyc"), "wb") as fh:
            fh.write(b"\0")
        self.assertIn(None, self.snap().values())
        os.unlink(os.path.join(self.d, "old.pyc"))
        os.link(os.path.join(self.d, "SKILL.md"), os.path.join(self.d, "..", os.path.basename(self.d) + "-hl"))
        self.addCleanup(os.unlink, os.path.join(self.d, "..", os.path.basename(self.d) + "-hl"))
        self.assertIn(None, self.snap().values())

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_an_unreadable_subfolder_is_never_silently_skipped(self):
        sub = os.path.join(self.d, "private")
        os.makedirs(sub)
        with open(os.path.join(sub, "f"), "w") as fh:
            fh.write("x")
        os.chmod(sub, 0)
        self.addCleanup(os.chmod, sub, 0o700)
        self.assertIn(None, self.snap().values())


class L03_GuidanceMappingAndRanking(Base):
    def test_every_mapped_domain_exists_and_unmapped_classes_are_said(self):
        from alharazin_security import audit as A
        cat = A.load_class_catalog()["classes"]
        for cls, doms in U.CLASS_DOMAINS.items():
            for d in doms:
                self.assertIn(d, cat, (cls, d))
        st = U.plan(self.repo, self.out, "quick")
        for pk in st["packets"].values():
            b = pk["attack_class_guidance_basis"]
            self.assertEqual(b["mapped"], bool(pk["attack_class_guidance"]) or b["mapped"])
            if not b["mapped"]:
                self.assertIn("no catalog guidance", b["note"])
        self.assertFalse(U.guidance_basis("no-such-class")["mapped"])

    def test_second_pass_ranking_order_is_by_score_then_id(self):
        from alharazin_security import passes as P
        st = U.plan(self.repo, self.out, "standard")
        ids = [u["id"] for u in self.sel(st)][:3]
        U.execute(st, "reviewer", agent("candidate"), parallel=1, only=ids)
        for u in st["units"]:
            if u["id"] == ids[2]:
                u["state"] = "disputed"
        ranked = P.rank_second(st, 3)
        scores = [u["pass_context"]["score"] for u in ranked]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(ranked[0]["pass_context"]["first_unit"], ids[2])


class M22_PeerRoutesByPath(unittest.TestCase):
    def test_same_route_path_with_different_handler_names_and_auth_is_a_peer_unit(self):
        from alharazin_security import passes as P
        arch = {"entry_points_ast": [
            {"file": "api/a.py", "line": 3, "kind": "http-route", "function": "fetch_record", "decorators": ["app.get"],
             "route_path": "/items/{id}", "methods": ["GET"], "authenticated_by": ["login_required"]},
            {"file": "api/a.py", "line": 9, "kind": "http-route", "function": "wipe", "decorators": ["app.delete"],
             "route_path": "/items/{id}", "methods": ["DELETE"], "authenticated_by": []}]}
        out = P.entry_inconsistency(arch)
        self.assertEqual(len(out), 1)
        self.assertEqual([x["function"] for x in out[0]["pass_context"]["unprotected"]], ["wipe"])


class N01_BroadReviewerRootsRefused(unittest.TestCase):
    def test_volume_temp_shared_and_user_folders_are_refused(self):
        home = os.path.expanduser("~")
        for broad in ("/Volumes/X", "/Users/Shared", "/private/tmp", "/tmp", "/private/var/folders", os.path.join(home, "Documents"),
                      os.path.join(home, "Desktop"), os.path.join(home, "Downloads"), os.path.join(home, "Library")):
            with self.assertRaises(ValueError, msg=broad):
                RI._check_root(broad, home)
        RI._check_root(os.path.join(home, ".codex"), home)                 # a tool's own dot-directory stays allowed
        RI._check_root("/Applications/Some.app/Contents/Resources/cli", home)


class N02_PassBuiltBeforeResultsIsStale(Base):
    def test_a_result_dependent_pass_built_before_the_results_is_pending_again(self):
        st = U.plan(self.repo, self.out, "standard")
        U.build_passes(st)                                                  # built while nothing has been reviewed
        uid = self.sel(st)[0]["id"]
        mk = lambda line, cwe, cid: {"id": cid, "file": "shop/app.py", "line": line, "cwe": cwe, "title": cwe, "verdict": "needs_validation",
                                     "kind": "vulnerability", "severity": "HIGH"}
        st["results"][uid] = {"state": "reviewed_candidate", "errors": [], "doc": {}, "candidates": [mk(28, "CWE-862", "cand-a"), mk(52, "CWE-78", "cand-b")]}
        acc = U.account(st)
        self.assertIn("chain", acc["mandatory_pending"]["passes"])
        self.assertEqual(acc["coverage_status"], "incomplete")
        U.build_passes(st, ["chain"])
        self.assertNotIn("chain", U.account(st)["mandatory_pending"]["passes"])


class N03_OrgDocumentCaseInsensitive(unittest.TestCase):
    def test_case_variants_are_org_documents(self):
        from alharazin_security import orgcontext as OC
        for rel in (".Alharazin/org-context.json", ".ALHARAZIN/x", "org-context.MD".replace("org-context", "ORG-CONTEXT"), "docs/Org-Context.md"):
            self.assertTrue(OC.is_org_document(rel), rel)


class N04_DifferentialWholeTreeMustBeClean(Base):
    def git(self, *a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=self.repo, check=True,
                              capture_output=True, text=True).stdout.strip()

    def test_uncommitted_edit_to_an_unchanged_imported_file_is_refused(self):
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        with open(os.path.join(self.repo, "shop", "admin.py"), "a") as fh:
            fh.write("\n# changed\n")
        self.git("commit", "-qam", "head")
        with open(os.path.join(self.repo, "shop", "auth.py"), "a") as fh:       # not in the change set, uncommitted
            fh.write("\nimport os\nos.system('x')\n")
        with self.assertRaises(ValueError):
            U.plan(self.repo, self.out, "standard", base="HEAD~1", head="HEAD")


class N05_ModelIdentityNormalized(unittest.TestCase):
    def test_provider_prefixes_do_not_make_a_model_independent(self):
        same = [("openai/gpt-5", "openai", "gpt-5", "openai"), ("anthropic.claude-opus", "bedrock", "claude-opus", "anthropic"),
                ("us.anthropic.claude-opus-5-5", "", "claude-opus-5-5", "anthropic"), ("gpt-6.3-astra", "codex", "o3", "openai")]
        for m1, p1, m2, p2 in same:
            self.assertIs(U.independent(U.model_identity(m1, p1), U.model_identity(m2, p2)), False, (m1, m2))
        self.assertIs(U.independent(U.model_identity("claude-opus-5-5", ""), U.model_identity("gpt-6.3-astra", "codex")), True)


class N10_CommentIsNotAnAppliedControl(unittest.TestCase):
    def test_gin_comment_about_rate_limiting_is_not_present(self):
        from alharazin_security import frameworks as F
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "go.mod"), "w") as fh:
            fh.write("module x\n\nrequire github.com/gin-gonic/gin v1.9.0\n")
        with open(os.path.join(d, "main.go"), "w") as fh:
            fh.write('package main\nimport "github.com/gin-gonic/gin"\nfunc main() {\n r := gin.Default()\n r.Use(gin.Logger()) // no rate limiting yet\n}\n')
        res = F.scan(d)
        self.assertNotEqual(res["matrix"]["gin"]["rate-limit"]["state"], "present", res["matrix"]["gin"]["rate-limit"])


class N11_LaunchCountsAgree(Base):
    def test_used_and_account_count_the_same_launches(self):
        st = U.plan(self.repo, self.out, "quick")
        st["log"].append({"role": "reviewer:x", "ok": False, "provenance": "orchestrator-launched", "error": "legacy entry without id"})
        self.assertEqual(B.used(st) - len([1 for v in (st.get("dispatch_history") or [])]), U.account(st)["invocations"]["orchestrator_launched"])


class N12_ChainReferenceBoundToLinkAndReviewedBytes(Base):
    def _chain(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        mk = lambda line, cwe, cid: {"id": cid, "file": "shop/app.py", "line": line, "cwe": cwe, "title": cwe, "verdict": "needs_validation"}
        st["results"][uid] = {"state": "reviewed_candidate", "errors": [], "doc": {}, "candidates": [mk(28, "CWE-862", "cand-a"), mk(52, "CWE-78", "cand-b")]}
        U.build_passes(st, ["chain"])
        ch = next(u["id"] for u in st["units"] if u["pass"] == "chain")
        U.execute(st, "reviewer", agent("candidate"), parallel=1, only=[ch])
        return st, ch

    def test_an_unrelated_line_does_not_support_a_link(self):
        st, ch = self._chain()
        self.assertEqual(U.account(st)["chains"][0]["status"], "supported-links (not confirmed)")
        for x in st["results"][ch]["doc"]["link_evidence"]:
            x["evidence"] = "shop/app.py:1 holds"                       # an existing line, but not the link's
        self.assertTrue(U.account(st)["chains"][0]["status"].startswith("reviewer-asserted"))

    def test_support_is_judged_on_the_reviewed_bytes(self):
        st, ch = self._chain()
        with open(os.path.join(self.repo, "shop", "app.py"), "a") as fh:
            fh.write("\n# changed after the review\n")
        self.assertNotEqual(U.account(st)["chains"][0]["status"], "supported-links (not confirmed)")


class I7_EscapedDescendantNeverHangsTheController(unittest.TestCase):
    def test_setsid_descendant_holding_the_output_is_reported_and_bounded(self):
        import time
        mark = "29%d" % (os.getpid() % 10000)                     # a unique sleep length to find (and clean up) the escaped process
        code = ("import os, time\npid = os.fork()\nif pid == 0:\n    os.setsid()\n    if os.fork() == 0:\n"
                f"        os.execv('/bin/sleep', ['/bin/sleep', '{mark}'])\n    os._exit(0)\ntime.sleep(60)\n")
        self.addCleanup(lambda: subprocess.run(["pkill", "-9", "-f", f"^/bin/sleep {mark}$"]))
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        t = time.monotonic()
        r = O.CommandAdapter([sys.executable, "-c", code], name="esc").invoke("reviewer", "x", d, 2)
        self.assertLess(time.monotonic() - t, 20)                  # before the fix: blocked until the escaped process exited
        self.assertFalse(r.ok)
        self.assertIn("left the process group", r.error)


class I7_OsSandboxIsLabelledRestricted(unittest.TestCase):
    def test_restrictions_are_named_in_every_record_and_report(self):
        self.assertGreaterEqual(len(RI.RESTRICTIONS), 6)
        for word in ("metadata", "port", "CODEX_HOME", "prompt injection", "memory", "setsid"):
            self.assertTrue(any(word in r for r in RI.RESTRICTIONS), word)
        st = {"profile": "quick", "source_revision": "x", "unit_basis": "u", "units": [], "results": {}, "criticism": {}, "packets": {},
              "log": [{"invocation_id": "inv-1", "isolation_class": "os-sandbox", "provenance": "orchestrator-launched", "ok": True}],
              "inventory": {"threat_model": {"status": "not provided"}, "limitations": []}, "estimate": {}, "budget": {}}
        self.assertIn("RESTRICTED", U.report(st))


class EstimatorChainModel(Base):
    def test_no_enabler_class_units_means_no_expected_chains(self):
        st = U.plan(self.repo, self.out, "standard")
        for u in st["units"]:
            u["attack_class"] = "general-review"
        e = B.estimate(st)
        self.assertEqual(e["stages"]["chain"]["expected"], 0)
        self.assertEqual(e["stages"]["chain"]["max"], __import__("alharazin_security.passes", fromlist=["x"]).CHAIN_CAP)
        self.assertFalse(e["calibration"]["validated"])

    def test_enabler_and_impact_units_give_expected_chains(self):
        st = U.plan(self.repo, self.out, "standard")
        classes = {u["attack_class"] for u in st["units"] if u.get("pass", "unit") == "unit"}
        self.assertTrue(classes & set(B.ENABLER_CLASSES) and classes & set(B.IMPACT_CLASSES), classes)
        self.assertGreater(B.estimate(st)["stages"]["chain"]["expected"], 0)


class N10_PythonCommentIsNotAnAppliedControl(unittest.TestCase):
    def test_commented_out_limiter_decorator_is_not_present(self):
        from alharazin_security import frameworks as F
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "requirements.txt"), "w") as fh:
            fh.write("fastapi==0.110.0\nslowapi==0.1.9\n")
        with open(os.path.join(d, "main.py"), "w") as fh:
            fh.write("from fastapi import FastAPI\napp = FastAPI()\n\n# TODO re-enable: @limiter.limit(\"5/minute\")\n"
                     "@app.get('/login')\ndef login():\n    return 1\n")
        st = F.scan(d)["matrix"]["fastapi"]["rate-limit"]["state"]
        self.assertNotEqual(st, "present")


if __name__ == "__main__":
    unittest.main()
