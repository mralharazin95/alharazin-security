"""Release restrictions (FINAL_RELEASE_BLOCKERS G5, G7; H-05 in PARITY_MATRIX_VER2 round 3).

G5: the controller, the verifier and the coding agent run as the same OS user, so a hostile same-user agent can read the MAC/evidence key and
forge a passing verdict, ledger or record. Every output of fix, fix-check, verify-repair, runner serve/verify, bind-evidence, sign-run-metadata,
approve-test (and the repair attestation) carries a machine-readable "trust" field and a human line saying so; verify-repair never prints a
bare VERIFIED/OK headline.
G7: every estimate says it is experimental, unverified (states the measured error) and not for budget authorization, in JSON and in text."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from alharazin_security import _io  # noqa: E402
from alharazin_security import attest as AT  # noqa: E402
from alharazin_security import budget as B  # noqa: E402
from alharazin_security import evidence as E  # noqa: E402
from alharazin_security import runner as RN  # noqa: E402
from alharazin_security import unitreview as U  # noqa: E402
from alharazin_security.cli import main  # noqa: E402
import test_evidence as TE  # noqa: E402  (modules, not classes: their tests must not be collected again here)
import test_fix as TF  # noqa: E402
import test_fix_check as TFC  # noqa: E402
import test_runner as TR  # noqa: E402

TRUST = {"level": "same-user-restricted"}


def captured(fn, *a, **k):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        r = fn(*a, **k)
    return r, out.getvalue(), err.getvalue()


class TrustMixin:
    def assertTrust(self, obj):
        t = obj.get("trust")
        self.assertIsInstance(t, dict, obj.keys())
        self.assertEqual(t.get("level"), "same-user-restricted")
        self.assertIn("H-05", t.get("reason", ""))
        self.assertIn("same OS user", t.get("reason", ""))

    def assertHumanLine(self, text):
        self.assertIn(E.SAME_USER_NOTE, text)
        for w in ("same OS user", "not tamper-proof", "human review required"):
            self.assertIn(w, E.SAME_USER_NOTE)


class Constants(TrustMixin, unittest.TestCase):
    def test_single_trust_definition(self):
        self.assertTrust({"trust": E.SAME_USER_TRUST})
        self.assertEqual(E.trust(), E.SAME_USER_TRUST)
        self.assertIsNot(E.trust(), E.SAME_USER_TRUST)          # a copy: a caller can never edit the shared definition


class FixCheckOutputs(TrustMixin, unittest.TestCase):
    setUp, agent_branch, run_check = TFC.FixCheck.setUp, TFC.FixCheck.agent_branch, TFC.FixCheck.run_check

    def test_accepted_verdict_report_and_console_are_restricted(self):
        self.agent_branch({"app.py": TFC.GOOD})
        (rc, res), out, err = captured(self.run_check)
        self.assertEqual(rc, 0, res)
        self.assertTrue(res["verdict"].startswith("REPAIR GATE ACCEPTED (scope:"), res["verdict"])   # pinned prefix kept
        self.assertTrue(res["verdict"].endswith("human review required"), res["verdict"])
        self.assertIn(E.SAME_USER_NOTE, res["verdict"])
        self.assertTrust(res)
        self.assertHumanLine(out + err)

    def test_verify_repair_text_and_json_have_no_bare_verified_headline(self):
        self.agent_branch({"app.py": TFC.GOOD})
        rc, res = self.run_check()
        self.assertEqual(rc, 0, res)
        rp = os.path.join(self.out, "fix-check", "fix-check-report.json")
        rc2, out, err = captured(main, ["verify-repair", rp, "--repo", self.repo])
        self.assertEqual(rc2, 0, out + err)
        head = out.splitlines()[0]
        self.assertNotRegex(head, r"\b(VERIFIED|OK|verified)\b")
        self.assertIn(E.SAME_USER_NOTE, head)
        rc3, js, _ = captured(main, ["verify-repair", rp, "--repo", self.repo, "--json"])
        self.assertEqual(rc3, 0)
        self.assertTrust(json.loads(js))


class FixOutputs(TrustMixin, unittest.TestCase):
    setUp, agent, run_fix = TF.FixTests.setUp, TF.FixTests.agent, TF.FixTests.run_fix

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def test_accepted_fix_verdict_report_console_and_pr_body_are_restricted(self):
        (rc, res), out, err = captured(self.run_fix, "good")
        self.assertEqual(rc, 0, res)
        self.assertTrue(res["verdict"].startswith("repair gate passed (scope:"), res["verdict"])
        self.assertTrue(res["verdict"].endswith("human review required"), res["verdict"])
        self.assertIn(E.SAME_USER_NOTE, res["verdict"])
        self.assertTrust(res)
        self.assertHumanLine(out + err)
        from alharazin_security.repair import pr_body
        self.assertHumanLine(pr_body(res))


class EvidenceCommands(TrustMixin, TE.Fx):
    KEY = b"k" * 32

    def test_sign_run_metadata_approve_test_and_bind_evidence(self):
        rec, _, err = captured(self.approve, self.KEY)
        self.assertTrust(rec)
        self.assertHumanLine(err)
        self.assertTrust(_io.jload(os.path.join(self.store, "run-metadata.json")))
        self.assertEqual(E.check_approval(os.path.realpath(self.store), {"test_file_hash": rec["test_file_hash"], "commit_sha": rec["commit_sha"]},
                                          TE.FP, TE.RUN, self.KEY, strict_provenance=True), [])     # still signed and accepted
        r = self.record()
        f = dict(standard_id="s", standard_version="1", requirement_id="r", scope="x", expected_outcome="boundary_violated",
                 relation="violates", assessment_id="a")
        b, _, err = captured(E.create_binding, self.store, self.KEY, r["evidence_id"], TE.RUN, **f)
        self.assertTrust(b)
        self.assertHumanLine(err)
        self.assertEqual(E.check_binding(self.store, b["binding_id"], r["evidence_id"], TE.RUN, self.KEY, f), [])

    def test_cli_sign_run_metadata_says_restricted(self):
        p = os.path.join(self.store, "meta.json")
        _io.jdump({"invocations": []}, p, "w")
        k = os.path.join(self.base, "key")
        _io.owrite("k" * 32, k, "w")
        os.chmod(k, 0o600)
        rc, out, err = captured(main, ["sign-run-metadata", p, "--key-file", k])
        self.assertEqual(rc, 0)
        self.assertHumanLine(out + err)


class Attestation(TrustMixin, unittest.TestCase):
    def test_repair_attestation_carries_trust(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        repo = os.path.join(d, "r")
        os.makedirs(repo)
        TE.git(repo, "init", "-q", "-b", "main")
        _io.owrite("v = 1\n", os.path.join(repo, "a.py"), "w")
        TE.git(repo, "add", "-A"); TE.git(repo, "commit", "-qm", "base")
        base = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        TE.git(repo, "switch", "-qc", "fix")
        _io.owrite("v = 2\n", os.path.join(repo, "a.py"), "w")
        TE.git(repo, "commit", "-qam", "fix")
        res = {"branch": "fix", "base": base, "rounds": [], "ledger": None}
        p = AT.issue(res, types.SimpleNamespace(), repo, "run-1", ["f1"], [], b"k" * 32, "exec-1", out_dir=os.path.join(d, "o"))
        self.assertTrust(_io.jload(p))


class Runner(TrustMixin, TR.Base):
    def test_signed_result_and_console_are_restricted(self):
        self.drop()
        cfg = self.cfg()
        res, _, err = captured(self.serve, cfg)
        [r] = res.values()
        self.assertEqual(r["status"], "completed", r)
        self.assertTrust(r)
        self.assertTrue(RN.check(self.kb(), r))                     # the trust field is inside the signed body
        self.assertHumanLine(err)
        (ok, probs), _, err = captured(RN.verify_audit, self.ev, self.kb(), cfg.last_head)
        self.assertTrue(ok, probs)
        self.assertHumanLine(err)


class Estimator(unittest.TestCase):
    LABEL = "experimental, unverified (leave-one-run-out error on 3 recorded runs: invocations up to 98%, wall time up to 35%); not for budget authorization"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(os.path.join(HERE, "fixtures", "orchestrator_app"), self.repo)

    def test_estimate_is_labelled_in_json_and_text(self):
        self.assertEqual(B.EXPERIMENTAL_LABEL, self.LABEL)
        st = U.plan(self.repo, os.path.join(self.tmp, "out"), "quick")
        self.assertEqual(st["estimate"]["label"], self.LABEL)
        self.assertEqual(U.estimate(st)["label"], self.LABEL)
        self.assertIn(self.LABEL, U.advice_text(st))
        rep = U.report(st)
        est = rep[rep.index("## Estimate vs measured"):]
        self.assertIn(self.LABEL, est.split("\n## ")[0])


if __name__ == "__main__":
    unittest.main()
