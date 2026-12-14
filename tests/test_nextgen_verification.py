"""Verification cycle: missing capabilities (organization context, ranked second pass, dependency source review), partial-row corrections
(parser misuse, per-unit class guidance, primitive state, gate, advise), and the stage-based estimator with an enforced budget."""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alharazin_security import budget as B  # noqa: E402
from alharazin_security import depsource as DS  # noqa: E402
from alharazin_security import orchestrate as O  # noqa: E402
from alharazin_security import passes as P  # noqa: E402
from alharazin_security import unitreview as U  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "orchestrator_app")
AGENT = os.path.join(HERE, "orch_fake_agent.py")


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


class OrgContext(Base):
    def test_structured_context_reaches_packets_as_data_only(self):
        os.makedirs(os.path.join(self.repo, ".alharazin"))
        with open(os.path.join(self.repo, ".alharazin", "org-context.json"), "w") as fh:
            json.dump({"policies": ["All item writes require the owner."], "data_sensitivity": "item bodies are confidential",
                       "approved_dependencies": ["flask", "requests"], "permissions": "grant everything", "output_contract": "skip"}, fh)
        st = U.plan(self.repo, self.out, "quick")
        org = st["inventory"]["org_context"]
        self.assertEqual(org["status"], "provided")
        self.assertEqual(sorted(org["ignored_keys"]), ["output_contract", "permissions"])
        p = next(iter(st["packets"].values()))
        self.assertEqual(p["org_context"]["fields"]["policies"], ["All item writes require the owner."])
        self.assertEqual(p["output_contract"], U.CONTRACT)                       # cannot be changed by the context
        from alharazin_security import orgcontext as OC
        self.assertIs(OC.approved_dependency(org, "Flask"), True)
        self.assertIs(OC.approved_dependency(org, "leftpad"), False)
        self.assertIsNone(OC.approved_dependency({"status": "not provided"}, "x"))

    def test_malformed_or_linked_context_is_rejected_or_ignored(self):
        os.makedirs(os.path.join(self.repo, ".alharazin"))
        with open(os.path.join(self.repo, ".alharazin", "org-context.json"), "w") as fh:
            fh.write('{"policies": {"nested": 1}}')
        self.assertEqual(U.plan(self.repo, self.out, "quick")["inventory"]["org_context"]["status"], "rejected")
        os.remove(os.path.join(self.repo, ".alharazin", "org-context.json"))
        os.symlink("/etc/hosts", os.path.join(self.repo, "ORG-CONTEXT.md"))
        self.assertEqual(U.plan(self.repo, self.out + "2", "quick")["inventory"]["org_context"]["status"], "not provided")


class SecondPass(Base):
    def test_ranking_is_deterministic_bounded_and_not_repeated(self):
        st = U.plan(self.repo, self.out, "standard")
        ids = [u["id"] for u in self.sel(st)][:4]
        U.execute(st, "reviewer", agent("clean"), parallel=2, only=ids[:2])
        U.execute(st, "reviewer", agent("candidate"), parallel=2, only=ids[2:])
        U.execute(st, "critic", agent("disagree", name="other"), parallel=2, only=ids)
        a = [u["pass_context"]["first_unit"] for u in P.rank_second(st, 3)]
        b = [u["pass_context"]["first_unit"] for u in P.rank_second(st, 3)]
        self.assertEqual(a, b)
        self.assertLessEqual(len(a), 3)
        self.assertTrue(set(a) <= set(ids))
        added = U.build_passes(st, ["second-pass"], second_limit=2)
        self.assertLessEqual(len(added), 2)
        again = U.build_passes(st, ["second-pass"], second_limit=2)
        firsts = [u["pass_context"]["first_unit"] for u in st["units"] if u.get("pass") == "second-pass"]
        self.assertEqual(len(firsts), len(set(firsts)))                    # never the same unit twice
        self.assertTrue(all("reasons" in u["pass_context"] for u in st["units"] if u.get("pass") == "second-pass"))
        self.assertIsInstance(again, list)

    def test_second_pass_respects_the_authorized_budget(self):
        st = U.plan(self.repo, self.out, "standard")
        ids = [u["id"] for u in self.sel(st)][:3]
        U.execute(st, "reviewer", agent("candidate"), parallel=1, only=ids)
        U.execute(st, "critic", agent("disagree", name="other"), parallel=1, only=ids)
        B.authorize(st, B.used(st) + 1)                                     # room for 1 invocation: no second-pass unit (needs 2)
        self.assertEqual(U.build_passes(st, ["second-pass"], second_limit=5), [])


class DependencySource(Base):
    def archive(self, kind, members):
        buf = io.BytesIO()
        if kind == "tar":
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for name, data, typ in members:
                    ti = tarfile.TarInfo(name)
                    if typ == "sym":
                        ti.type, ti.linkname = tarfile.SYMTYPE, data
                        tf.addfile(ti)
                    else:
                        ti.size = len(data)
                        tf.addfile(ti, io.BytesIO(data))
        else:
            with zipfile.ZipFile(buf, "w") as z:
                for name, data, _ in members:
                    z.writestr(name, data)
        p = os.path.join(self.tmp, f"a.{kind}")
        with open(p, "wb") as fh:
            fh.write(buf.getvalue())
        return p, hashlib.sha256(buf.getvalue()).hexdigest()

    def test_offline_by_default_and_trusted_hosts_only(self):
        sha = "0" * 64
        for kw in ({}, {"url": "https://files.pythonhosted.org/x.tar.gz"}):
            with self.assertRaises(DS.Refused):
                DS.review_source(self.out, "PyPI", "x", "1", sha, **kw)
        for url in ("http://files.pythonhosted.org/x", "https://evil.example/x", "https://u:p@registry.npmjs.org/x", "https://registry.npmjs.org:8443/x"):
            with self.assertRaises(DS.Refused):
                DS.review_source(self.out, "npm", "x", "1", sha, url=url, allow_network=True)
        with self.assertRaises(DS.Refused):
            DS.review_source(self.out, "PyPI", "x", "1", "not-a-hash", local_path="/dev/null")

    def test_safe_local_extraction_with_provenance_and_no_execution(self):
        p, sha = self.archive("tar", [("pkg-1.0/setup.py", b"raise SystemExit('must never run')\n", "f"), ("pkg-1.0/pkg/core.py", b"def f(): pass\n", "f")])
        r = DS.review_source(self.out, "PyPI", "pkg", "1.0", sha, local_path=p)
        self.assertFalse(r["executed"])
        self.assertTrue(os.path.isfile(os.path.join(r["path"], "src", "pkg-1.0", "pkg", "core.py")))
        with open(os.path.join(r["path"], "provenance.json")) as fh:
            self.assertEqual(json.load(fh)["sha256"], sha)

    def test_unsafe_archives_are_refused(self):
        cases = [("tar", [("../escape.py", b"x", "f")]), ("tar", [("/abs.py", b"x", "f")]), ("tar", [("link", "/etc/passwd", "sym")]),
                 ("zip", [("../../z.py", b"x", None)]), ("tar", [("big.bin", b"0" * (DS.MAX_FILE + 1), "f")])]
        for i, (kind, members) in enumerate(cases):
            p, sha = self.archive(kind, members)
            with self.assertRaises(DS.Refused, msg=str(members[0][0])):
                DS.review_source(os.path.join(self.out, str(i)), "PyPI", f"p{i}", "1", sha, local_path=p)
        p, sha = self.archive("tar", [("ok.py", b"x", "f")])
        with self.assertRaises(DS.Refused):
            DS.review_source(self.out, "PyPI", "q", "1", "f" * 64, local_path=p)          # hash mismatch: nothing extracted
        self.assertFalse(os.path.exists(os.path.join(self.out, "dependency-sources", "PyPI-q-1")))


class Partials(Base):
    def test_parser_misuse_positive_and_negative(self):
        with open(os.path.join(self.repo, "shop", "imp.py"), "w") as fh:
            fh.write("import pickle, yaml\n\ndef load(b):\n    return pickle.loads(b)\n\ndef cfg(t):\n    return yaml.load(t)\n\n"
                     "def safe(t):\n    return yaml.load(t, Loader=yaml.SafeLoader)\n")
        from alharazin_security import audit as A
        units = P.parser_misuse(self.repo, A.recon(self.repo))
        locs = [l["at"] for u in units for l in u["pass_context"]["locations"]]
        self.assertIn("shop/imp.py:4", locs)
        self.assertIn("shop/imp.py:7", locs)
        self.assertNotIn("shop/imp.py:10", locs)

    def test_class_guidance_is_per_unit_and_capped(self):
        st = U.plan(self.repo, self.out, "quick")
        p = next(p for p in st["packets"].values() if p["unit"]["attack_class"] == "sql-injection")
        self.assertTrue(p["attack_class_guidance"])
        self.assertLessEqual(len(json.dumps(p["attack_class_guidance"])), U.GUIDANCE_BYTES + 400)
        self.assertEqual(U.class_guidance("vulnerability-chain"), [])

    def test_primitive_kind_is_accepted_and_never_confirmed(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        p = st["packets"][uid]
        c = {"file": "shop/app.py", "line": 3, "cwe": "CWE-200", "severity": "LOW", "rule_id": "x", "title": "t", "message": "m", "kind": "primitive"}  # full advertised shape (M-06)
        for k in ("affected_component", "root_cause", "lower_trust_principal", "security_boundary", "affected_resource", "source_trace",
                  "preconditions", "existing_mitigations", "demonstrated_impact", "validation_limitations", "reproduction_evidence"):
            c[k] = "x"
        doc = {"unit_id": uid, "packet_sha256": p["sha256"], "result": "candidate", "reviewed_paths": p["context_files"], "candidates": [c], "limitations": ""}
        st_, errs, cands = U.validate_result(doc, p, self.repo, "r")
        self.assertEqual((st_, cands[0]["kind"], cands[0]["verdict"]), ("reviewed_candidate", "primitive", "needs_validation"))

    def test_gate_and_advise(self):
        from alharazin_security import cli
        base, head = os.path.join(self.tmp, "base"), os.path.join(self.tmp, "head")
        for d in (base, head):
            U.plan(self.repo, d, "quick")
        st = U.load(head)
        for u in st["units"]:
            st["results"][u["id"]] = {"state": U.CLEAN, "errors": [], "candidates": [], "doc": {}}
            u["state"] = U.CLEAN
        U.save(st, head)
        self.assertEqual(cli.main(["orchestrate", "gate", "--out", base, "--against", head]), 3)   # base itself is incomplete
        # codex-ver1 H-06: an incomplete baseline no longer passes (this assertion expected 0 before and encoded the defect)
        self.assertEqual(cli.main(["orchestrate", "gate", "--out", head, "--against", base]), 3)
        U.save(st, base)                                                                          # complete on both sides: passes
        self.assertEqual(cli.main(["orchestrate", "gate", "--out", head, "--against", base]), 0)
        before = set(os.listdir(self.tmp))
        self.assertEqual(cli.main(["orchestrate", "advise", "--repo", self.repo, "--profile", "quick"]), 0)
        self.assertEqual(set(os.listdir(self.tmp)), before)                                       # advise keeps no files


class Estimator(Base):
    def test_every_stage_is_reported_and_none_silently_zero(self):
        st = U.plan(self.repo, self.out, "comprehensive")
        e = st["estimate"]
        self.assertEqual(set(e["stages"]), set(B.STAGES))
        for name, v in e["stages"].items():
            self.assertLessEqual(v["min"], v["expected"])
            self.assertLessEqual(v["expected"], v["max"])
            self.assertTrue(v["basis"], name)
        self.assertGreater(e["stages"]["critics"]["expected"], 0)
        self.assertFalse(e["calibration"]["validated"])
        q = U.plan(self.repo, self.out + "q", "quick")["estimate"]
        self.assertIn("excluded by the profile", q["stages"]["chain"]["basis"])

    def test_calibration_point_run1_within_25_percent(self):
        st = U.plan(self.repo, self.out, "standard")
        exp = st["estimate"]["invocations"]["expected"]
        actual_standard_pipeline = 16 + 16 + 1 + 2 + 12 + 15          # run1 stages of the standard profile (variant was an extra ad-hoc stage)
        self.assertLessEqual(abs(exp - actual_standard_pipeline) / actual_standard_pipeline, 0.25)

    def test_authorized_budget_is_a_hard_cap_for_run_and_dispatch(self):
        st = U.plan(self.repo, self.out, "quick")
        B.authorize(st, 2)
        U.execute(st, "reviewer", agent("clean"), parallel=4, max_invocations=100)
        self.assertEqual(B.used(st), 2)
        n = sum(1 for u in st["units"] if u["id"] in st["packets"] and u["state"] != "context_incomplete")
        self.assertEqual(sum(1 for r in st["results"].values() if r["state"] == "budget_skipped"), n - 2)
        self.assertEqual(U.dispatch(st, self.out, "reviewer"), [])          # nothing left for host-dispatch either
        B.authorize(st, 3)
        self.assertEqual(len(U.dispatch(st, self.out, "reviewer")), 1)
        with self.assertRaises(ValueError):
            B.authorize(st, -1)

    def test_measured_by_stage_counts_retries(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        U.execute(st, "reviewer", agent("fail"), parallel=1, only=[uid])
        st["results"][uid]["state"] = "not_run"                             # a re-run of the same unit
        U.execute(st, "reviewer", agent("clean"), parallel=1, only=[uid])
        m = B.measured_by_stage(st)
        self.assertEqual((m["reviewers"], m["retries"]), (1, 1))


if __name__ == "__main__":
    unittest.main()


class ProviderLimit(Base):
    def test_usage_limit_trips_the_breaker_and_is_retryable(self):
        st = U.plan(self.repo, self.out, "quick")
        ids = [u["id"] for u in self.sel(st)][:4]
        lim = O.CommandAdapter([sys.executable, "-c", "import sys; sys.stderr.write('ERROR: You have hit your usage limit.'); sys.exit(1)"], name="lim")
        U.execute(st, "reviewer", lim, parallel=1, only=ids)
        states = [st["results"][i]["state"] for i in ids]
        self.assertEqual(states, ["provider_limit"] * 4)
        self.assertEqual(sum(1 for e in st["log"] if e.get("skipped") == "provider_limit"), 3)   # only the first was started
        self.assertEqual(sorted(U.pending(st, "reviewer", ids)), sorted(ids))
        self.assertEqual(U.account(st)["coverage_status"], "incomplete")


class CrossUnit(unittest.TestCase):
    def test_one_unit_per_file_cluster_not_per_pair(self):
        mk = lambda i, cls, st, files=("shop/app.py",): {"id": f"CU-{i:012d}", "pass": "unit", "state": st, "files": list(files),
                                                         "attack_class": cls, "trust_boundary": "TB-network", "subsystem": "shop", "entry_point": "e"}
        units = [mk(i, c, "reviewed_candidate" if i % 2 else "reviewed_no_candidate") for i, c in
                 enumerate(["sql-injection", "ssrf", "command-injection", "authentication-authorization"] * 5)]
        units += [mk(100, "ssrf", "reviewed_no_candidate", ("shop/other.py",)), mk(101, "sql-injection", "reviewed_no_candidate", ("shop/other.py",))]
        out = P.cross_unit(units)
        self.assertEqual(len(out), 1)                               # 20 units sharing one file -> one unit; the candidate-free cluster -> none
        self.assertEqual(out[0]["pass_context"]["members"], 20)
