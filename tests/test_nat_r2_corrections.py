"""NAT-R2-01..R2-08 regression tests (owner native round-2 findings). Each test FAILS on commit 4e71c90 before its fix
(recorded in docs/remediation/NAT_R2_01_08_fail_before.txt) and passes after. Fixture/unit level only: nothing here
proves host (Claude Code) behavior; that needs the owner-run native round 3."""
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from alharazin_security import _io
from alharazin_security import adapters as AD  # noqa: E402
from alharazin_security import audit as AU  # noqa: E402
from alharazin_security import auditemit as AE  # noqa: E402
from alharazin_security import auditio as A  # noqa: E402
from alharazin_security import findings as F  # noqa: E402
from alharazin_security import provenance as PV  # noqa: E402
from alharazin_security import scan as S  # noqa: E402
from alharazin_security.standards import load_data, tag  # noqa: E402

CAND = {
    "audit": {"target": "repo", "started_at": "2026-12-03T16:00:00+03:00", "source_ref": "abc", "validation_environment": "none", "hunted_cwes": [862]},
    "candidates": [{
        "file": "a.py", "line": 1, "cwe": "CWE-862", "severity": "high", "rule_id": "missing-authz", "title": "No check", "message": "m",
        "evidence": {"reasoning": "r", "reproduction_evidence": "none yet", "validation_limitations": "code reading only", "affected_component": "f()"},
        "verifier": {"verdict": "needs_validation", "notes": "n"}}],
}

CAND_TEXT = """audit.target: repo
audit.started-at: 2026-12-03T16:00:00+03:00
audit.source-ref: abc
audit.validation-environment: none
audit.hunted-cwes: 862
== candidate
file: a.py
line: 1
cwe: CWE-862
severity: high
rule-id: missing-authz
title: No check
message: m
evidence.reasoning: r
evidence.reproduction-evidence: none yet
evidence.validation-limitations: code reading only
evidence.affected-component: f()
verifier-verdict: needs_validation
verifier-notes: n
"""

REVIEW = {
    "schema": "sdi-audit-reviews/1",
    "reviews": [{
        "id": "scan-f-1", "severity": "LOW", "severity_reason": "internal tool, not reachable",
        "message": "reviewed",
        "evidence": {"reasoning": "read the code", "reproduction_evidence": "none", "validation_limitations": "static only"},
        "verifier": {"verdict": "needs_validation", "reviewer_id": "reviewer-2"}}],
}

FAKE_SEMGREP = """#!/usr/bin/env python3
import json, os, sys
if "--version" in sys.argv:
    print("semgrep 1.0.0")
    sys.exit(0)
log = os.environ.get("FAKE_SEMGREP_LOG")
if log and "scan" in sys.argv:
    json.dump({"argv": sys.argv[1:]}, open(log, "w"))
out = sys.argv[sys.argv.index("-o") + 1]
json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}}, "results": []}]}, open(out, "w"))
sys.exit(0)
"""


def git(repo, *a):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t"] + list(a), cwd=repo, check=True, capture_output=True)


def git_repo(path):
    os.makedirs(path, exist_ok=True)
    git(path, "init")
    with open(os.path.join(path, "a.py"), "w") as fh:
        fh.write("def f(x):\n    return x\n")
    git(path, "add", ".")
    git(path, "commit", "-m", "init")
    return path


def scan_doc(fid="scan-f-1", file="ledgerlite/tools.py", line=11, cwe="CWE-89"):
    return {
        "schema": "sdi-findings/1",
        "run": {"sdi_drift": "0.x", "target": "repo", "source_ref": "abc123", "input_hash": "deadbeef",
                "scan_root": "ledgerlite", "repo_root": "/r"},
        "tools": [{"tool": "semgrep", "category": "sast", "status": "ok", "version": "1.0", "command": "semgrep scan",
                   "ruleset_hash": "rh", "config_hash": "ch", "rules_total": 1, "finding_count": 1, "duration_s": 0.1,
                   "note": "", "cwe_coverage": [89]}],
        "findings": [{"id": fid, "tool": "semgrep", "category": "sast", "rule_id": "r.sqli", "cwe": cwe, "severity": "HIGH",
                      "file": file, "line": line, "message": "sql injection", "verdict": "needs_validation", "corroborated_by": [],
                      "owasp_top10_2021": [], "owasp_top10_2025": [], "cwe_top25_2025": False, "evidence": {}, "triage_reason": ""}],
        "coverage_gaps": [],
        "metrics": {},
    }


def review_for(fid, **kw):
    r = copy.deepcopy(REVIEW)
    r["reviews"][0].update(kw)
    r["reviews"][0]["id"] = fid
    return r


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.mkdir(self.repo)
        with open(os.path.join(self.repo, "a.py"), "w") as fh:
            fh.write("def f(x):\n    return x\n")

    def submit(self, doc=None, kind="candidates", fmt="json", repo=None):
        data = json.dumps(doc if doc is not None else CAND).encode() if fmt == "json" else doc.encode()
        return A.submit(repo or self.repo, kind, data, fmt=fmt)

    def audit_out(self, name):
        return os.path.join(self.repo, "sdi-drift-out", "audit", name)


# --- NAT-R2-01 provenance -----------------------------------------------------------------------------------------------------------

class R201Provenance(Base):
    def test_git_head_matches_rev_parse(self):
        git_repo(self.repo)
        sha, dirty = PV.git_head(self.repo)
        real = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True, text=True).stdout.strip()
        self.assertEqual(sha, real)
        self.assertFalse(dirty)

    def test_dirty_ignores_own_output_dir_only(self):
        git_repo(self.repo)
        os.makedirs(os.path.join(self.repo, "sdi-drift-out", "audit"))
        _io.owrite("{}", os.path.join(self.repo, "sdi-drift-out", "audit", "candidates.json"), "w")
        self.assertEqual(PV.git_head(self.repo), (PV.git_head(self.repo)[0], False))
        _io.owrite("x = 1\n", os.path.join(self.repo, "b.py"), "w")
        self.assertTrue(PV.git_head(self.repo)[1])

    def test_non_git_dir_is_an_explicit_unknown(self):
        sha, dirty = PV.git_head(self.repo)
        self.assertEqual((sha, dirty), ("", None))
        self.assertEqual(PV.ref_display({"git_head": "", "git_dirty": None}), "unknown (not a git repository)")

    def test_source_hash_follows_recon_scope(self):
        git_repo(self.repo)
        h1 = PV.source_hash(self.repo)
        os.makedirs(os.path.join(self.repo, "sdi-drift-out"))
        _io.owrite("run output", os.path.join(self.repo, "sdi-drift-out", "x.txt"), "w")
        self.assertEqual(PV.source_hash(self.repo), h1)  # own output is not source
        _io.owrite("y = 2\n", os.path.join(self.repo, "a.py"), "a")
        self.assertNotEqual(PV.source_hash(self.repo), h1)

    def test_merge_carries_input_provenance_and_report_shows_it(self):
        audit_doc, _, _ = AE.build_document(CAND, {})
        merged = F.merge_docs([audit_doc, scan_doc()], {})
        runs = merged["run"]["input_runs"]
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0]["target"], "repo")
        self.assertEqual(runs[1]["source_ref"], "abc123")
        text = S.render_report(merged)
        self.assertIn("Provenance of merged inputs", text)
        self.assertIn("abc123", text)
        self.assertIn("ledgerlite", text)  # scan scope of the input run

    def test_input_without_provenance_is_listed_missing(self):
        audit_doc, _, _ = AE.build_document(CAND, {})
        bare = scan_doc()
        bare["run"] = {}
        text = S.render_report(F.merge_docs([audit_doc, bare], {}))
        self.assertIn("provenance missing", text)

    def test_audit_report_records_real_identity_and_flags_mismatch(self):
        git_repo(self.repo)
        real = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True, text=True).stdout.strip()
        bad = copy.deepcopy(CAND)
        bad["audit"]["source_ref"] = "0" * 40
        self.submit(bad)
        r = A.report(self.repo, provenance=PV.collect(self.repo), stdout_only=True)
        self.assertIn("MISMATCH", r["report_text"])
        self.assertIn("0" * 40, r["report_text"])  # the claim is reported, not overwritten
        self.assertIn(real, r["report_text"])      # and the real HEAD is measured and shown
        doc = json.loads(_io.oread(self.audit_out("candidates.json"), "rb").decode())
        self.assertEqual(doc["audit"]["source_ref"], "0" * 40)  # input never modified

    def test_audit_report_non_git_says_unknown(self):
        self.submit()
        r = A.report(self.repo, provenance=PV.collect(self.repo), stdout_only=True)
        self.assertIn("unknown (not a git repository)", r["report_text"])


# --- NAT-R2-02 canonical paths ------------------------------------------------------------------------------------------------------

class _FakeAdapter(AD.Adapter):
    name, category, binary = "fake", "sast", "definitely-not-a-real-binary"

    def run(self, src, workdir, timeout=900):
        run = F.ToolRun(self.name, self.category, status="ok", version="1", finding_count=1)
        f = F.NFinding(F.make_id("fake", "r.x", "tools.py", "1:m"), "fake", "sast", "r.x", "CWE-89", "HIGH", "tools.py", 1, "m")
        return run, [f]


class R202CanonicalPaths(Base):
    def test_scan_of_subdirectory_yields_repo_relative_paths(self):
        git_repo(self.repo)
        os.mkdir(os.path.join(self.repo, "ledgerlite"))
        _io.owrite("x = 1\n", os.path.join(self.repo, "ledgerlite", "tools.py"), "w")
        with mock.patch.dict(S.REGISTRY, {"fake": _FakeAdapter}):
            doc = S.scan(os.path.join(self.repo, "ledgerlite"), tools=["fake"])
        self.assertEqual(doc["findings"][0]["file"], "ledgerlite/tools.py")
        self.assertEqual(doc["run"]["scan_root"], "ledgerlite")
        self.assertEqual(doc["run"]["repo_root"], os.path.realpath(self.repo))
        self.assertEqual(doc["run"]["paths"], "relative to repo_root")
        self.assertIn("scan scope: `ledgerlite`", S.render_report(doc))

    def test_nested_scan_roots(self):
        git_repo(self.repo)
        os.makedirs(os.path.join(self.repo, "a", "b"))
        _io.owrite("x = 1\n", os.path.join(self.repo, "a", "b", "x.py"), "w")
        with mock.patch.dict(S.REGISTRY, {"fake": _FakeAdapter}):
            doc = S.scan(os.path.join(self.repo, "a", "b"), tools=["fake"])
        self.assertEqual(doc["run"]["scan_root"], "a/b")
        self.assertEqual(doc["findings"][0]["file"], "a/b/tools.py")

    def test_manual_and_scanner_corroborate_after_canonicalization(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0].update(file="ledgerlite\\tools.py", line=10, cwe="CWE-89")  # Windows separators, adjacent line
        audit_doc, _, _ = AE.build_document(A.validate_candidates(c), {})
        merged = F.merge_docs([audit_doc, scan_doc()], {})
        by_tool = {f["tool"]: f for f in merged["findings"]}
        self.assertEqual(by_tool["sdi-drift-audit"]["file"], "ledgerlite/tools.py")
        self.assertIn("semgrep", by_tool["sdi-drift-audit"]["corroborated_by"])
        self.assertIn("sdi-drift-audit", by_tool["semgrep"]["corroborated_by"])

    def test_missing_canonical_path_is_flagged_and_kept(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0]["file"] = "ghost.py"
        self.submit(c)
        A.report(self.repo, provenance=PV.collect(self.repo))
        doc = _io.jload(self.audit_out("findings.json"))
        ghost = [f for f in doc["findings"] if f["file"] == "ghost.py"]
        self.assertEqual(len(ghost), 1)  # kept, not dropped
        self.assertTrue(ghost[0]["evidence"].get("file_missing"))

    def test_traversal_and_absolute_paths_refused(self):
        for bad in ("../x.py", "/abs/x.py", "a/../../x.py", "C:\\\\x.py"):
            c = copy.deepcopy(CAND)
            c["candidates"][0]["file"] = bad
            with self.assertRaises(A.AuditIOError):
                A.validate_candidates(c)


# --- NAT-R2-03 reviews --------------------------------------------------------------------------------------------------------------

class R203Reviews(Base):
    def _repo_with_scan(self):
        self.submit()
        out_root = os.path.join(self.repo, "sdi-drift-out")
        os.makedirs(out_root, exist_ok=True)
        _io.jdump(scan_doc(), os.path.join(out_root, "findings.json"), "w")
        return scan_doc()

    def test_validate_reviews_rejects_confirmed(self):
        r = review_for("scan-f-1")
        r["reviews"][0]["verifier"]["verdict"] = "confirmed"
        with self.assertRaises(A.AuditIOError):
            A.validate_reviews(r)

    def test_validate_reviews_rejects_unknown_key_and_empty_fields(self):
        r = review_for("scan-f-1", bogus=1)
        with self.assertRaises(A.AuditIOError):
            A.validate_reviews(r)
        r = review_for("scan-f-1")
        r["reviews"][0]["evidence"]["reasoning"] = ""
        with self.assertRaises(A.AuditIOError):
            A.validate_reviews(r)
        r = review_for("scan-f-1")
        r["reviews"].append(copy.deepcopy(r["reviews"][0]))  # duplicate id
        with self.assertRaises(A.AuditIOError):
            A.validate_reviews(r)

    def test_validate_reviews_severity_needs_reason(self):
        r = review_for("scan-f-1")
        del r["reviews"][0]["severity_reason"]
        with self.assertRaises(A.AuditIOError):
            A.validate_reviews(r)

    def test_submit_review_writes_the_fixed_file(self):
        self.submit()  # reviews are bound to the candidates run they review (TR-3)
        res = A.submit(self.repo, "review", json.dumps(REVIEW).encode())
        self.assertTrue(res["written"])
        self.assertEqual(res["file"], "sdi-drift-out/audit/reviews.json")
        stored = _io.jload(self.audit_out("reviews.json"))
        self.assertEqual(stored["schema"], A.REVIEW_SCHEMA)
        self.assertEqual(stored.get("against", {}).get("started_at"), CAND["audit"]["started_at"])

    def test_submit_review_without_candidates_is_refused(self):
        with self.assertRaises(A.AuditIOError):
            A.submit(self.repo, "review", json.dumps(REVIEW).encode())

    def test_report_applies_review_and_preserves_scanner_raw(self):
        raw_doc = self._repo_with_scan()
        self.submit(REVIEW, kind="review")
        A.report(self.repo, provenance=PV.collect(self.repo))
        doc = _io.jload(self.audit_out("findings.json"))
        f = [x for x in doc["findings"] if x["id"] == "scan-f-1"]
        self.assertEqual(len(f), 1)
        f = f[0]
        self.assertEqual(f["severity"], "LOW")
        self.assertEqual(f["evidence"]["severity_original"], "HIGH")
        self.assertEqual(f["evidence"]["severity_reviewed"], "LOW")
        self.assertEqual(f["evidence"]["severity_reason"], "internal tool, not reachable")
        self.assertEqual(f["scanner_raw"], raw_doc["findings"][0])  # byte-identical scanner record
        self.assertEqual(f["evidence"]["review"]["evidence"]["reasoning"], "read the code")
        self.assertNotEqual(f["verdict"], "confirmed")

    def test_review_unknown_id_fails_closed(self):
        self._repo_with_scan()
        self.submit(review_for("no-such-finding"), kind="review")
        with self.assertRaises(A.AuditIOError):
            A.report(self.repo, provenance=PV.collect(self.repo))

    def test_review_reject_sets_triage_reason(self):
        self._repo_with_scan()
        r = review_for("scan-f-1")
        del r["reviews"][0]["severity"]
        del r["reviews"][0]["severity_reason"]
        r["reviews"][0]["verifier"] = {"verdict": "rejected", "reject_reason": "not exploitable: constant-folded"}
        self.submit(r, kind="review")
        A.report(self.repo, provenance=PV.collect(self.repo))
        doc = _io.jload(self.audit_out("findings.json"))
        f = [x for x in doc["findings"] if x["id"] == "scan-f-1"][0]
        self.assertEqual(f["verdict"], "rejected")
        self.assertEqual(f["triage_reason"], "not exploitable: constant-folded")

    def test_review_cannot_confirm_even_with_claimed_evidence(self):
        self._repo_with_scan()
        r = review_for("scan-f-1")
        r["reviews"][0]["evidence"]["evidence_status"] = "verified"
        r["reviews"][0]["evidence"]["evidence_id"] = "ev-forged"
        self.submit(r, kind="review")
        A.report(self.repo, provenance=PV.collect(self.repo))
        doc = _io.jload(self.audit_out("findings.json"))
        self.assertFalse(any(f["verdict"] == "confirmed" for f in doc["findings"]))


# --- NAT-R2-04 scope enforcement ----------------------------------------------------------------------------------------------------

class R204Scope(Base):
    def _tree(self):
        os.makedirs(os.path.join(self.repo, ".claude", "skills", "alharazin-security-audit", "scripts"))
        os.makedirs(os.path.join(self.repo, ".claude", "skills", "alharazin-security-audit-demo"))
        os.makedirs(os.path.join(self.repo, ".claude", "commands"))
        os.makedirs(os.path.join(self.repo, "sdi-drift-out", "audit"))
        _io.owrite("x = 1\n", os.path.join(self.repo, ".claude", "skills", "alharazin-security-audit", "scripts", "emit_findings.py"), "w")
        _io.owrite("x = 1\n", os.path.join(self.repo, ".claude", "skills", "alharazin-security-audit-demo", "x.py"), "w")
        _io.owrite("y\n", os.path.join(self.repo, ".claude", "commands", "y.md"), "w")
        _io.owrite("{}\n", os.path.join(self.repo, "sdi-drift-out", "audit", "candidates.json"), "w")

    def test_recon_excludes_own_output_and_skills_and_is_stable(self):
        self._tree()
        a1 = AU.recon(self.repo)
        a2 = AU.recon(self.repo)
        self.assertEqual(a1["file_count"], a2["file_count"])  # second run does not grow
        self.assertEqual(a1["file_count"], 3)  # a.py, demo skill file, user command; not own output or installed skills
        rules = {e["path"]: e["rule"] for e in a1["scope"]["excluded"]}
        self.assertEqual(rules.get("sdi-drift-out"), "sdi-drift-own-output")
        self.assertEqual(rules.get(".claude/skills/alharazin-security-audit"), "sdi-drift-own-installed-skill")
        self.assertTrue(all(e["files"] >= 1 for e in a1["scope"]["excluded"]))
        self.assertIn("## Scope exclusions", AU.architecture_markdown(a1))

    def test_user_excludes_are_recorded(self):
        self._tree()
        os.makedirs(os.path.join(self.repo, "docs-internal"))
        _io.owrite("x\n", os.path.join(self.repo, "docs-internal", "f.txt"), "w")
        arch = AU.recon(self.repo, exclude=["docs-internal"])
        rules = {e["path"]: e["rule"] for e in arch["scope"]["excluded"]}
        self.assertEqual(rules.get("docs-internal"), "user-exclude:docs-internal")
        self.assertEqual(arch["scope"]["user_excludes"], ["docs-internal"])
        arch2 = AU.recon(self.repo, exclude=["docs-internal"], default_excludes=False)
        self.assertNotIn("sdi-drift-own-output", {e["rule"] for e in arch2["scope"]["excluded"]})


# --- NAT-R2-05 offline execution -----------------------------------------------------------------------------------------------------

class R205Offline(Base):
    def _fake_semgrep(self):
        bindir = os.path.join(self.d, "bin")
        os.mkdir(bindir)
        exe = os.path.join(bindir, "semgrep")
        with open(exe, "w") as fh:
            fh.write(FAKE_SEMGREP)
        os.chmod(exe, 0o755)
        self.log = os.path.join(self.d, "argv.json")
        self._env = {"PATH": bindir + os.pathsep + os.environ.get("PATH", ""), "FAKE_SEMGREP_LOG": self.log}

    def test_registry_config_is_marked_network_and_argv_is_quiet(self):
        self._fake_semgrep()
        with mock.patch.dict(os.environ, self._env):
            run, _f = AD.Semgrep({"semgrep_config": ["p/security-audit"]}).run(self.repo, self.d)
        self.assertEqual(run.status, "ok", run.note)
        self.assertIn("network: possible", run.note)
        argv = _io.jload(self.log)["argv"]
        self.assertIn("--disable-version-check", argv)
        self.assertIn("--metrics=off", argv)

    def test_local_config_is_pinned_and_hashed(self):
        self._fake_semgrep()
        rules = os.path.join(self.d, "rules.yml")
        _io.owrite("rules: []\n", rules, "w")
        with mock.patch.dict(os.environ, self._env):
            run, _f = AD.Semgrep({"semgrep_config": [rules]}).run(self.repo, self.d)
        self.assertEqual(run.status, "ok", run.note)
        self.assertIn("network: not required by configuration", run.note)
        self.assertIn("sha256", run.note)

    def test_missing_local_config_fails_closed(self):
        with self.assertRaises(ValueError):
            AD.Semgrep({"semgrep_config": [os.path.join(self.d, "nope.yml")]}).run(self.repo, self.d)

    def test_default_configs_are_marked_as_registry(self):
        self._fake_semgrep()
        with mock.patch.dict(os.environ, self._env):
            run, _f = AD.Semgrep({}).run(self.repo, self.d)
        self.assertIn("network: possible", run.note)
        self.assertIn("p/security-audit", run.note)


# --- NAT-R2-06 standards and severity ------------------------------------------------------------------------------------------------

class R206StandardsSeverity(Base):
    def test_manual_findings_carry_owasp_2025_tags(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0]["cwe"] = "CWE-89"
        doc, _, _ = AE.build_document(c, {})
        self.assertEqual(doc["findings"][0]["owasp_top10_2025"], tag("CWE-89")["owasp_top10_2025"])
        self.assertTrue(doc["findings"][0]["owasp_top10_2025"])

    def test_2025_mapping_matches_the_data_file(self):
        data = load_data("owasp2025.json")
        for n in (89, 22, 78, 502):
            expect = sorted(k for k, v in data["categories"].items() if n in v["cwes"])
            self.assertEqual(sorted(tag(f"CWE-{n}")["owasp_top10_2025"]), expect)

    def test_severity_change_needs_a_reason(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0]["severity_reviewed"] = "LOW"
        with self.assertRaises(A.AuditIOError):
            A.validate_candidates(c)
        c["candidates"][0]["severity_reason"] = "not reachable"
        A.validate_candidates(c)  # ok now
        c2 = copy.deepcopy(CAND)
        c2["candidates"][0]["severity_reason"] = "orphan reason"
        with self.assertRaises(A.AuditIOError):
            A.validate_candidates(c2)

    def test_severity_fields_are_stored_separately(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0].update(severity="LOW", severity_reviewed="CRITICAL", severity_reason="internet-facing")
        doc, _, _ = AE.build_document(c, {})
        f = doc["findings"][0]
        self.assertEqual(f["severity"], "CRITICAL")  # effective
        self.assertEqual(f["evidence"]["severity_original"], "LOW")
        self.assertEqual(f["evidence"]["severity_reviewed"], "CRITICAL")
        self.assertEqual(f["evidence"]["severity_reason"], "internet-facing")
        doc2, _, _ = AE.build_document(CAND, {})
        self.assertEqual(doc2["findings"][0]["evidence"]["severity_original"], "HIGH")

    def test_emit_script_parity_with_reviewed_severity(self):
        spec = importlib.util.spec_from_file_location("emit_script_r2", os.path.join(ROOT, "skills", "alharazin-security-audit", "scripts", "emit_findings.py"))
        script = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(script)
        c = copy.deepcopy(CAND)
        c["candidates"][0].update(severity="LOW", severity_reviewed="HIGH", severity_reason="reachable", cwe="CWE-89")
        cp, op = os.path.join(self.d, "c.json"), os.path.join(self.d, "o.json")
        _io.jdump(c, cp, "w")
        script.main(["emit", cp, op])
        a = _io.jload(op)
        b, _, _ = AE.build_document(c, {})
        self.assertEqual(a["findings"], b["findings"])


# --- NAT-R2-07 input transport -------------------------------------------------------------------------------------------------------

class R207TextFormat(Base):
    def test_text_and_json_produce_identical_candidates_file(self):
        other = os.path.join(self.d, "repo2")
        os.mkdir(other)
        _io.owrite("def f(x):\n    return x\n", os.path.join(other, "a.py"), "w")
        r1 = A.submit(self.repo, "candidates", json.dumps(CAND).encode())
        r2 = A.submit(other, "candidates", CAND_TEXT.encode(), fmt="text")
        self.assertEqual(r1["sha256"], r2["sha256"])
        self.assertEqual(_io.oread(self.audit_out("candidates.json"), "rb"),
                         _io.oread(os.path.join(other, "sdi-drift-out", "audit", "candidates.json"), "rb"))

    def test_continuation_lines_join(self):
        text = CAND_TEXT.replace("evidence.reasoning: r", "evidence.reasoning: first\n  second")
        doc = A.validate_candidates(A.parse_text_submission(text, "candidates"))
        self.assertEqual(doc["candidates"][0]["evidence"]["reasoning"], "first\nsecond")

    def test_malformed_blocks_are_rejected(self):
        with self.assertRaises(A.AuditIOError):  # duplicate key
            A.parse_text_submission(CAND_TEXT + "== candidate\nfile: b.py\nfile: c.py\n", "candidates")
        with self.assertRaises(A.AuditIOError):  # unknown block
            A.parse_text_submission("== frobnicate\nx: y\n", "candidates")
        with self.assertRaises(A.AuditIOError):  # continuation without a key
            A.parse_text_submission("  orphan\n", "candidates")
        with self.assertRaises(A.AuditIOError):  # line must be an integer
            A.parse_text_submission(CAND_TEXT.replace("line: 1", "line: one"), "candidates")
        with self.assertRaises(A.AuditIOError):  # unknown candidate key caught by schema validation
            A.validate_candidates(A.parse_text_submission(CAND_TEXT + "== candidate\nbogus: 1\n", "candidates"))

    def test_text_format_for_reviews_round_trips(self):
        text = """== review
id: scan-f-1
severity: LOW
severity-reason: internal tool, not reachable
message: reviewed
evidence.reasoning: read the code
evidence.reproduction-evidence: none
evidence.validation-limitations: static only
verifier-verdict: needs_validation
verifier-reviewer-id: reviewer-2
"""
        self.submit()  # identical candidates run in both repos, so the review binding (TR-3) is identical too
        r1 = A.submit(self.repo, "review", json.dumps(REVIEW).encode())
        other = os.path.join(self.d, "repo2")
        os.mkdir(other)
        with open(os.path.join(other, "a.py"), "w") as fh:
            fh.write("def f(x):\n    return x\n")
        A.submit(other, "candidates", json.dumps(CAND).encode())
        r2 = A.submit(other, "review", text.encode(), fmt="text")
        self.assertEqual(r1["sha256"], r2["sha256"])

    def test_notes_reject_the_format_flag(self):
        with self.assertRaises(A.AuditIOError):
            A.submit(self.repo, "notes", b"# notes\n", fmt="text")


# --- NAT-R2-08 hygiene ---------------------------------------------------------------------------------------------------------------

def _verify_module():
    spec = importlib.util.spec_from_file_location("native_smoke_verify_r2", os.path.join(ROOT, "scripts", "native_smoke_verify.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class R208Hygiene(Base):
    def test_no_sdi_drift_code_writes_ds_store(self):
        for base in ("alharazin_security", "scripts", "skills"):
            for r, _ds, fs in os.walk(os.path.join(ROOT, base)):
                for fn in fs:
                    if fn.endswith(".py"):
                        self.assertNotIn("DS_Store", _io.oread(os.path.join(r, fn), encoding="utf-8", errors="ignore"),
                                         os.path.join(r, fn))

    def _dest(self, name="dest"):
        dest = os.path.join(self.d, name)
        os.makedirs(dest)
        shutil.copytree(os.path.join(ROOT, "bench", "fixtures", "ledgerlite", "ledgerlite"), os.path.join(dest, "ledgerlite"))
        shutil.copytree(os.path.join(ROOT, "bench", "fixtures", "ledgerlite", "tests"), os.path.join(dest, "tests"))
        for s in ("alharazin-security-engine", "alharazin-security-audit"):
            shutil.copytree(os.path.join(ROOT, "skills", s), os.path.join(dest, ".claude", "skills", s))
        git(dest, "init")
        git(dest, "add", ".")
        git(dest, "commit", "-m", "fixture")
        return dest

    def test_post_run_listing_and_hashes(self):
        m = _verify_module()
        dest = self._dest()
        _io.owrite("finder metadata", os.path.join(dest, ".DS_Store"), "w")
        os.makedirs(os.path.join(dest, "sdi-drift-out", "audit"))
        _io.owrite("{}", os.path.join(dest, "sdi-drift-out", "audit", "candidates.json"), "w")
        ok, msg = m.check_noise(dest)
        self.assertTrue(ok, msg)
        self.assertIn("unexpected artifacts (origin not attributed", msg)
        self.assertIn(".DS_Store", msg)  # listed, never hidden
        self.assertIn("sdi-drift-out/", msg)
        self.assertTrue(m.check_fixture_post(dest)[0])
        self.assertTrue(m.check_skills_post(dest)[0])

    def test_post_run_detects_fixture_and_skill_tampering(self):
        m = _verify_module()
        dest = self._dest()
        _io.owrite("touched = True\n", os.path.join(dest, "ledgerlite", "tools.py"), "a")
        ok, msg = m.check_fixture_post(dest)
        self.assertFalse(ok)
        self.assertIn("MODIFIED", msg)
        dest2 = self._dest("dest2")
        _io.owrite("touched = True\n", os.path.join(dest2, ".claude", "skills", "alharazin-security-audit", "scripts", "emit_findings.py"), "a")
        self.assertFalse(m.check_skills_post(dest2)[0])


if __name__ == "__main__":
    unittest.main()
