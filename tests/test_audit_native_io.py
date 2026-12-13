"""audit-submit / audit-report: implementation contract (positive, negative, adversarial).
These tests exercise the Alharazin Security CLI only. They say nothing about how Claude Code or Codex permission systems or classifiers treat the commands:
that is checked separately (test_audit_skill_contract.py checks the skill text) and only an owner-run native test can show host behavior."""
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

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from alharazin_security import _io
from alharazin_security import auditio as A  # noqa: E402

CAND = {
    "audit": {"target": "repo", "started_at": "2026-12-03T16:00:00+03:00", "source_ref": "abc", "validation_environment": "none", "hunted_cwes": [862]},
    "candidates": [{
        "file": "a.py", "line": 1, "cwe": "CWE-862", "severity": "high", "rule_id": "missing-authz", "title": "No check", "message": "m",
        "evidence": {"reasoning": "r", "reproduction_evidence": "none yet", "validation_limitations": "code reading only", "affected_component": "f()"},
        "verifier": {"verdict": "needs_validation", "notes": "n"}}],
}


def cli(args, stdin=b"", cwd=None):
    env = dict(os.environ, PYTHONPATH=ROOT)
    return subprocess.run([sys.executable, "-W", "ignore", "-m", "alharazin_security"] + args, input=stdin, capture_output=True, cwd=cwd, env=env, timeout=60)


def j(o):
    return json.dumps(o).encode()


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.repo = os.path.join(self.d, "repo")
        os.mkdir(self.repo)
        with open(os.path.join(self.repo, "a.py"), "w") as fh:
            fh.write("def f(x):\n    return x\n")
        self.addCleanup(shutil.rmtree, self.d, True)

    def tree(self):
        out = {}
        for r, _, fs in os.walk(self.repo):
            for f in fs:
                p = os.path.join(r, f)
                out[os.path.relpath(p, self.repo)] = _io.oread(p, "rb") if not os.path.islink(p) else b"LINK"
        return out

    def audit_dir(self):
        return os.path.join(self.repo, "sdi-drift-out", "audit")


class Submit(Base):
    def test_valid_submission_writes_only_the_fixed_file(self):
        before = self.tree()
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(CAND))
        self.assertEqual(r.returncode, 0, r.stderr)
        after = self.tree()
        self.assertEqual(set(after) - set(before), {"sdi-drift-out/audit/candidates.json"})
        for k in before:
            self.assertEqual(before[k], after[k])  # source untouched
        doc = json.loads(after["sdi-drift-out/audit/candidates.json"])
        self.assertEqual(doc["schema"], A.SUBMISSION_SCHEMA)
        self.assertEqual(os.listdir(self.audit_dir()), ["candidates.json"])  # no temp files left

    def test_notes_submission(self):
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "notes"], "# notes\nline\n".encode())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(_io.oread(os.path.join(self.audit_dir(), "audit-notes.md")), "# notes\nline\n")

    def test_dry_run_writes_nothing(self):
        before = self.tree()
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--dry-run"], j(CAND))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(before, self.tree())
        self.assertFalse(os.path.exists(os.path.join(self.repo, "sdi-drift-out")))

    def test_schema_rejections_write_nothing(self):
        def mut(f):
            d = copy.deepcopy(CAND)
            f(d)
            return d
        bad = [
            ("not an object", [1]),
            ("unknown top key", mut(lambda d: d.update(extra=1))),
            ("no audit", {"candidates": []}),
            ("no started_at", mut(lambda d: d["audit"].pop("started_at"))),
            ("candidates not list", mut(lambda d: d.update(candidates="x"))),
            ("abs path", mut(lambda d: d["candidates"][0].update(file="/etc/passwd"))),
            ("dotdot path", mut(lambda d: d["candidates"][0].update(file="a/../../x"))),
            ("bad line", mut(lambda d: d["candidates"][0].update(line=0))),
            ("bool line", mut(lambda d: d["candidates"][0].update(line=True))),
            ("bad cwe", mut(lambda d: d["candidates"][0].update(cwe="862"))),
            ("bad severity", mut(lambda d: d["candidates"][0].update(severity="URGENT"))),
            ("unknown candidate key", mut(lambda d: d["candidates"][0].update(command="rm -rf /"))),
            ("no limitations", mut(lambda d: d["candidates"][0]["evidence"].pop("validation_limitations"))),
            ("no reproduction note", mut(lambda d: d["candidates"][0]["evidence"].pop("reproduction_evidence"))),
            ("nested evidence", mut(lambda d: d["candidates"][0]["evidence"].update(x={"a": 1}))),
            ("bad verdict", mut(lambda d: d["candidates"][0]["verifier"].update(verdict="verified"))),
            ("rejected no reason", mut(lambda d: d["candidates"][0]["verifier"].update(verdict="rejected"))),
            ("NUL", mut(lambda d: d["candidates"][0].update(title="a\x00b"))),
            ("too many", mut(lambda d: d.update(candidates=[d["candidates"][0]] * (A.MAX_CANDIDATES + 1)))),
        ]
        for name, doc in bad:
            with self.subTest(name):
                r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(doc))
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(os.path.exists(os.path.join(self.repo, "sdi-drift-out")), name)

    def test_invalid_json_and_oversize_and_binary(self):
        for data in (b"{nope", b"\xff\xfe", b"x" * (A.MAX_CANDIDATES_BYTES + 1)):
            r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], data)
            self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "sdi-drift-out")))
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "notes"], b"x" * (A.MAX_NOTES_BYTES + 1))
        self.assertNotEqual(r.returncode, 0)

    def test_unsafe_out_dir_is_refused(self):
        # An absolute directory OUTSIDE the repo is allowed on purpose (tests/test_audit_external_out.py covers its rules);
        # an absolute path INSIDE the repo is still refused.
        for od in ("..", "../x", os.path.join(self.repo, "src"), "~/x", "src", "sdi-drift-out/../src", "sdi-drift-out/a b", "sdi-drift-out/.."):
            with self.subTest(od):
                r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--out-dir", od], j(CAND))
                self.assertNotEqual(r.returncode, 0)
        self.assertEqual(sorted(self.tree()), ["a.py"])

    def test_symlinked_output_dir_is_refused(self):
        outside = os.path.join(self.d, "outside")
        os.mkdir(outside)
        os.symlink(outside, os.path.join(self.repo, "sdi-drift-out"))
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(CAND))
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(os.listdir(outside), [])

    def test_symlinked_audit_subdir_is_refused(self):
        outside = os.path.join(self.d, "outside")
        os.mkdir(outside)
        os.mkdir(os.path.join(self.repo, "sdi-drift-out"))
        os.symlink(outside, os.path.join(self.repo, "sdi-drift-out", "audit"))
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(CAND))
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(os.listdir(outside), [])

    def test_symlinked_target_file_is_refused_even_with_force(self):
        os.makedirs(self.audit_dir())
        victim = os.path.join(self.d, "victim.txt")
        _io.owrite("keep", victim, "w")
        os.symlink(victim, os.path.join(self.audit_dir(), "candidates.json"))
        for extra in ([], ["--force"]):
            r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"] + extra, j(CAND))
            self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(_io.oread(victim), "keep")

    def test_existing_artifact_is_not_overwritten_without_force(self):
        self.assertEqual(cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(CAND)).returncode, 0)
        first = _io.oread(os.path.join(self.audit_dir(), "candidates.json"), "rb")
        other = copy.deepcopy(CAND)
        other["candidates"][0]["title"] = "Changed"
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(other))
        self.assertEqual(r.returncode, 4)
        self.assertEqual(_io.oread(os.path.join(self.audit_dir(), "candidates.json"), "rb"), first)
        r = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates", "--force"], j(other))
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"Changed", _io.oread(os.path.join(self.audit_dir(), "candidates.json"), "rb"))

    def test_race_file_appearing_after_check_is_not_overwritten(self):
        os.makedirs(self.audit_dir())
        dfd = A.open_dest_dir(self.repo, A.DEFAULT_AUDIT_DIR, False)
        real_link = os.link

        def racing_link(src, dst, **kw):
            _io.owrite("attacker", os.path.join(self.audit_dir(), "candidates.json"), "w")
            return real_link(src, dst, **kw)
        try:
            with mock.patch("os.link", racing_link):
                with self.assertRaises(A.AuditIOError) as cm:
                    A.write_atomic(dfd, "candidates.json", b"{}", overwrite=False)
            self.assertEqual(cm.exception.code, 4)
        finally:
            os.close(dfd)
        self.assertEqual(_io.oread(os.path.join(self.audit_dir(), "candidates.json")), "attacker")
        self.assertEqual([n for n in os.listdir(self.audit_dir()) if n.startswith(".")], [])

    def test_interrupted_write_leaves_no_final_and_no_temp(self):
        os.makedirs(self.audit_dir())
        dfd = A.open_dest_dir(self.repo, A.DEFAULT_AUDIT_DIR, False)
        try:
            with mock.patch("os.fsync", side_effect=OSError("disk gone")):
                with self.assertRaises(OSError):
                    A.write_atomic(dfd, "candidates.json", b"{}", overwrite=False)
        finally:
            os.close(dfd)
        self.assertEqual(os.listdir(self.audit_dir()), [])

    def test_interrupted_overwrite_keeps_old_content(self):
        self.assertEqual(cli(["audit-submit", "--repo", self.repo, "--kind", "notes"], b"old").returncode, 0)
        dfd = A.open_dest_dir(self.repo, A.DEFAULT_AUDIT_DIR, False)
        try:
            with mock.patch("os.rename", side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    A.write_atomic(dfd, "audit-notes.md", b"new", overwrite=True)
        finally:
            os.close(dfd)
        self.assertEqual(_io.oread(os.path.join(self.audit_dir(), "audit-notes.md")), "old")
        self.assertEqual(os.listdir(self.audit_dir()), ["audit-notes.md"])

    def test_no_subprocess_or_network_imports_in_io_layer(self):
        import ast
        for fn in ("auditio.py", "auditemit.py"):
            tree = ast.parse(_io.oread(os.path.join(ROOT, "alharazin_security", fn)))
            mods = set()
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    mods |= {x.name.split(".")[0] for x in n.names}
                elif isinstance(n, ast.ImportFrom) and n.level == 0:
                    mods.add((n.module or "").split(".")[0])
            self.assertFalse(mods & {"subprocess", "socket", "urllib", "http", "ssl", "requests", "shutil", "ctypes"}, (fn, mods))
            calls = {ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)} if hasattr(ast, "unparse") else set()
            self.assertFalse(calls & {"os.system", "os.popen", "eval", "exec", "os.execv", "os.remove", "os.rmdir"}, (fn, calls))

    def test_deterministic_submission_bytes(self):
        a = cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(CAND))
        self.assertEqual(a.returncode, 0)
        h1 = _io.oread(os.path.join(self.audit_dir(), "candidates.json"), "rb")
        d2 = os.path.join(self.d, "repo2")
        os.mkdir(d2)
        cli(["audit-submit", "--repo", d2, "--kind", "candidates"], j(CAND))
        self.assertEqual(h1, _io.oread(os.path.join(d2, "sdi-drift-out", "audit", "candidates.json"), "rb"))


class Report(Base):
    def prep(self, recon=True, notes=True, cand=None):
        if recon:
            self.assertEqual(cli(["recon", "--repo", self.repo, "--out", os.path.join(self.repo, "sdi-drift-out")]).returncode, 0)
        self.assertEqual(cli(["audit-submit", "--repo", self.repo, "--kind", "candidates"], j(cand or CAND)).returncode, 0)
        if notes:
            self.assertEqual(cli(["audit-submit", "--repo", self.repo, "--kind", "notes"], b"# notes\n").returncode, 0)

    def test_full_report_artifacts_and_honest_status(self):
        self.prep()
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 0, r.stderr)
        names = set(os.listdir(self.audit_dir()))
        self.assertTrue({"candidates.json", "findings.json", "architecture.json", "coverage-ledger.json", "REPORT.md", "NEEDS-VALIDATION.md", "audit-notes.md"} <= names, names)
        rep = _io.oread(os.path.join(self.audit_dir(), "REPORT.md"))
        self.assertIn("NOT PRESENT", rep)  # no scanner output merged: stated, not hidden
        self.assertIn("not configured: nothing can be 'confirmed'", rep)
        self.assertEqual(cli(["validate", os.path.join(self.audit_dir(), "findings.json")]).returncode, 0)
        led = _io.jload(os.path.join(self.audit_dir(), "coverage-ledger.json"))
        for u in led["units"]:
            self.assertEqual(u["status"], "planned")  # nothing is invented as covered
            self.assertEqual(u.get("reviewed_paths") or [], [])

    def test_missing_inputs_are_listed_not_invented(self):
        self.prep(recon=False, notes=False)
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = _io.oread(os.path.join(self.audit_dir(), "REPORT.md"))
        self.assertIn("MISSING (not fabricated", rep)
        self.assertIn("no coverage ledger can be derived", rep)
        names = set(os.listdir(self.audit_dir()))
        self.assertNotIn("coverage-ledger.json", names)
        self.assertNotIn("architecture.json", names)

    def test_no_candidates_means_no_report(self):
        os.makedirs(self.audit_dir())
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 2)
        self.assertEqual(os.listdir(self.audit_dir()), [])
        r = cli(["audit-report", "--repo", self.repo, "--stdout"])
        self.assertEqual(r.returncode, 2)

    def test_fabricated_confirmation_is_downgraded(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0]["verifier"] = {"verdict": "confirmed", "notes": "I reproduced it"}
        c["candidates"][0]["evidence"].update(reproduced_in="docker", reproducing_test="t.py", evidence_id="ev-forged")
        c["audit"]["validation_environment"] = "container"
        self.prep(cand=c)
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = _io.jload(os.path.join(self.audit_dir(), "findings.json"))
        self.assertEqual([f["verdict"] for f in doc["findings"]], ["needs_validation"])
        self.assertIn("downgraded", json.dumps(doc["findings"][0]["evidence"]))
        # also with a bogus evidence store and run id
        store = os.path.join(self.d, "store")
        os.mkdir(store)
        r = cli(["audit-report", "--repo", self.repo, "--evidence-dir", store, "--run-id", "r1"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = _io.jload(os.path.join(self.audit_dir(), "findings.json"))
        self.assertEqual([f["verdict"] for f in doc["findings"]], ["needs_validation"])

    def test_report_is_deterministic(self):
        self.prep()
        # The reports embed the wall-clock time; pin SOURCE_DATE_EPOCH (reproducible-builds
        # convention, honored by findings._now_iso) so the byte comparison checks content
        # determinism rather than crossing a second boundary.
        old = os.environ.get("SOURCE_DATE_EPOCH")
        os.environ["SOURCE_DATE_EPOCH"] = "1735689600"
        try:
            cli(["audit-report", "--repo", self.repo])
            snap = {n: _io.oread(os.path.join(self.audit_dir(), n), "rb") for n in os.listdir(self.audit_dir())}
            cli(["audit-report", "--repo", self.repo])
            snap2 = {n: _io.oread(os.path.join(self.audit_dir(), n), "rb") for n in os.listdir(self.audit_dir())}
        finally:
            if old is None:
                os.environ.pop("SOURCE_DATE_EPOCH", None)
            else:
                os.environ["SOURCE_DATE_EPOCH"] = old
        self.assertEqual(snap, snap2)

    def test_stdout_mode_writes_nothing(self):
        self.prep()
        before = self.tree()
        r = cli(["audit-report", "--repo", self.repo, "--stdout"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"Inputs and what is missing", r.stdout)
        self.assertEqual(before, self.tree())

    def test_edited_candidates_file_is_revalidated(self):
        self.prep()
        p = os.path.join(self.audit_dir(), "candidates.json")
        d = _io.jload(p)
        d["candidates"][0]["file"] = "../../etc/passwd"
        _io.owrite(json.dumps(d), p, "w")
        r = cli(["audit-report", "--repo", self.repo])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("findings.json", os.listdir(self.audit_dir()))

    def test_report_never_modifies_inputs_or_source(self):
        self.prep()
        before = self.tree()
        cli(["audit-report", "--repo", self.repo])
        after = self.tree()
        for k in before:
            self.assertEqual(before[k], after[k], k)

    def test_symlinked_report_target_refused(self):
        self.prep()
        victim = os.path.join(self.d, "victim.md")
        _io.owrite("keep", victim, "w")
        os.symlink(victim, os.path.join(self.audit_dir(), "REPORT.md"))
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(_io.oread(victim), "keep")

    def test_merges_scanner_output_when_present(self):
        self.prep()
        cli(["audit-report", "--repo", self.repo])
        doc = _io.jload(os.path.join(self.audit_dir(), "findings.json"))
        # stand-in scanner document (simulated, derived from the audit document): different tool, category and ids
        doc["tools"][0].update(tool="bandit", category="sast", command="simulated scanner")
        for f in doc["findings"]:
            f.update(tool="bandit", category="sast", id="scanner" + f["id"][:9], rule_id="B999", file="a.py", line=2)
        doc["metrics"] = {}
        _io.jdump(doc, os.path.join(self.repo, "sdi-drift-out", "findings.json"), "w")
        r = cli(["audit-report", "--repo", self.repo])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("present, merged", _io.oread(os.path.join(self.audit_dir(), "REPORT.md")))
        merged = _io.jload(os.path.join(self.audit_dir(), "findings.json"))
        # hardening P1 (triage T6): the stand-in scanner record sits at the audit finding's location with the same CWE, so it is merged into
        # the audit claim as corroboration and kept in raw_signals (nothing dropped)
        tools = sorted(f["tool"] for f in merged["findings"] + merged.get("raw_signals", []))
        self.assertEqual(tools, ["bandit", "sdi-drift-audit"])
        if any(f["tool"] == "bandit" for f in merged.get("raw_signals", [])):
            [audit] = [f for f in merged["findings"] if f["tool"] == "sdi-drift-audit"]
            self.assertTrue(any(c.startswith("bandit:B999@") for c in audit["corroborated_by"]), audit["corroborated_by"])


class Parity(unittest.TestCase):
    def test_package_emit_matches_skill_script(self):
        spec = importlib.util.spec_from_file_location("emit_script", os.path.join(ROOT, "skills", "alharazin-security-audit", "scripts", "emit_findings.py"))
        script = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(script)
        from alharazin_security import auditemit
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        c = copy.deepcopy(CAND)
        c["candidates"].append(dict(copy.deepcopy(CAND["candidates"][0]), line=9, title="Other", verifier={"verdict": "confirmed"}))
        cp, op = os.path.join(d, "c.json"), os.path.join(d, "o.json")
        _io.jdump(c, cp, "w")
        script.main(["emit", cp, op])
        a = _io.jload(op)
        b, _, _ = auditemit.build_document(c, {})
        self.assertEqual(a["findings"], b["findings"])
        self.assertEqual([f["verdict"] for f in b["findings"]], ["needs_validation", "needs_validation"])


if __name__ == "__main__":
    unittest.main()
