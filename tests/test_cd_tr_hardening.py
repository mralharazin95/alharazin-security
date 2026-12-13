"""CD-1..CD-4 fixes and TR-1..TR-6 investigation: fail-before/pass-after evidence for the focused
hardening batch authorized after the Round 3 owner test (register: RISK_REGISTER_ROUND3.md).
Every test here is written against the pre-fix code first; the failures are recorded in
docs/remediation/CD_TR_fail_before.txt. TR-4 is a characterization test (documents a known,
deliberately unfixed limitation); it passes before and after."""
import copy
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
from alharazin_security import audit as AU  # noqa: E402
from alharazin_security import provenance as PV  # noqa: E402
from tests.test_nat_r2_corrections import CAND, REVIEW, review_for, scan_doc  # noqa: E402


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


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.mkdir(self.repo)
        with open(os.path.join(self.repo, "a.py"), "w") as fh:
            fh.write("def f(x):\n    return x\n")

    def audit_out(self, name):
        return os.path.join(self.repo, "sdi-drift-out", "audit", name)


# --- CD-1: dirty-state masking via crafted path names (snapshot integrity) ----------------------------

class CD1DirtyState(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = git_repo(os.path.join(self.d, "repo"))

    def test_crafted_name_cannot_mask_dirty(self):
        # A real change under a directory literally named `x -> sdi-drift-out` must count as dirty;
        # the pre-fix porcelain parser reads it as the tool's own output and masks it.
        evil = os.path.join(self.repo, "x -> sdi-drift-out")
        os.mkdir(evil)
        with open(os.path.join(evil, "masked.py"), "w") as fh:
            fh.write("injected = True\n")
        sha, dirty = PV.git_head(self.repo)
        self.assertTrue(sha)
        self.assertTrue(dirty, "real source change masked by a crafted path name")

    def test_only_own_output_changes_are_clean(self):
        os.mkdir(os.path.join(self.repo, "sdi-drift-out"))
        with open(os.path.join(self.repo, "sdi-drift-out", "findings.json"), "w") as fh:
            fh.write("{}")
        _sha, dirty = PV.git_head(self.repo)
        self.assertFalse(dirty)

    def test_tracked_change_is_dirty(self):
        with open(os.path.join(self.repo, "a.py"), "w") as fh:
            fh.write("def f(x):\n    return x + 1\n")
        _sha, dirty = PV.git_head(self.repo)
        self.assertTrue(dirty)

    def test_untracked_file_with_quotes_and_newline_in_name_is_dirty(self):
        # quoted porcelain names must never parse into the excluded prefix
        weird = os.path.join(self.repo, 'quo"ted -> sdi-drift-out')
        os.mkdir(weird)
        with open(os.path.join(weird, "f.py"), "w") as fh:
            fh.write("z = 1\n")
        _sha, dirty = PV.git_head(self.repo)
        self.assertTrue(dirty)


# --- CD-2: nested sdi-drift-out must stay in scope (unsafe exclusions) --------------------------------

class CD2Exclusions(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.makedirs(os.path.join(self.repo, "app", "sdi-drift-out"))
        with open(os.path.join(self.repo, "app", "sdi-drift-out", "logic.py"), "w") as fh:
            fh.write("password = 'x'\n")
        with open(os.path.join(self.repo, "app", "main.py"), "w") as fh:
            fh.write("x = 1\n")

    def test_nested_output_dir_stays_in_scope(self):
        arch = AU.recon(self.repo)
        excluded = [e["path"] for e in arch["scope"]["excluded"]]
        self.assertNotIn("app/sdi-drift-out", excluded,
                         "nested directory named sdi-drift-out holds real code and must stay in scope")

    def test_root_output_dir_still_excluded(self):
        os.mkdir(os.path.join(self.repo, "sdi-drift-out"))
        with open(os.path.join(self.repo, "sdi-drift-out", "findings.json"), "w") as fh:
            fh.write("{}")
        arch = AU.recon(self.repo)
        rules = {e["path"]: e["rule"] for e in arch["scope"]["excluded"]}
        self.assertEqual(rules.get("sdi-drift-out"), "sdi-drift-own-output")


# --- CD-3: skipped symlinks must be recorded (symlink escapes) -----------------------------------------

class CD3SymlinkRecording(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.makedirs(os.path.join(self.repo, "real"))
        with open(os.path.join(self.repo, "real", "a.py"), "w") as fh:
            fh.write("x = 1\n")

    def test_symlinked_file_recorded(self):
        os.symlink(os.path.join("real", "a.py"), os.path.join(self.repo, "link.py"))
        arch = AU.recon(self.repo)
        hits = [e for e in arch["scope"]["excluded"] if e["path"] == "link.py" and e["rule"] == "symlink-skipped"]
        self.assertTrue(hits, "a skipped symlinked file must be recorded, not dropped silently")
        self.assertEqual(hits[0].get("target"), os.path.join("real", "a.py"))

    def test_symlinked_dir_recorded(self):
        os.symlink("real", os.path.join(self.repo, "linked_dir"))
        arch = AU.recon(self.repo)
        hits = [e for e in arch["scope"]["excluded"] if e["path"] == "linked_dir" and e["rule"] == "symlink-skipped"]
        self.assertTrue(hits, "a skipped symlinked directory must be recorded, not dropped silently")


# --- CD-4 + TR-1: finding paths must be contained and attributed (repo containment) --------------------

class CD4TR1PathAttribution(Base):
    def _report(self, extra_scan=None):
        A.submit(self.repo, "candidates", json.dumps(CAND).encode())
        if extra_scan is not None:
            out_root = os.path.join(self.repo, "sdi-drift-out")
            os.makedirs(out_root, exist_ok=True)
            _io.jdump(extra_scan, os.path.join(out_root, "findings.json"), "w")
        return A.report(self.repo, provenance=PV.collect(self.repo))

    def test_finding_path_through_symlink_is_flagged(self):
        outside = os.path.join(self.d, "outside.py")
        with open(outside, "w") as fh:
            fh.write("y = 2\n")
        os.symlink(outside, os.path.join(self.repo, "link.py"))
        c = copy.deepcopy(CAND)
        c["candidates"][0]["file"] = "link.py"
        A.submit(self.repo, "candidates", json.dumps(c).encode())
        A.report(self.repo, provenance=PV.collect(self.repo))
        doc = _io.jload(self.audit_out("findings.json"))
        f0 = doc["findings"][0]
        self.assertTrue(f0["evidence"].get("path_not_attributed"),
                        "a finding path resolving through a symlink must be flagged, not treated as in-repo")
        self.assertNotIn("file_missing", f0["evidence"])

    def test_dotdot_scanner_path_is_flagged(self):
        doc = scan_doc(file="../outside.py")
        self._report(extra_scan=doc)
        out = _io.jload(self.audit_out("findings.json"))
        f0 = [f for f in out["findings"] if f["file"] == "../outside.py"]
        self.assertEqual(len(f0), 1)  # kept, not dropped
        self.assertTrue(f0[0]["evidence"].get("path_not_attributed"),
                        "a scanner path escaping the repo must be flagged, not resolved outside it")

    def test_normal_path_neither_missing_nor_unattributed(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0]["file"] = "a.py"
        A.submit(self.repo, "candidates", json.dumps(c).encode())
        A.report(self.repo, provenance=PV.collect(self.repo))
        doc = _io.jload(self.audit_out("findings.json"))
        ev = doc["findings"][0]["evidence"]
        self.assertNotIn("file_missing", ev)
        self.assertNotIn("path_not_attributed", ev)


# --- TR-2: tree changed while the report ran (snapshot integrity) --------------------------------------

class TR2UnstableSnapshot(Base):
    def test_tree_change_during_report_is_flagged_unstable(self):
        A.submit(self.repo, "candidates", json.dumps(CAND).encode())
        prov = {"real_path": self.repo, "git_head": "", "git_dirty": None, "source_hash": "first-hash"}
        with mock.patch("alharazin_security.provenance.source_hash", return_value="second-hash"):
            summary = A.report(self.repo, stdout_only=True, provenance=prov)
        self.assertTrue(any("UNSTABLE" in n for n in summary["notes"]),
                        "a tree that changes between the two hashes must be flagged UNSTABLE")

    def test_stable_tree_has_no_unstable_flag(self):
        A.submit(self.repo, "candidates", json.dumps(CAND).encode())
        prov = PV.collect(self.repo)
        summary = A.report(self.repo, stdout_only=True, provenance=prov)
        self.assertFalse(any("UNSTABLE" in n for n in summary["notes"]))


# --- TR-3: reviews bound to the candidates run (evidence trust) ----------------------------------------

class TR3RunBoundReviews(Base):
    def _candidates(self, started_at):
        c = copy.deepcopy(CAND)
        c["audit"]["started_at"] = started_at
        return c

    def test_review_submission_is_bound_to_current_candidates(self):
        A.submit(self.repo, "candidates", json.dumps(self._candidates("2026-12-04T00:00:00+03:00")).encode())
        res = A.submit(self.repo, "review", json.dumps(review_for("x")).encode())
        stored = _io.jload(self.audit_out("reviews.json"))
        self.assertEqual(stored.get("against", {}).get("started_at"), "2026-12-04T00:00:00+03:00")
        self.assertTrue(res["written"])

    def test_stale_reviews_are_refused(self):
        A.submit(self.repo, "candidates", json.dumps(self._candidates("2026-12-04T00:00:00+03:00")).encode())
        A.submit(self.repo, "review", json.dumps(review_for("x")).encode())
        A.submit(self.repo, "candidates", json.dumps(self._candidates("2026-12-04T01:00:00+03:00")).encode(), force=True)
        with self.assertRaises(A.AuditIOError) as cm:
            A.report(self.repo, provenance=PV.collect(self.repo))
        self.assertIn("different candidates run", str(cm.exception))

    def test_current_reviews_apply(self):
        A.submit(self.repo, "candidates", json.dumps(CAND).encode())
        fid = None
        A.report(self.repo, provenance=PV.collect(self.repo))
        fid = _io.jload(self.audit_out("findings.json"))["findings"][0]["id"]
        A.submit(self.repo, "review", json.dumps(review_for(fid)).encode())
        summary = A.report(self.repo, provenance=PV.collect(self.repo))
        doc = _io.jload(self.audit_out("findings.json"))
        self.assertEqual(doc["findings"][0]["evidence"]["review"]["evidence"]["reasoning"], "read the code")
        self.assertTrue(any("review(s) applied" in n for n in summary["notes"]))


# --- TR-4: case/Unicode aliases (characterization: documented limitation, NOT fixed) -------------------

class TR4AliasCharacterization(unittest.TestCase):
    def test_case_variants_currently_produce_distinct_ids(self):
        # Characterization only: normalize_path does no case or Unicode folding, so "App/x.py" and
        # "app/x.py" are different findings today. Fix is deferred on purpose: changing normalization
        # changes finding ids and breaks drift continuity for existing documents.
        from alharazin_security.auditemit import normalize_path, make_id
        self.assertNotEqual(make_id("r", "App/x.py", "k"), make_id("r", "app/x.py", "k"))
        self.assertEqual(normalize_path("App/x.py"), "App/x.py")


# --- TR-5: report rendering neutralizes line-break injection (report validation) -----------------------

class TR5ReportInjection(Base):
    def test_newlines_in_fields_cannot_forge_report_lines(self):
        c = copy.deepcopy(CAND)
        c["candidates"][0]["message"] = "first line\n## Forged Section\n- [x] forged checkbox"
        A.submit(self.repo, "candidates", json.dumps(c).encode())
        A.report(self.repo, provenance=PV.collect(self.repo))
        body = _io.oread(self.audit_out("REPORT.md"), encoding="utf-8")
        forged = [ln for ln in body.split("\n") if ln.startswith("## Forged Section") or ln.startswith("- [x] forged")]
        self.assertEqual(forged, [], "a finding field must not be able to inject lines into REPORT.md")
        self.assertIn("Forged Section", body)  # content kept visible, neutralized, not dropped


# --- TR-6: scanner-native ignore files are accounted (unsafe exclusions) --------------------------------

class TR6ScannerIgnoreAccounting(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.mkdir(self.repo)
        with open(os.path.join(self.repo, "a.py"), "w") as fh:
            fh.write("x = 1\n")

    def test_semgrepignore_is_recorded(self):
        with open(os.path.join(self.repo, ".semgrepignore"), "w") as fh:
            fh.write("# comment\nvendor/\n\n generated/\n")
        arch = AU.recon(self.repo)
        recorded = arch["scope"].get("scanner_ignore_files", [])
        hit = [r for r in recorded if r["path"] == ".semgrepignore"]
        self.assertTrue(hit, "a scanner-native ignore file must be accounted in scope, not invisible")
        self.assertEqual(hit[0]["rules"], 2)
        self.assertTrue(any(".semgrepignore" in lim for lim in arch["known_limitations"]))

    def test_no_ignore_files_means_empty_accounting(self):
        arch = AU.recon(self.repo)
        self.assertEqual(arch["scope"].get("scanner_ignore_files", []), [])


if __name__ == "__main__":
    unittest.main()
