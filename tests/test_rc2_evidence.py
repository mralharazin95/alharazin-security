"""RC2 evidence corrections (cloudflare-parity quality review; fail-before / pass-after):
D-Q5 every fix-check attempt under a plan stays visible (append-only ledger, numbered earlier reports); verify-repair checks the latest;
D-Q10 an abbreviated fingerprint is reported as such, not as a changed plan; D-Q13 fix-check says that uncommitted local changes were
ignored; G5 the CLI exposes no lifecycle command and the docs say the CLI ordering is skill-enforced.
The ledger and fingerprint checks here are same-user consistency checks (H-05), not tamper-proof evidence."""
import contextlib, io, json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from alharazin_security import _io, repairverify as V  # noqa: E402
from alharazin_security.cli import main  # noqa: E402
from alharazin_security.repair import verify_ledger  # noqa: E402
import test_acceptance_defects as TAD  # noqa: E402  (module import: its TestCases are not re-run here)
import test_fix_check as TFC  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def quiet(argv):
    o, e = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
        rc = main(argv)
    return rc, o.getvalue(), e.getvalue()


class _Plan(TAD._PlanFixture):
    def started(self):
        rc, r, e = self.plan()
        self.assertEqual(rc, 0, e)
        self.p, self.sha = r["path"], r["sha256"]
        rc, o, e = quiet(["fix-start", "--plan", self.p, "--plan-sha256", self.sha])
        self.assertEqual(rc, 0, e)

    def attempt(self, edits):
        """One host-agent attempt on the plan branch: reset to the base, edit, fix-commit, fix-check."""
        TFC.g(self.repo, "reset", "-q", "--hard", self.base)
        for path, (old, new) in edits.items():
            f = os.path.join(self.repo, path)
            s = _io.oread(f) if os.path.exists(f) else ""
            _io.owrite(s.replace(old, new) if old else new, f, "w")
        rc, o, e = quiet(["fix-commit", "--plan", self.p, "--plan-sha256", self.sha, "-m", "attempt"])
        self.assertEqual(rc, 0, e)
        return quiet(["fix-check", "--plan", self.p, "--plan-sha256", self.sha])

    def fc(self, *a):
        return os.path.join(self.out, "fix-check", *a)


class DQ5AttemptsStayVisible(_Plan):
    def test_rejected_rejected_accepted_all_remain_and_latest_verifies(self):
        self.started()
        rc1, o1, e1 = self.attempt({"app.py": TFC.GOOD, "other.py": ("", "X = 1\n")})          # out of scope
        self.assertEqual(rc1, 1, o1 + e1)
        rc2, o2, e2 = self.attempt({"app.py": ("'hunter2'", "'hunter2'  # nosec")})            # suppression marker
        self.assertEqual(rc2, 1, o2 + e2)
        rc3, o3, e3 = self.attempt({"app.py": TFC.GOOD})
        self.assertEqual(rc3, 0, o3 + e3)
        led = self.fc("ledger.jsonl")
        self.assertTrue(verify_ledger(led))
        entries = [json.loads(x) for x in _io.oread(led).splitlines()]
        self.assertEqual([x["verdict"] for x in entries if x["event"] == "fix_check"], ["rejected", "rejected", "accepted"])
        self.assertEqual([x.get("attempt") for x in entries if x["event"] == "fix_check_start"], [1, 2, 3])
        for n in (1, 2):                                                    # earlier reports kept, numbered by attempt
            old = _io.jload(self.fc(f"fix-check-report.{n}.json"))
            self.assertFalse(old["accepted"]); self.assertEqual(old["attempt"], n)
        cur = _io.jload(self.fc("fix-check-report.json"))
        self.assertTrue(cur["accepted"]); self.assertEqual(cur["attempt"], 3)
        rc, o, e = quiet(["verify-repair", self.fc("fix-check-report.json"), "--repo", self.repo, "--plan-sha256", self.sha])
        self.assertEqual(rc, 0, o + e)
        self.assertIn("attempt 3", o)
        res = V.verify(self.repo, self.fc("fix-check-report.1.json"), plan_sha256=self.sha)   # an earlier attempt is not the latest
        self.assertFalse(res["ok"])


class DQ5BrokenChainIsKeptAside(unittest.TestCase):
    def test_unverifiable_ledger_is_moved_aside_not_extended_or_lost(self):
        import tempfile, shutil
        from alharazin_security.repair import Ledger
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "ledger.jsonl")
        Ledger(p).add({"event": "fix_check_start", "attempt": 1})
        good = _io.oread(p)
        Ledger(p, append=True).add({"event": "fix_check_start", "attempt": 2})
        self.assertTrue(_io.oread(p).startswith(good)); self.assertTrue(verify_ledger(p))
        _io.owrite(good.replace('"attempt": 1', '"attempt": 9'), p, "w")          # edited entry: chain no longer verifies
        Ledger(p, append=True).add({"event": "fix_check_start", "attempt": 1})
        self.assertIn('"attempt": 9', _io.oread(p + ".unverified"))
        self.assertEqual(len(_io.oread(p).splitlines()), 1); self.assertTrue(verify_ledger(p))


class DQ10AbbreviatedFingerprint(_Plan):
    def test_short_fingerprint_says_full_64_hex_not_plan_changed(self):
        rc, r, e = self.plan()
        self.assertEqual(rc, 0, e)
        for cmd in ("fix-start", "fix-commit", "fix-check"):
            rc, o, e = quiet([cmd, "--plan", r["path"], "--plan-sha256", r["sha256"][:8]])
            self.assertEqual(rc, 2, cmd)
            self.assertIn("full 64-hex", e, cmd)
            self.assertNotIn("the plan was changed", e, cmd)
        self.assertEqual(TFC.g(self.repo, "rev-parse", "--abbrev-ref", "HEAD"), "main")


class DQ13UncommittedChangesNotice(_Plan):
    def test_notice_when_local_changes_are_ignored(self):
        self.started()
        rc, o, e = self.attempt({"app.py": TFC.GOOD})
        self.assertEqual(rc, 0, o + e)
        self.assertNotIn("uncommitted", o + e)
        _io.owrite("STRAY = 1\n", os.path.join(self.repo, "stray.py"), "w")
        p = os.path.join(self.repo, "app.py")
        _io.owrite(_io.oread(p) + "# local edit\n", p, "w")
        rc, o, e = quiet(["fix-check", "--plan", self.p, "--plan-sha256", self.sha])
        self.assertEqual(rc, 0, o + e)
        self.assertIn("2 uncommitted local change(s) were ignored", o)
        self.assertEqual(sorted(_io.jload(self.fc("fix-check-report.json"))["local_changes_ignored"]), ["app.py", "stray.py"])


class G5LifecycleOrderingDocumented(unittest.TestCase):
    def test_no_cli_lifecycle_and_doc_states_skill_enforced_order(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["lifecycle"])
        doc = _io.oread(os.path.join(ROOT, "docs", "product", "LIFECYCLE.md"))
        for s in ("run_lifecycle", "skill-enforced", "EXPERIMENTAL", "library-only"):
            self.assertIn(s, doc)


if __name__ == "__main__":
    unittest.main()
