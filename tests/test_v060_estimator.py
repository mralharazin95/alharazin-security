"""WP-P (matrix row 47): measured estimator calibration, uncertainty ranges, mandatory-stage reservation, critical-path wall clock."""
import contextlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from alharazin_security import budget as B  # noqa: E402
from alharazin_security import orchestrate as O  # noqa: E402
from alharazin_security import unitreview as U  # noqa: E402
import build_estimator_calibration as BC  # noqa: E402

RUNS = os.path.join(HERE, "fixtures", "v060", "estimator", "runs")
FIX = os.path.join(HERE, "fixtures", "orchestrator_app")
AGENT = os.path.join(HERE, "orch_fake_agent.py")


def agent(mode):
    return O.CommandAdapter([sys.executable, AGENT, mode, "0"], name=f"fake-{mode}", model="none", provider="test-subprocess")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(FIX, self.repo)
        self.out = os.path.join(self.tmp, "out")
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.tmp]), shutil.rmtree(self.tmp, ignore_errors=True)))
        self.cal = BC.build([RUNS])


class Calibration(Base):
    def test_rebuild_is_reproducible_dedupes_snapshots_and_never_reads_bench7(self):
        a, b = BC.dump(BC.build([RUNS])), BC.dump(BC.build([RUNS]))
        self.assertEqual(a, b)
        doc = json.loads(a)
        self.assertEqual([r["run"] for r in doc["runs"]], ["runs/alpha", "runs/beta"])     # snapshot counted once, Bench7 dir not opened
        self.assertNotIn(RUNS, a)
        self.assertNotIn(os.path.expanduser("~"), a)
        recs = list(doc["runs"])
        random.Random(7).shuffle(recs)
        self.assertEqual(BC.dump(B.calibrate(recs)), a)                                 # order of the records does not matter
        self.assertEqual(doc["runs"][1]["stages"]["retries"], 1)
        self.assertEqual(doc["runs"][0]["models"], ["fake: synthetic-model"])
        self.assertEqual(doc["runs"][0]["effort"], "not recorded")

    def test_check_mode_and_symlinks(self):
        src = os.path.join(self.tmp, "src")
        shutil.copytree(os.path.join(RUNS, "alpha"), os.path.join(src, "alpha"))
        os.symlink(os.path.join(RUNS, "beta"), os.path.join(src, "linked-dir"))
        os.makedirs(os.path.join(src, "x"))
        os.symlink(os.path.join(RUNS, "beta", "orchestration.json"), os.path.join(src, "x", "orchestration.json"))
        out = os.path.join(self.tmp, "cal.json")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(BC.main(["--source", src, "--out", out]), 0)
            self.assertEqual(BC.main(["--source", src, "--out", out, "--check"]), 0)
            with open(out, "a") as fh:
                fh.write(" ")
            self.assertEqual(BC.main(["--source", src, "--out", out, "--check"]), 1)
        with open(out) as fh:
            self.assertEqual([r["run"] for r in json.loads(fh.read())["runs"]], ["src/alpha"])   # neither symlink was followed

    def test_shipped_calibration_rebuilds_from_its_own_records_with_provenance(self):
        cal = B.calibration()
        self.assertEqual(json.dumps(B.calibrate(cal["runs"]), sort_keys=True), json.dumps(cal, sort_keys=True))
        self.assertEqual(cal["label"], B.EXPERIMENTAL_LABEL)
        self.assertTrue(cal["runs"])
        for r in cal["runs"]:
            self.assertTrue(r["date"] and r["profile"] and r["models"] and r["effort"])
            self.assertFalse(r["run"].startswith("/"))
        self.assertIn("leave-one-run-out", cal["measured_error"]["method"])
        self.assertGreater(cal["measured_error"]["invocations"]["n"], 0)
        self.assertIn(B.INSUFFICIENT, cal["tokens"]["status"])

    def test_ranges_widen_with_small_n_and_too_few_samples_give_no_number(self):
        small, large = B.summary([1, 2], 2), B.summary([1, 2] * 6, 2)
        self.assertGreater(small["p90"] - small["p10"], large["p90"] - large["p10"])
        self.assertLessEqual(small["p10"], small["p50"])
        self.assertLessEqual(small["p50"], small["p90"])
        one = B.summary([1.5], 2)
        self.assertNotIn("p50", one)
        self.assertIn(B.INSUFFICIENT, one["status"])

    def test_leave_one_run_out_predicts_each_run_without_it(self):
        err = self.cal["measured_error"]
        self.assertEqual({r["run"] for r in err["per_run"]}, {"runs/alpha", "runs/beta"})
        for r in err["per_run"]:                                    # with two runs, one held out leaves n=1: never a P50
            self.assertIn(B.INSUFFICIENT, r["basis"])
            self.assertAlmostEqual(r["error"], round((r["predicted"] - r["actual"]) / r["actual"], 3))
        self.assertEqual(err["invocations_where_p50"]["n"], 0)
        self.assertTrue(all(p["predicted_s"] > 0 for p in err["per_phase"]))


class Estimate(Base):
    def plan(self, profile="standard"):
        return U.plan(self.repo, self.out, profile)

    def test_estimates_are_deterministic_on_a_fixture_plan(self):
        st = self.plan()
        a, b = B.estimate(st, cal=self.cal), B.estimate(st, cal=self.cal)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))
        ch = a["stages"]["chain"]
        self.assertEqual(ch["n"], 2)
        self.assertTrue(ch["p10"] <= ch["p50"] <= ch["p90"] <= ch["max"])
        self.assertEqual(a["invocations"]["status"], "measured ratios and exact counts")
        self.assertEqual(a["stages"]["reviewers"]["p50"], a["units"])

    def test_concurrency_changes_wall_clock_not_invocations(self):
        st = self.plan()
        one, eight = B.estimate(st, parallel=1, cal=self.cal), B.estimate(st, parallel=8, cal=self.cal)
        self.assertEqual(one["invocations"], eight["invocations"])
        self.assertEqual(one["stages"], eight["stages"])
        self.assertGreater(one["wall_minutes"]["p50"], eight["wall_minutes"]["p50"])
        self.assertGreater(one["wall_minutes"]["max"], eight["wall_minutes"]["max"])

    def test_insufficient_data_shows_no_number_and_plans_at_the_maximum(self):
        st = self.plan()
        thin = B.calibrate([r for r in self.cal["runs"] if r["run"] == "runs/alpha"])
        e = B.estimate(st, cal=thin)
        ch = e["stages"]["chain"]
        self.assertIsNone(ch["p50"])
        self.assertIn(B.INSUFFICIENT, ch["status"])
        self.assertEqual(ch["expected"], ch["max"])
        self.assertIsNone(e["invocations"]["p50"])
        self.assertIn("chain", e["invocations"]["status"])
        t = B.text(e)
        self.assertIn("chain", t)
        self.assertIn(B.INSUFFICIENT, t.split("\nchain", 1)[1].splitlines()[0])
        self.assertIn(B.EXPERIMENTAL_LABEL, t)
        st["estimate"] = e
        self.assertIn("cannot be given yet", U.advice_text(st))
        self.assertIn(B.INSUFFICIENT, e["output_tokens"])                         # tokens were never recorded

    def test_mandatory_stages_are_reserved_first_in_the_budget_plan(self):
        st = self.plan()
        n = B.estimate(st, cal=self.cal)["units"]
        e = B.estimate(st, cal=self.cal, cap=n)                                  # room for half the units with their critics
        bp = e["budget_plan"]
        self.assertEqual(bp["mandatory_first"]["first_pass_units"], n // 2)
        self.assertEqual(bp["mandatory_first"]["invocations"], 2 * (n // 2))
        self.assertEqual(bp["pass_units_that_fit"], 0)
        self.assertEqual(bp["status"], "incomplete within this cap")
        self.assertTrue(any("would not be reviewed" in g for g in bp["gaps"]))
        self.assertIn("critics", e["mandatory"]["stages"])
        big = B.estimate(st, cal=self.cal, cap=10_000)["budget_plan"]
        self.assertEqual(big["status"], "fits the planning figure")
        self.assertIsNone(B.estimate(st, cal=self.cal)["budget_plan"]["authorized"])

    def test_cost_covers_input_tokens_only(self):
        e = B.estimate(self.plan(), cal=self.cal, usd_per_mtok_in=1.0, usd_per_mtok_out=5.0)
        self.assertEqual(e["cost"]["basis"], "prices you supplied")
        self.assertIn("input tokens only", e["cost"]["covers"])


class Enforcement(Base):
    def test_reviewers_leave_room_for_their_mandatory_critics(self):
        st = U.plan(self.repo, self.out, "standard")
        B.authorize(st, 6)
        U.execute(st, "reviewer", agent("clean"), parallel=1)
        started = [uid for uid, r in st["results"].items() if r["state"] != "budget_skipped"]
        self.assertEqual(len(started), 3)
        self.assertTrue(any(r["state"] == "budget_skipped" for r in st["results"].values()))   # recorded gap, never silent
        U.execute(st, "critic", agent("agree"), parallel=1)
        self.assertEqual(B.used(st), 6)
        self.assertTrue(all(uid in st["criticism"] and st["criticism"][uid]["verdict"] == "agree" for uid in started))
        self.assertEqual(U.account(st)["coverage_status"], "incomplete")

    def test_owed_critics_are_reserved_before_new_reviewers(self):
        st = U.plan(self.repo, self.out, "standard")
        ids = [u["id"] for u in st["units"] if u["state"] == "not_run"][:2]
        U.execute(st, "reviewer", agent("clean"), parallel=1, only=ids)
        B.authorize(st, B.used(st) + 3)                                  # 2 critics owed, 1 left: no reviewer may start
        self.assertEqual(B.reviewer_room(st, B.remaining(st)), 0)
        U.execute(st, "reviewer", agent("clean"), parallel=1)
        self.assertEqual(B.used(st), 2)
        self.assertEqual(len(U.dispatch(st, self.out, "reviewer")), 0)

    def test_quick_profile_reserves_nothing(self):                    # negative: candidates-only critics are not known up front
        st = U.plan(self.repo, self.out, "quick")
        B.authorize(st, 2)
        self.assertEqual(B.reviewer_room(st, 2), 2)
        U.execute(st, "reviewer", agent("clean"), parallel=1)
        self.assertEqual(B.used(st), 2)

    def test_dispatch_reserves_the_critics_too(self):
        st = U.plan(self.repo, self.out, "standard")
        B.authorize(st, 4)
        self.assertEqual(len(U.dispatch(st, self.out, "reviewer")), 2)


class Cli(Base):
    def test_estimate_text_prints_error_and_label_and_does_not_authorize(self):
        from alharazin_security import cli
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["orchestrate", "plan", "--repo", self.repo, "--out", self.out, "--profile", "standard"]), 0)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["orchestrate", "estimate", "--out", self.out, "--text", "--invocations", "5"]), 0)
        t = buf.getvalue()
        self.assertIn(B.EXPERIMENTAL_LABEL, t)
        self.assertIn("calibration error (leave-one-run-out", t)
        self.assertIn("cap 5", t)
        self.assertIsNone((U.load(self.out).get("budget") or {}).get("authorized_invocations"))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["orchestrate", "estimate", "--out", self.out]), 0)
        self.assertIn("measured_error", json.loads(buf.getvalue())["calibration"])


if __name__ == "__main__":
    unittest.main()
