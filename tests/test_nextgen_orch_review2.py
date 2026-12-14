"""Regression tests for the narrow re-review codex-orch2 (acceptance/orchestrator/review/codex-orch2-review.md) of the codex-orch1 fixes."""
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "skills"))
from alharazin_security import controls as CT  # noqa: E402
from alharazin_security import coverage as COV  # noqa: E402
from alharazin_security import deps as D  # noqa: E402
from alharazin_security import frameworks as F  # noqa: E402
from alharazin_security import orchestrate as O  # noqa: E402
from alharazin_security import passes as P  # noqa: E402
from alharazin_security import repair as R  # noqa: E402
from alharazin_security import secretscan as S  # noqa: E402
from alharazin_security import unitreview as U  # noqa: E402
import install as I  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "orchestrator_app")
AGENT = os.path.join(HERE, "orch_fake_agent.py")
AWS = "AKIA" + "QX7RZ2M4KD9WTBNP"            # synthetic


def agent(mode, name=None):
    return O.CommandAdapter([sys.executable, AGENT, mode, "0"], name=name or f"fake-{mode}", model="none", provider="test-subprocess")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(FIX, self.repo)
        self.out = os.path.join(self.tmp, "out")

    def tearDown(self):
        for d, ds, fs in os.walk(self.tmp):
            os.chmod(d, 0o700)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sel(self, st):
        return [u for u in st["units"] if u["state"] not in ("not_selected", "context_incomplete")]


class Orchestrator(Base):
    def test_symlinked_output_ancestor_is_refused(self):
        real = os.path.join(self.tmp, "elsewhere")
        os.makedirs(real)
        os.symlink(real, os.path.join(self.repo, "sdi-drift-out"))
        with self.assertRaises(ValueError):
            U.plan(self.repo, os.path.join(self.repo, "sdi-drift-out", "orch"), "quick")
        self.assertEqual(os.listdir(real), [])

    def test_file_unreadable_after_planning_is_stale_never_clean(self):
        st = U.plan(self.repo, self.out, "quick")
        uid = self.sel(st)[0]["id"]
        real = U._read_beneath
        with mock.patch.object(U, "_read_beneath", side_effect=lambda root, rel, limit=U.CTX_BYTES + 1: None if rel == "shop/auth.py" else real(root, rel, limit)):
            U.execute(st, "reviewer", agent("clean"), parallel=1, only=[uid])
        self.assertEqual(st["results"][uid]["state"], "stale_context")

    def test_hard_linked_threat_model_is_not_read(self):
        secret = os.path.join(self.tmp, "outside.md")
        with open(secret, "w") as fh:
            fh.write("MARKER-THREAT-9\n")
        os.link(secret, os.path.join(self.repo, "THREAT_MODEL.md"))
        st = U.plan(self.repo, self.out, "quick")
        self.assertEqual(st["inventory"]["threat_model"]["status"], "not provided")
        self.assertNotIn("MARKER-THREAT-9", json.dumps(st))

    def test_stale_dispatch_updates_the_unit_state(self):
        st = U.plan(self.repo, self.out, "quick")
        with open(os.path.join(self.repo, "shop", "app.py"), "a") as fh:
            fh.write("\n# changed\n")
        U.dispatch(st, self.out, "reviewer")
        self.assertTrue(U.account(st)["unit_counts"]["stale_context"] > 0)

    def test_controls_scanner_skips_secret_files(self):
        with open(os.path.join(self.repo, "secrets.json"), "w") as fh:
            fh.write('{"x": "MARKER-CTL", "mw": "django.middleware.csrf.CsrfViewMiddleware"}\n')
        self.assertNotIn("secrets.json", json.dumps(CT.scan_controls(self.repo)))

    def test_whitespace_link_evidence_and_deep_nesting(self):
        st = U.plan(self.repo, self.out, "quick")
        u = {"id": "PX-CHAI-" + "c" * 10, "pass": "chain", "subsystem": "shop", "entry_point": "e", "trust_boundary": "t", "attack_class": "c",
             "files": ["shop/app.py"], "state": "not_run", "pass_context": {"links": [{"id": "grp-1"}, {"id": "grp-2"}]}}
        st["units"].append(u)
        p = U.make_packet(st, u)
        doc = {"unit_id": u["id"], "packet_sha256": p["sha256"], "result": "no_candidate", "reviewed_paths": p["context_files"], "candidates": [],
               "limitations": "", "link_evidence": [{"candidate_id": "grp-1", "holds": False, "evidence": "   "}, {"candidate_id": "grp-2", "holds": False, "evidence": "x"}]}
        self.assertEqual(U.validate_result(doc, p, self.repo, "r")[0], "malformed")
        self.assertIsNone(O.extract_json("<<<SDI-JSON\n" + "[" * 100000 + "]" * 100000 + "\nSDI-JSON>>>"))

    def test_chain_not_added_under_an_unrelated_focus_class(self):
        st = U.plan(self.repo, self.out, "focused", focus_classes=["authentication-authorization"])
        uid = self.sel(st)[0]["id"]
        mk = lambda i, line, cwe: {"id": i, "file": "shop/app.py", "line": line, "cwe": cwe, "title": cwe, "verdict": "needs_validation"}
        st["results"][uid] = {"state": "reviewed_candidate", "errors": [], "doc": {}, "candidates": [mk("cand-a", 28, "CWE-862"), mk("cand-b", 52, "CWE-78")]}
        U.build_passes(st, ["chain"])
        self.assertFalse([u for u in st["units"] if u.get("pass") == "chain"])

    def test_budget_skipped_critic_can_be_retried(self):
        st = U.plan(self.repo, self.out, "standard")
        ids = [u["id"] for u in self.sel(st)][:2]
        U.execute(st, "reviewer", agent("clean"), parallel=1, only=ids)
        U.execute(st, "critic", agent("agree", name="other"), parallel=1, max_invocations=0, only=ids)
        self.assertEqual({st["criticism"][i]["verdict"] for i in ids}, {"budget_skipped"})
        self.assertEqual(sorted(U.pending(st, "critic", ids)), sorted(ids))

    def test_pass_units_are_not_truncated(self):
        u = P._unit("lifecycle", "k", [f"f{i}.py" for i in range(25)], "s", "lifecycle", {})
        self.assertEqual(len(u["files"]), 25)

    def test_non_utf8_names_do_not_crash_unit_ids(self):
        COV.unit_id("s", "a\udcff.py:f", "t", "c")


class Reaper(unittest.TestCase):
    def test_report_reader_handles_a_high_descriptor(self):
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = 1500
        if hard != resource.RLIM_INFINITY and hard < want + 10:
            self.skipTest("descriptor limit too low")
        resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want + 10), hard))
        self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        r, w = os.pipe()
        os.dup2(r, want)
        os.close(r)
        try:
            os.write(w, b"hello")
            os.close(w)
            self.assertEqual(R._read_report(want, time.monotonic() + 2), b"hello")
        finally:
            os.close(want)


class Installer(unittest.TestCase):
    def setUp(self):
        self.h = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.h, True)
        self.sk = os.path.join(self.h, ".claude", "skills")

    def test_directory_symlink_makes_the_folder_foreign(self):
        I.install("claude", "user", self.h, self.h)
        d = os.path.join(self.sk, "alharazin-security")
        os.symlink(self.h, os.path.join(d, "linkdir"))
        pkg = I._snap_pkg(os.path.join(I.HERE, "alharazin-security"))
        with mock.patch.object(I, "known_versions", return_value={"alharazin-security": {I._digest(pkg)}}):
            done, kept = I.update("claude", "user", self.h, self.h)
        self.assertTrue(os.path.islink(os.path.join(d, "linkdir")))
        self.assertTrue(any("alharazin-security " in k or k.endswith("kept)") for k in kept))

    def test_failed_restore_is_reported_with_the_backup_location(self):
        I.install("claude", "user", self.h, self.h)
        with open(os.path.join(self.sk, "alharazin-security", "SKILL.md"), "a") as fh:
            fh.write("edit\n")
        real = os.rename
        calls = {"n": 0}

        def flaky(src, dst, *a, **kw):
            calls["n"] += 1
            if calls["n"] == 2:                 # the restore after the aside-move
                raise OSError("simulated")
            return real(src, dst, *a, **kw)
        with mock.patch.object(I.os, "rename", side_effect=flaky):
            with self.assertRaises(SystemExit) as cm:
                I.update("claude", "user", self.h, self.h)
        self.assertIn("your copy is at", str(cm.exception))


class Secrets(unittest.TestCase):
    def test_value_inside_a_filename_is_redacted(self):
        recs = S.scan_text(f"keys/x{AWS}y.txt", f'k = "{AWS}"\n')
        self.assertNotIn(AWS, json.dumps(recs))
        recs = S.scan_text("conf/hunter2secretpw.txt", 'password = "hunter2secretpw"\n')
        self.assertNotIn("hunter2secretpw", json.dumps(recs))

    def test_merge_resolution_is_scanned(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=d, check=True, capture_output=True)
        g("init", "-q", "-b", "main")
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write("x = 1\n")
        g("add", "-A"); g("commit", "-qm", "base")
        g("checkout", "-qb", "side")
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write("x = 2\n")
        g("commit", "-qam", "side")
        g("checkout", "-q", "main")
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write("x = 3\n")
        g("commit", "-qam", "main")
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "merge", "-q", "side"], cwd=d, capture_output=True)
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write(f'key = "{AWS}"\n')
        g("commit", "-qam", "resolve")
        g("checkout", "-q", "main")
        recs = S.scan_history(d, 1)
        self.assertEqual([r["format"] for r in recs], ["aws-access-key-id"])


class DepsAndFrameworks(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p) or self.d, exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)

    def test_cargo_declared_name_other_version_is_transitive(self):
        self.w("Cargo.toml", '[package]\nname = "app"\n\n[dependencies]\nleaf = "1.0"\nparent = "1"\n')
        self.w("Cargo.lock", '[[package]]\nname = "app"\nversion = "1.0.0"\ndependencies = [\n "leaf 1.0.0",\n "parent",\n]\n\n'
                             '[[package]]\nname = "parent"\nversion = "1.0.0"\nsource = "r"\ndependencies = [\n "leaf 2.0.0",\n]\n\n'
                             '[[package]]\nname = "leaf"\nversion = "1.0.0"\nsource = "r"\n\n[[package]]\nname = "leaf"\nversion = "2.0.0"\nsource = "r"\n')
        r = D.relationship(self.d, {"file": "Cargo.lock", "evidence": {"ecosystem": "crates.io", "package": "leaf", "version": "2.0.0"}})
        self.assertEqual(r["relationship"], "transitive")
        self.assertEqual(r["dependency_paths"], [["app@1.0.0", "parent@1.0.0", "leaf@2.0.0"]])

    def test_poetry_root_locked_at_two_versions_is_ambiguous(self):
        self.w("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.10"\nreq = "*"\n')
        self.w("poetry.lock", '[[package]]\nname = "req"\nversion = "1.0"\n\n[package.dependencies]\nleaf = "*"\n\n'
                              '[[package]]\nname = "req"\nversion = "2.0"\n\n[[package]]\nname = "leaf"\nversion = "1.0"\n')
        r = D.relationship(self.d, {"file": "poetry.lock", "evidence": {"ecosystem": "PyPI", "package": "leaf", "version": "1.0"}})
        self.assertNotIn("dependency_paths", r)
        self.assertIn("ambiguous", r["paths_status"])

    def test_cargo_same_name_version_two_sources_is_ambiguous(self):
        g = D._lock_graph('[[package]]\nname = "app"\nversion = "1"\ndependencies = [\n "x 1.0",\n]\n\n[[package]]\nname = "x"\nversion = "1.0"\n'
                          'source = "a"\n\n[[package]]\nname = "x"\nversion = "1.0"\nsource = "b"\n', "cargo")
        self.assertEqual(g["app@1"][1], [])
        self.assertIn("_ambiguous", g)

    def test_maven_info_prefix_and_gradle_substitution(self):
        tree = ("[INFO] com.example:app:jar:1.0\n[INFO] +- org.a:b:jar:1.0:compile\n[INFO] |  \\- org.c:d:jar:2.0:compile\n")
        self.assertEqual(D.tree_paths(tree, "org.c:d", "2.0"), [["com.example:app@1.0", "org.a:b@1.0", "org.c:d@2.0"]])
        gt = "runtimeClasspath\n+--- org:parent:1.0\n|    \\--- org:lib:1.0 -> com.replace:lib2:3.0\n"
        self.assertEqual(D.tree_paths(gt, "com.replace:lib2", "3.0"), [["org:parent@1.0", "com.replace:lib2@3.0"]])
        self.assertEqual(D.tree_paths(gt, "org:lib", ""), [])           # never a fabricated org:lib@com.replace

    def test_unevaluable_ranges_need_review(self):
        ev = {"upgrade_to": "1.1.0", "relationship": "direct",
              "observations": [{"affected_ranges": [{"type": "ECOSYSTEM", "events": []}, {"type": "last_known_affected", "range": "<= 1.2.0"}]}]}
        self.assertEqual(D.remediation(ev)["remediation_feasibility"], "needs-review")

    def test_reachability_and_lifecycle_forms(self):
        self.w("app.py", "\n" * 20000 + "import requests\n")
        t0 = time.perf_counter()
        self.assertEqual(D.reachability(self.d, "PyPI", "requests")["reachability"], "imported")
        self.assertLess(time.perf_counter() - t0, 1.5)
        for line in ("pub fn revoke_token(x: u8) {", "public Map<String, List<Item>> getItems(int a) {"):
            self.assertIsNotNone(P._FN_LEX.match(line), line)
        self.assertIsNone(P._FN_LEX.match("    return create_x(1)"))

    def test_controls_and_frameworks_installed_vs_applied(self):
        self.w("package.json", '{"dependencies": {"express": "4", "express-rate-limit": "7", "helmet": "7"}}')
        self.w("pnpm-lock.yaml", "express-rate-limit: 7\n")
        self.w("server.js", "const rateLimiter = require('express-rate-limit');\n")
        self.assertNotEqual(CT.scan_controls(self.d)["rate-limit"]["state"], "present")
        self.assertEqual(F.scan(self.d)["matrix"]["express"]["rate-limit"]["state"], "installed")


if __name__ == "__main__":
    unittest.main()
