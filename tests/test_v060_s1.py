"""WP-S1 (H-05): opt-in verifier service under a separate OS identity.

Every test that starts the service runs it as the test's own uid: these are labelled "simulated: same uid". They exercise the protocol,
the re-run of the gates from git objects, the record binding and the fail-closed labels; they cannot show that the OS keeps a second user
out (that needs the owner's setup, scripts/h05/). The product must never claim separation in these runs, and the tests check that."""
import contextlib, hashlib, io, json, os, shutil, socket, subprocess, sys, tempfile, threading, unittest
from unittest import mock

from alharazin_security import cli, runner as RN, verifier as VF

HERE = os.path.dirname(os.path.abspath(__file__))
STUB = os.path.join(HERE, "fixtures", "v060", "s1", "stub_cli.py")
IMG = "python:3.12-slim@sha256:" + "b" * 64
ROOT = os.path.join(HERE, "..")


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid"] + list(a), cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


def write(p, data):
    with open(p, "wb" if isinstance(data, bytes) else "w") as fh:
        fh.write(data)


def read(p, mode="r"):
    with open(p, mode) as fh:
        return fh.read()


def short_tmp():
    d = tempfile.mkdtemp(prefix="vf-")
    if len(d) > 70:                                   # AF_UNIX paths are limited to ~104 bytes on macOS
        shutil.rmtree(d)
        d = tempfile.mkdtemp(prefix="vf-", dir="/tmp")
    return d


@unittest.skipUnless(shutil.which("git") and os.name == "posix", "git/POSIX needed: verifier tests NOT executed")
class Base(unittest.TestCase):
    def setUp(self):
        self.d = short_tmp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo"); os.makedirs(self.repo)
        git(self.repo, "init", "-q", "-b", "main")
        write(os.path.join(self.repo, "app.py"), "v = 1\n"); git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "base")
        self.base = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "-qb", "alharazin-security/fix-t")
        write(os.path.join(self.repo, "app.py"), "v = 2\n"); git(self.repo, "commit", "-qam", "fix")
        self.tip = git(self.repo, "rev-parse", "HEAD")
        self.state = os.path.join(self.d, "state"); os.makedirs(os.path.join(self.state, "plans"), mode=0o700); os.chmod(self.state, 0o700)
        self.sockdir = os.path.join(self.d, "run"); os.makedirs(self.sockdir, mode=0o750)
        self.sock = os.path.join(self.sockdir, "s")
        self.plan = os.path.join(self.d, "plan.json")
        self.install_plan({"schema": "alharazin-fix-plan/1", "branch": "alharazin-security/fix-t", "base": self.base,
                           "sandbox": {"mode": "docker", "image": IMG, "scope": "all", "scanner_image": IMG}})
        p = mock.patch.object(RN, "remove_tagged_containers", return_value=[]); p.start(); self.addCleanup(p.stop)

    def install_plan(self, doc, install=True):
        text = json.dumps(doc).encode()
        write(self.plan, text)
        self.psha = hashlib.sha256(text).hexdigest()
        if install:                                    # the owner's action (sudo install ... plans/<sha>.json) in a real setup
            write(os.path.join(self.state, "plans", self.psha + ".json"), text)

    def config(self, **kw):
        doc = {"schema": VF.SCHEMA, "client_uid": os.getuid(), "socket": self.sock, "state_dir": self.state,
               "cli": [sys.executable, STUB], "docker_host": "unix:///tmp/alh-test-docker.sock"}
        doc.update(kw)
        p = os.path.join(self.d, "config.json"); write(p, json.dumps(doc)); os.chmod(p, 0o644)
        return p

    def start(self, simulate=True, **kw):
        """simulated: same uid. The service runs in this process, as this uid."""
        svc = VF.Service(self.config(**kw), simulate=simulate)

        def run():
            try:
                svc.serve()
            except OSError:
                pass
        t = threading.Thread(target=run, daemon=True); t.start()
        self.addCleanup(svc.close)
        return svc

    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def submit(self):
        return VF.submit(self.sock, self.repo, self.plan, self.psha, os.path.join(self.d, "out"))


class StartRefusals(Base):
    def test_service_refuses_the_clients_own_uid_without_simulation(self):
        with self.assertRaisesRegex(VF.VerifierError, "not separation"):
            VF.Service(self.config(), simulate=False)

    def test_service_refuses_a_config_others_can_write(self):
        p = self.config(); os.chmod(p, 0o666)
        with self.assertRaisesRegex(VF.VerifierError, "not writable by group or others"):
            VF.Service(p, simulate=True)

    def test_service_refuses_a_state_dir_the_group_can_read(self):
        os.chmod(self.state, 0o750)
        with self.assertRaisesRegex(VF.VerifierError, "mode 0700"):
            VF.Service(self.config(), simulate=True)

    def test_service_refuses_a_key_the_group_can_read(self):
        k = os.path.join(self.state, "key"); write(k, "k" * 64); os.chmod(k, 0o640)
        with self.assertRaises(PermissionError):
            VF.Service(self.config(), simulate=True)

    def test_created_key_is_private(self):
        self.start()
        st = os.lstat(os.path.join(self.state, "key"))
        self.assertEqual(st.st_mode & 0o777, 0o600)

    def test_doctor_sees_paths_the_caller_could_replace(self):
        f = os.path.join(self.d, "engine.pyz"); write(f, "x")
        self.assertIn(os.path.realpath(f), VF.caller_can_replace(f))
        if os.getuid() != 0:
            self.assertEqual(VF.caller_can_replace("/bin/sh"), [])            # root-owned chain

    def test_peer_uid_comes_from_the_kernel(self):
        a, b = socket.socketpair(socket.AF_UNIX)
        self.addCleanup(a.close); self.addCleanup(b.close)
        self.assertEqual(VF.peer_uid(a), os.getuid())


class SimulatedSameUid(Base):
    """simulated: same uid. Positive protocol path, and the label never claims separation."""

    def test_gates_rerun_from_git_objects_record_signed_kept_and_confirmed(self):
        svc = self.start()
        write(os.path.join(self.repo, "app.py"), "bad uncommitted agent edit\n")   # workspace files are never read
        res = self.submit()
        rec = res["record"]
        self.assertTrue(rec["accepted"], rec)
        self.assertEqual((rec["commit"], rec["base"], rec["plan_sha256"]), (self.tip, self.base, self.psha))
        self.assertEqual(rec["tree"], git(self.repo, "rev-parse", self.tip + "^{tree}"))
        self.assertTrue(RN.check(svc.key, rec)); self.assertTrue(rec["simulated"])
        kept = json.loads(read(os.path.join(self.state, "evidence", "runs", rec["nonce"], VF.RESULT)))
        self.assertEqual(kept, rec)
        report = json.loads(read(os.path.join(self.state, "evidence", "runs", rec["nonce"], "out", "fix-check", "fix-check-report.json")))
        self.assertEqual(report["app"], "v = 2\n")                                            # the committed tip, from the bundle
        ok, probs = RN.verify_audit(os.path.join(self.state, "evidence"), svc.key); self.assertTrue(ok, probs)
        self.assertEqual(res["trust"]["level"], "same-user-restricted")
        self.assertIn("RESTRICTED (H-05)", res["label"]); self.assertNotIn("verified by separate identity", res["label"])
        c = VF.confirm(self.sock, res["path"], self.repo, self.psha)
        self.assertTrue(c["ok"], c["checks"]); self.assertFalse(c["separated"])
        self.assertEqual(c["merge"], f"git merge --ff-only {self.tip}")

    def test_cli_paths_stay_restricted_exit_3(self):
        self.start()
        rc, out, err = self.main("fix-check", "--repo", self.repo, "--plan", self.plan, "--plan-sha256", self.psha, "--verifier", self.sock,
                                 "--out", os.path.join(self.d, "out"))
        self.assertEqual(rc, 3, out + err)
        self.assertIn("REPAIR GATE ACCEPTED", out); self.assertIn("RESTRICTED (H-05)", out); self.assertNotIn("separate identity", out)
        rp = os.path.join(self.d, "out", "fix-check", VF.CLIENT_RESULT)
        rc, out, err = self.main("verify-repair", "--trusted", "--verifier", self.sock, "--repo", self.repo, "--plan-sha256", self.psha, rp)
        self.assertEqual(rc, 3, out + err); self.assertIn("RECORD CONFIRMED", out); self.assertIn("RESTRICTED (H-05)", out)
        self.assertNotIn("verified by separate identity", out)
        rc, out, _ = self.main("verifier", "doctor", "--socket", self.sock)
        self.assertEqual(rc, 1); self.assertIn("NOT SEPARATED", out)

    def test_doctor_fails_closed_on_same_uid(self):
        self.start()
        doc = VF.doctor(self.sock)
        self.assertFalse(doc["separated"])
        failed = {c["check"] for c in doc["checks"] if not c["ok"]}
        self.assertIn("socket is owned by another uid than the caller", failed)
        self.assertIn("service is not in simulated mode", failed)
        self.assertIn("caller cannot read the signing key", failed)

    def test_doctor_never_passes_even_if_the_caller_uid_looked_different(self):
        # simulated: same uid, with the caller's uid faked: the key is still readable and the service says simulated, so no claim
        self.start()
        with mock.patch.object(VF.os, "getuid", return_value=os.getuid() + 4242):
            doc = VF.doctor(self.sock)
        self.assertFalse(doc["separated"])
        self.assertNotIn("verified by separate identity", VF.label(doc))

    def test_label_says_separated_only_when_doctor_proved_it(self):
        # simulated: same uid; doctor's verdict is replaced to test the label logic of confirm alone
        self.start()
        res = self.submit()
        fake = {"separated": True, "caller_uid": 501, "verifier_uid": 444, "verifier_user": "_alhverify", "checks": [], "warnings": []}
        with mock.patch.object(VF, "doctor", return_value=fake):
            c = VF.confirm(self.sock, res["path"], self.repo, self.psha)
        self.assertTrue(c["ok"], c["checks"])
        self.assertFalse(c["separated"])   # the answer came from the uid that really serves the socket (this one), not the 444 doctor "saw"
        self.assertNotIn("separate identity", c["label"])
        rec = dict(res["record"]); fake["verifier_uid"] = rec["verifier"]["uid"]
        with mock.patch.object(VF, "doctor", return_value=fake):
            c = VF.confirm(self.sock, res["path"], self.repo, self.psha)
        self.assertTrue(c["separated"], c["checks"]); self.assertIn("verified by separate identity _alhverify", c["label"])

    def test_rejected_patch_is_signed_as_rejected(self):
        self.start()
        write(os.path.join(self.repo, "app.py"), "bad = 1\n"); git(self.repo, "commit", "-qam", "bad")
        res = self.submit()
        self.assertFalse(res["record"]["accepted"]); self.assertEqual(res["record"]["fix_check_exit"], 1)
        c = VF.confirm(self.sock, res["path"], self.repo, self.psha)
        self.assertFalse(c["ok"]); self.assertIn("the gates accepted the patch", {x["check"] for x in c["checks"] if not x["ok"]})


class Attacks(Base):
    """simulated: same uid. What the agent can try against the protocol and the record."""

    def failed(self, c):
        return {x["check"] for x in c["checks"] if not x["ok"]}

    def test_edited_record_is_not_confirmed(self):
        self.start()
        write(os.path.join(self.repo, "app.py"), "bad = 1\n"); git(self.repo, "commit", "-qam", "bad")
        res = self.submit()
        rec = json.loads(read(res["path"])); rec["accepted"] = True; rec["fix_check_exit"] = 0
        write(res["path"], json.dumps(rec))
        c = VF.confirm(self.sock, res["path"], self.repo, self.psha)
        self.assertIn("the verifier confirms it issued exactly this record", self.failed(c))

    def test_record_signed_with_a_stolen_key_but_never_issued_is_not_confirmed(self):
        svc = self.start()
        rec = RN.sign(svc.key, {"kind": "alh-verifier-result", "v": 1, "nonce": "c" * 32, "commit": self.tip, "accepted": True,
                                "plan_sha256": self.psha, "branch": "alharazin-security/fix-t"})
        p = os.path.join(self.d, "forged.json"); write(p, json.dumps(rec))
        c = VF.confirm(self.sock, p, self.repo, self.psha)
        self.assertIn("the verifier confirms it issued exactly this record", self.failed(c))

    def test_branch_moved_after_verification_toctou(self):
        self.start()
        res = self.submit()
        write(os.path.join(self.repo, "app.py"), "v = 3  # after the check\n"); git(self.repo, "commit", "-qam", "later")
        c = VF.confirm(self.sock, res["path"], self.repo, self.psha)
        self.assertIn("the branch still points at the verified commit", self.failed(c)); self.assertIsNone(c["merge"])

    def test_old_record_replayed_for_a_new_commit_is_refused(self):
        self.start()
        old = self.submit()
        git(self.repo, "commit", "-q", "--amend", "-m", "rewritten")           # same tree, other commit
        c = VF.confirm(self.sock, old["path"], self.repo, self.psha)
        self.assertIn("the branch still points at the verified commit", self.failed(c))

    def test_other_plan_fingerprint_is_refused(self):
        self.start()
        res = self.submit()
        c = VF.confirm(self.sock, res["path"], self.repo, "d" * 64)
        self.assertIn("graded under the authorized plan", self.failed(c))

    def test_withdrawn_plan_revokes_old_records(self):
        self.start()
        res = self.submit()
        os.unlink(os.path.join(self.state, "plans", self.psha + ".json"))
        c = VF.confirm(self.sock, res["path"], self.repo, self.psha)
        self.assertIn("the plan is still approved in the verifier", self.failed(c))

    def test_plan_not_installed_by_the_owner_is_refused(self):
        self.start()
        self.install_plan({"schema": "alharazin-fix-plan/1", "branch": "alharazin-security/fix-t", "base": self.base,
                           "sandbox": {"mode": "docker", "image": IMG, "scope": "all", "scanner_image": IMG}, "x": 1}, install=False)
        with self.assertRaisesRegex(VF.VerifierError, "not approved by the owner"):
            self.submit()

    def test_plan_that_runs_agent_code_outside_docker_is_refused(self):
        self.start()
        self.install_plan({"schema": "alharazin-fix-plan/1", "branch": "alharazin-security/fix-t", "base": self.base,
                           "sandbox": {"mode": "off", "image": "", "scope": "tests"}})
        with self.assertRaisesRegex(VF.VerifierError, "sandbox mode `docker`"):
            self.submit()

    def test_request_nonce_cannot_be_replayed(self):
        self.start()
        data = b"x"
        req = {"op": "verify", "plan_sha256": self.psha, "commit": self.tip, "nonce": "e" * 32, "bundle_size": 1}
        r = subprocess.run(["git", "bundle", "create", os.path.join(self.d, "b"), "refs/heads/alharazin-security/fix-t"], cwd=self.repo,
                           capture_output=True)
        self.assertEqual(r.returncode, 0)
        data = read(os.path.join(self.d, "b"), "rb"); req["bundle_size"] = len(data)
        VF.call(self.sock, req, data)
        with self.assertRaisesRegex(VF.VerifierError, "replayed request"):
            VF.call(self.sock, req, data)

    def test_unauthorized_peer_is_refused(self):
        self.start(simulate=False, client_uid=os.getuid() + 4242, cli=None)  # real-mode authorization test must use the protected default gate CLI
        with self.assertRaisesRegex(VF.VerifierError, "unauthorized peer"):
            VF.call(self.sock, {"op": "hello"})

    def test_malformed_requests_are_refused_and_the_service_keeps_serving(self):
        self.start(max_bundle_bytes=1000)
        for req, msg in (({"op": "hello", "extra": 1}, "wrong fields"), ({"op": "sign"}, "unknown operation"),
                         ({"op": "verify", "plan_sha256": self.psha, "commit": self.tip, "nonce": "f" * 32, "bundle_size": 10 ** 6}, "bundle_size"),
                         ({"op": "verify", "plan_sha256": "../x", "commit": self.tip, "nonce": "f" * 32, "bundle_size": 1}, "64 hex")):
            with self.assertRaisesRegex(VF.VerifierError, msg):
                VF.call(self.sock, req)
        s = socket.socket(socket.AF_UNIX); s.connect(self.sock); s.sendall(b"{" * (VF.MAX_LINE + 10) + b"\n")
        self.assertIn(b"longer than", s.makefile("rb").readline()); s.close()
        self.assertTrue(VF.call(self.sock, {"op": "hello"})[0]["simulated"])

    def test_garbage_bundle_is_refused(self):
        self.start()
        data = b"not a bundle\n" * 10
        with self.assertRaisesRegex(VF.VerifierError, "git fetch failed"):
            VF.call(self.sock, {"op": "verify", "plan_sha256": self.psha, "commit": self.tip, "nonce": "a" * 32, "bundle_size": len(data)}, data)

    def test_bundle_without_the_commit_is_refused(self):
        self.start()
        git(self.repo, "branch", "other", self.base)
        subprocess.run(["git", "bundle", "create", os.path.join(self.d, "b"), "refs/heads/other"], cwd=self.repo, check=True, capture_output=True)
        data = read(os.path.join(self.d, "b"), "rb")
        with self.assertRaisesRegex(VF.VerifierError, "rev-parse failed|not in the submitted objects"):
            VF.call(self.sock, {"op": "verify", "plan_sha256": self.psha, "commit": self.tip, "nonce": "b" * 32, "bundle_size": len(data)}, data)

    def test_fake_socket_owned_by_the_caller_is_never_separated(self):
        # the agent starts its own "verifier" (same uid) and points the client at it
        self.start()
        doc = VF.doctor(self.sock)
        self.assertFalse(doc["separated"])
        rc, out, _ = self.main("verify-repair", "--trusted", "--repo", self.repo, os.path.join(self.d, "nothing.json"))
        self.assertEqual(rc, 2)


class OwnerScripts(unittest.TestCase):
    def test_setup_scripts_parse_and_refuse_without_root(self):
        for name in ("setup-macos.sh", "setup-linux.sh"):
            p = os.path.join(ROOT, "scripts", "h05", name)
            self.assertEqual(subprocess.run(["bash", "-n", p], capture_output=True).returncode, 0, name)
            if os.getuid() != 0:                     # the guard is the first command: nothing is created without root
                r = subprocess.run(["bash", p, "nobody", "/nonexistent.pyz"], capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, r.stderr); self.assertIn("as root", r.stderr)
            text = read(p)
            self.assertIn("doctor", text); self.assertNotIn("/Users/", text.replace("/Users/$", ""))

    def test_help_states_restricted(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["verifier", "--help"])
        self.assertIn("RESTRICTED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
