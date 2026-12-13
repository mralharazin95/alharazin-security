"""RR-4: containers started for a runner request are named with the request's tag and removed after the request, even if they outlive the
runner's process-group kill. Real Docker (skipped, and reported as not executed, where Docker is unusable)."""
import os, subprocess, unittest
from unittest import mock

from alharazin_security import runner as RN, sandbox as S

IMG = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"


class Naming(unittest.TestCase):
    def test_wrap_names_containers_only_with_a_valid_run_tag(self):
        sb = S.Sandbox(requested="docker", image=IMG); sb.effective = "docker"
        with mock.patch.dict(os.environ, {"ALHARAZIN_RUN_TAG": "alhrun-0123456789abcdef"}):
            a = sb.wrap(["true"], "/tmp")
        self.assertTrue(a[a.index("--name") + 1].startswith("alhrun-0123456789abcdef-"))
        for bad in ("", "x;rm -rf /", "UPPER"):
            with mock.patch.dict(os.environ, {"ALHARAZIN_RUN_TAG": bad}):
                self.assertNotIn("--name", sb.wrap(["true"], "/tmp"))
        from alharazin_security import execprofile as X
        with mock.patch.dict(os.environ, {"ALHARAZIN_RUN_TAG": "alhrun-0123456789abcdef"}):
            self.assertEqual(X.lint_docker_argv(sb.wrap(["true"], "/tmp", workdir_mode="ro")), [], "the strict docker argv policy accepts --name")


@unittest.skipUnless(S.docker_works() is None, "Docker not usable: RR-4 real-container test NOT executed")
class RealContainers(unittest.TestCase):
    def test_unreachable_daemon_fails_closed(self):
        class C: pass
        cfg = C(); cfg.docker_host = "unix:///tmp/alh-no-such-docker.sock"
        with self.assertRaises(RN.RunnerError):
            RN.remove_tagged_containers(cfg, "alhrun-x-0123")

    def test_tags_differ_between_runner_instances_and_requests(self):
        self.assertTrue(RN.run_tag("a" * 32).startswith("alhrun-" + RN._INSTANCE + "-"))
        self.assertNotEqual(RN.run_tag("a" * 32), RN.run_tag("b" * 32))

    def test_tagged_container_is_removed_and_others_are_kept(self):
        class C: pass
        cfg = C(); cfg.docker_host = subprocess.run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], capture_output=True, text=True).stdout.strip()
        tag = "alhrun-" + os.urandom(8).hex()
        mine = subprocess.run(["docker", "run", "-d", "--pull", "never", "--name", tag + "-left", IMG, "sleep", "120"], capture_output=True, text=True)
        other = subprocess.run(["docker", "run", "-d", "--pull", "never", "--name", "keep-" + tag, IMG, "sleep", "120"], capture_output=True, text=True)
        self.addCleanup(subprocess.run, ["docker", "rm", "-f", "keep-" + tag, tag + "-left"], capture_output=True)
        self.assertEqual(mine.returncode, 0, mine.stderr)
        removed = RN.remove_tagged_containers(cfg, tag)
        self.assertEqual(len(removed), 1)
        names = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
        self.assertNotIn(tag + "-left", names); self.assertIn("keep-" + tag, names)


if __name__ == "__main__":
    unittest.main()


class RunnerTagReachesSandbox(unittest.TestCase):
    def test_real_runner_tag_names_the_container(self):
        # MR2-1 (Codex R2): the generated tag (48 chars) was longer than the sandbox accepted, so no container was ever named
        from alharazin_security import execprofile as X
        sb = S.Sandbox(requested="docker", image=IMG); sb.effective = "docker"
        tag = RN.run_tag("0123456789abcdef0123456789abcdef")
        with mock.patch.dict(os.environ, {"ALHARAZIN_RUN_TAG": tag}):
            a = sb.wrap(["true"], "/tmp", workdir_mode="ro")
        self.assertIn("--name", a)
        self.assertTrue(a[a.index("--name") + 1].startswith(tag + "-"))
        self.assertEqual(X.lint_docker_argv(a), [])
