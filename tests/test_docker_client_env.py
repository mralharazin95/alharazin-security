"""Runner review follow-up: the Docker CLIENT must keep its connection settings (DOCKER_HOST, ...) when the engine scrubs the environment,
otherwise a scrubbed HOME silently loses the daemon; the settings must never be forwarded into the container."""
import json, os, shutil, stat, sys, tempfile, unittest

from alharazin_security import repair as R, sandbox as S

FAKE = "#!" + sys.executable + "\nimport json, os, sys\njson.dump({'argv': sys.argv[1:], 'env': dict(os.environ)}, open(os.environ['FAKE_OUT'], 'w'))\n"


class DockerClientEnv(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.fake = os.path.join(self.d, "docker"); open(self.fake, "w").write(FAKE); os.chmod(self.fake, 0o755)
        self.out = os.path.join(self.d, "rec.json")
        for k, v in (("DOCKER_HOST", "unix:///owner/docker.sock"), ("FAKE_OUT", self.out), ("SECRET_TOKEN", "x")):
            old = os.environ.get(k); os.environ[k] = v
            self.addCleanup(lambda k=k, old=old: os.environ.pop(k, None) if old is None else os.environ.__setitem__(k, old))

    def run_it(self, boxed):
        sb = S.Sandbox(requested="docker", image="python:3.12-slim@sha256:" + "a" * 64, binary=self.fake)
        sb.effective = "docker" if boxed else "none"
        R.run_argv("python3 -c pass", {}, self.d, 30, ["FAKE_OUT"], sb=sb)
        return json.load(open(self.out))

    def test_boxed_docker_client_gets_its_connection_settings(self):
        rec = self.run_it(True)
        self.assertEqual(rec["env"].get("DOCKER_HOST"), "unix:///owner/docker.sock")
        self.assertNotIn("SECRET_TOKEN", rec["env"])
        self.assertFalse(any("DOCKER_HOST" in a for a in rec["argv"]), "never forwarded into the container")

    def test_unboxed_commands_do_not_get_docker_settings(self):
        old = os.environ["PATH"]; self.addCleanup(os.environ.__setitem__, "PATH", old)
        os.environ["PATH"] = self.d + os.pathsep + old
        open(os.path.join(self.d, "python3"), "w").write(FAKE); os.chmod(os.path.join(self.d, "python3"), 0o755)
        rec = self.run_it(False)
        self.assertNotIn("DOCKER_HOST", rec["env"])


if __name__ == "__main__":
    unittest.main()
