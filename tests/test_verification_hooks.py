"""Re-review: verification (fix-check, verify-repair) must never run hooks of the agent-writable repository."""
import os, shutil, subprocess, tempfile, unittest

from alharazin_security import repair as R


class NoRepoHooks(unittest.TestCase):
    def test_git_started_after_no_repo_hooks_ignores_repository_hooks(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        saved = {k: v for k, v in os.environ.items() if k.startswith("GIT_CONFIG_")}
        self.addCleanup(lambda: ([os.environ.pop(k) for k in [k for k in os.environ if k.startswith("GIT_CONFIG_")]], os.environ.update(saved)))
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid"] + list(a), cwd=d, check=True, capture_output=True)
        g("init", "-q"); open(os.path.join(d, "f"), "w").write("1"); g("add", "-A"); g("commit", "-qm", "a"); g("branch", "other")
        marker = os.path.join(d, "HOOK-RAN")
        hook = os.path.join(d, ".git", "hooks", "post-checkout"); open(hook, "w").write("#!/bin/sh\ntouch " + marker + "\n"); os.chmod(hook, 0o755)
        R.no_repo_hooks(); R.no_repo_hooks()                                   # idempotent
        g("checkout", "-q", "other")
        self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
