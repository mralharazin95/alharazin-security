"""RR-1: scanner config files inside the repository are protected by their repository-relative path and judged by their committed content at
the base, in the repository being evaluated (not the plan's original workspace)."""
import fnmatch, hashlib, os, shutil, subprocess, tempfile, unittest

from alharazin_security import fixplan as FP, repair as R


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid"] + list(a), cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class ConfigPaths(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo"); os.makedirs(os.path.join(self.repo, "rules"))
        self.rule = os.path.join(self.repo, "rules", "custom.yml"); open(self.rule, "w").write("rules: []\n")
        git(self.repo, "init", "-q"); git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "base")
        self.base = git(self.repo, "rev-parse", "HEAD")
        sha = hashlib.sha256(open(self.rule, "rb").read()).hexdigest()
        self.plan = {"repo": self.repo, "base": self.base, "config_files": {os.path.realpath(self.rule): sha}, "security_test_files": {}}

    def probs(self, repo):
        return [p for p in FP.integrity_problems(self.plan, repo) if "verifier" not in p and "RECORD" not in p]

    def test_custom_rule_file_is_protected_by_its_relative_path(self):
        self.assertEqual(R._config_rels(self.plan), ["rules/custom.yml"])
        protect = R.DEFAULT_PROTECT + list(self.plan["config_files"]) + R._config_rels(self.plan)
        self.assertTrue(any(fnmatch.fnmatch("rules/custom.yml", p) for p in protect))
        self.assertFalse(any(fnmatch.fnmatch("rules/custom.yml", p) for p in R.DEFAULT_PROTECT + list(self.plan["config_files"])))  # fail-before

    def test_integrity_uses_the_committed_base_content_in_the_evaluated_checkout(self):
        self.assertEqual(self.probs(self.repo), [])
        open(self.rule, "w").write("rules: [weakened]\n")                           # uncommitted workspace edit: irrelevant to what is scanned
        self.assertEqual(self.probs(self.repo), [])
        clone = os.path.join(self.d, "clone"); git(self.d, "clone", "-q", self.repo, clone)
        self.assertEqual(self.probs(clone), [])                                      # judged in the evaluated checkout
        other = os.path.join(self.d, "other"); os.makedirs(other); git(other, "init", "-q")
        open(os.path.join(other, "x"), "w").write("x"); git(other, "add", "-A"); git(other, "commit", "-qm", "x")
        self.assertTrue(self.probs(other))                                           # a checkout without that base content is refused


if __name__ == "__main__":
    unittest.main()
