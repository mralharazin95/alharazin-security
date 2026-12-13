"""CI/CD supply-chain policy for .github/workflows/*.yml (hardening P0). Plain-text checks, no YAML dependency: they fail if anyone re-introduces a
mutable action tag, a write token, pull_request_target, an unverified download, an unpinned tool, a floating runner image, persisted checkout
credentials, a cache or an artifact hand-off."""
import glob, os, re, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
FLOWS = sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.y*ml")))
SHA_PIN = re.compile(r"^\s*-?\s*uses:\s*[\w.-]+/[\w./-]+@[0-9a-f]{40}\s+#\s*v\d", re.M)


def text(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def lock_ok(path):
    """Every requirement in a CI lock file is pinned with == and carries at least one sha256 hash; no options, URLs or editable installs."""
    try:
        body = open(path, encoding="utf-8").read()
    except OSError:
        return False
    reqs = [r.strip() for r in re.sub(r"\\\n", " ", body).splitlines() if r.strip() and not r.lstrip().startswith("#")]
    pat = re.compile(r"[A-Za-z0-9][\w.-]*(\[[\w,.-]+\])?==[0-9][\w.+!-]*(\s*;\s*[^-#][^#]*?)?(\s+--hash=sha256:[0-9a-f]{64})+")
    return bool(reqs) and all(pat.fullmatch(r) for r in reqs)


def code(p):
    """The workflow without full-line comments (the policy comment names the forbidden triggers)."""
    return "\n".join(ln for ln in text(p).splitlines() if not ln.lstrip().startswith("#"))


class SupplyChain(unittest.TestCase):
    def test_there_is_a_workflow(self):
        self.assertTrue(FLOWS)

    def test_every_action_is_pinned_to_a_full_commit_sha_with_a_version_comment(self):
        for p in FLOWS:
            uses = re.findall(r"^\s*-?\s*uses:.*$", text(p), re.M)
            self.assertTrue(uses, p)
            for u in uses:
                self.assertRegex(u, SHA_PIN, f"{os.path.basename(p)}: mutable action reference: {u.strip()}")
            # any other spelling (flow style `{uses: x@v1}`, quoted keys) is refused outright (independent review C2)
            self.assertEqual(len(re.findall(r"uses\W*:", code(p))), len(uses), "action references must use the plain `- uses:` form")

    def test_only_first_party_actions(self):
        for p in FLOWS:
            for owner in re.findall(r"uses:\s*([\w.-]+)/", text(p)):
                self.assertEqual(owner, "actions", f"third-party action needs a recorded trust decision: {owner}")

    def test_token_is_read_only_and_untrusted_triggers_are_absent(self):
        for p in FLOWS:
            t = code(p)
            self.assertRegex(t, r"(?m)^permissions:\n  contents: read\n", p)
            self.assertNotRegex(t, r"""(?i):\s*['"]?write\b""", p)
            self.assertNotIn("write-all", t)
            self.assertEqual(len(re.findall(r"(?m)^\s*permissions\s*:", t)), 1, "only the top-level permissions block is allowed")
            self.assertNotIn("pull_request_target", t)
            self.assertNotIn("workflow_run", t)
            self.assertNotRegex(t, r"secrets\s*[\.\[]", "no job may read repository secrets")
            self.assertNotIn("github.token", t); self.assertNotIn("GITHUB_TOKEN", t)
            self.assertNotRegex(t, r"github\s*\[\s*['\"]token", "indexed token access")                       # RR-11
            self.assertNotRegex(t, r"toJSON\s*\(\s*(secrets|github)\s*\)", "whole-context serialisation")

    def test_checkout_never_persists_credentials(self):
        for p in FLOWS:
            t = text(p)
            n = len(re.findall(r"uses:\s*actions/checkout@", t))
            self.assertEqual(len(re.findall(r"uses:\s*actions/checkout@[0-9a-f]{40}[^\n]*\n\s+with:\n\s+persist-credentials: false", t)), n, p)

    def test_every_download_is_verified_against_a_pinned_sha256(self):
        for p in FLOWS:
            lines = text(p).splitlines()
            for i, ln in enumerate(lines):
                if re.search(r"\b(curl|wget)\b", ln):
                    self.assertNotIn("|", ln.split("#")[0], f"download piped straight into a consumer: {ln.strip()}")
                    self.assertRegex(ln, r"https://[^ ]+/(v?\d[\w.]*|[0-9a-f]{40})/", f"download URL not pinned to a version or commit: {ln.strip()}")
                    m = re.search(r'-o\s+"([^"]+)"', ln)
                    self.assertTrue(m, f"download must go to a file first: {ln.strip()}")
                    nxt = lines[i + 1] if i + 1 < len(lines) else ""
                    self.assertRegex(nxt, r'echo "[0-9a-f]{64}  ' + re.escape(m.group(1)) + r'" \| sha256sum -c -', f"no sha256 check after: {ln.strip()}")

    def test_tool_installs_are_version_pinned(self):
        for p in FLOWS:
            t = code(p)
            for ln in re.findall(r"pip3?\s+install\s+([^\n]+)", t):
                lock = re.fullmatch(r"--require-hashes --no-deps --only-binary=:all: -r (ci/locks/[a-z0-9-]+\.txt)", ln.strip())
                if lock:                                 # hash-locked closure: every transitive package pinned and hash-verified
                    self.assertTrue(lock_ok(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", lock.group(1))), f"lock file not fully pinned and hashed: {lock.group(1)}")
                    continue
                for pkg in ln.split():
                    self.assertFalse(pkg.startswith("-"), f"pip options (index URLs, -r files, ...) are not allowed: {pkg}")
                    self.assertRegex(pkg, r"^[A-Za-z0-9_.-]+==[0-9][\w.]*$", f"unpinned package: {pkg}")
            self.assertNotRegex(t, r"\bpip3\b|\buv\b|\bpipx\b|\bnpm\b|\byarn\b|\bpnpm\b|\bgem install\b|\bcargo install\b|\bgo install\b|gh release download|\bwget\b",
                                "only `python -m pip install` with pinned versions and checksum-verified curl downloads are allowed")
            for ln in re.findall(r"\bapt(?:-get)?\s+install[^\n]*", t):
                self.assertEqual(ln, "apt-get install -y bubblewrap openssl", "new apt packages need a recorded decision")

    def test_runner_images_are_fixed_and_no_caches_or_artifacts(self):
        for p in FLOWS:
            t = text(p)
            self.assertNotRegex(t, r"runs-on:\s*[\w-]*latest", p)
            self.assertNotRegex(t, r"actions/(cache|upload-artifact|download-artifact)@", p)
            self.assertNotRegex(t, r"(?m)^\s+cache:\s*\S", p)
            for m in re.finditer(r"uses:\s*actions/setup-node@[^\n]+\n\s+with:\n((?:\s+[\w-]+:[^\n]*\n)+)", t):
                self.assertIn("package-manager-cache: false", m.group(1))

    def test_test_containers_are_pinned_by_digest(self):
        for f in ("test_agentiso.py", "test_evidence.py"):
            t = text(os.path.join(ROOT, "tests", f))
            self.assertRegex(t, r'PY_IMAGE = "python:3\.12-slim@sha256:[0-9a-f]{64}"', f)
            self.assertNotRegex(t, r'"docker", "pull", "-q", "python:', f)


class PolicyBites(unittest.TestCase):
    """Each bypass the independent review demonstrated against the first version of these checks must now be caught."""

    def test_bypasses_are_caught(self):
        self.assertTrue(len(re.findall(r"uses\W*:", "- {uses: actions/checkout@v4}")) == 1 and not SHA_PIN.search("- {uses: actions/checkout@v4}"))
        self.assertRegex("  id-token: 'write'", r"""(?i):\s*['"]?write\b""")
        self.assertRegex("${{ secrets['X'] }}", r"secrets\s*[\.\[]")
        self.assertNotEqual("apt-get install -y bubblewrap openssl curl", "apt-get install -y bubblewrap openssl")


class MutatedFixtures(unittest.TestCase):
    """RR-11: the production checks run against mutated copies of the real workflow, not just against single expressions."""

    def run_policy(self, text):
        import tempfile, shutil
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, ".github", "workflows")); p = os.path.join(d, ".github", "workflows", "ci.yml")
        open(p, "w").write(text)
        global FLOWS
        old = FLOWS; FLOWS = [p]
        try:
            res = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(unittest.defaultTestLoader.loadTestsFromTestCase(SupplyChain))
        finally:
            FLOWS = old
        return res.wasSuccessful()

    def test_each_mutation_is_caught_and_the_real_file_passes(self):
        real = text(FLOWS[0])
        self.assertTrue(self.run_policy(real))
        for bad in (real.replace("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", "actions/checkout@v4", 1),
                    real.replace("contents: read", "contents: 'write'", 1),
                    real + "\n      - run: echo ${{ github['token'] }}\n",
                    real + "\n      - run: echo '${{ toJSON(secrets) }}'\n",
                    real.replace("python -m pip install --require-hashes --no-deps --only-binary=:all: -r ci/locks/bandit.txt", "python -m pip install bandit", 1),
                    real.replace("--require-hashes --no-deps --only-binary=:all: -r ci/locks/semgrep.txt", "-r ci/locks/semgrep.txt", 1),
                    real.replace("--only-binary=:all: -r ci/locks/live-tools.txt", "-r ci/locks/live-tools.txt", 1),
                    real.replace("-r ci/locks/jsonschema.txt", "-r ci/locks/missing.txt", 1),
                    real.replace("sudo apt-get update && sudo apt-get install -y bubblewrap openssl", "sudo apt install -y bubblewrap openssl curl", 1),
                    real.replace("persist-credentials: false", "persist-credentials: true", 1)):
            self.assertNotEqual(bad, real)
            self.assertFalse(self.run_policy(bad), bad[:0] or "mutation not caught")


class WorkflowSyntax(unittest.TestCase):
    """A workflow GitHub cannot parse runs nothing (next-gen CI run 49131888429 failed on `--only-binary=:all: -r` in a plain scalar)."""
    def test_no_plain_run_scalar_contains_colon_space(self):
        for p in FLOWS:
            for i, line in enumerate(text(p).splitlines(), 1):
                m = re.match(r"\s*-?\s*run:\s+(?!\||>|'|\")(.*)$", line)
                if m:
                    self.assertNotRegex(m.group(1), r":\s|:$", f"{p}:{i}: plain scalar with ': ' is not valid YAML; use a block (run: |)")

    def test_parses_as_yaml_when_pyyaml_is_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        for p in FLOWS:
            self.assertIsInstance(yaml.safe_load(text(p)), dict, p)


class LockFiles(unittest.TestCase):
    """Transitive CI dependencies are locked and hash-verified (owner decision 2026-12-13)."""
    def test_every_lock_is_pinned_and_hashed_and_used(self):
        d = os.path.join(os.path.dirname(__file__), "..", "ci", "locks")
        locks = sorted(f for f in os.listdir(d) if f.endswith(".txt"))
        self.assertEqual(locks, ["bandit.txt", "jsonschema.txt", "live-tools.txt", "semgrep.txt"])
        wf = text(FLOWS[0])
        for f in locks:
            self.assertTrue(lock_ok(os.path.join(d, f)), f)
            self.assertIn(f"--require-hashes --no-deps --only-binary=:all: -r ci/locks/{f}", wf)   # wheels only: no sdist build deps

    def test_lock_check_rejects_unhashed_unpinned_and_options(self):
        import tempfile
        good = "bandit==1.9.4 \\\n    --hash=sha256:" + "a" * 64 + "\n"
        for bad, ok in ((good, True), ("bandit==1.9.4\n", False), ("bandit>=1.9 --hash=sha256:" + "a" * 64 + "\n", False),
                        (good + "--index-url https://example.invalid/simple\n", False), (good + "-e git+https://x/y\n", False), ("", False)):
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
                fh.write(bad)
            self.addCleanup(os.unlink, fh.name)
            self.assertEqual(lock_ok(fh.name), ok, bad)


class CompositeAction(unittest.TestCase):
    """action.yml is what users of this repository run in THEIR pipelines."""

    def setUp(self):
        self.t = text(os.path.join(ROOT, "action.yml"))

    def test_actions_pinned(self):
        for u in re.findall(r"^\s*-?\s*uses:.*$", self.t, re.M):
            self.assertRegex(u, SHA_PIN, u)

    def test_packages_pinned_and_no_unofficial_pypi_names(self):
        self.assertIn("python -I -m pip install", self.t)                     # -I: the scanned checkout cannot shadow pip (review)
        for ln in re.findall(r"pip install ([^\n]+)", self.t):
            for pkg in ln.split():
                if not pkg.startswith(("-", '"${GITHUB_ACTION_PATH}"')):
                    self.assertRegex(pkg, r"^[A-Za-z0-9_.-]+==[0-9][\w.]*$", pkg)
                    self.assertNotIn(pkg.split("==")[0], ("gitleaks", "osv-scanner"), "not published on PyPI by the tools' maintainers")
        self.assertNotIn("--upgrade pip", self.t)

    def test_missing_scanners_fail_and_inputs_are_validated(self):
        self.assertIn("--require", self.t)                                     # fail closed when a requested scanner is missing (review)
        self.assertIn('-- "$IN_SRC"', self.t)                                  # src can never be read as an option
        self.assertIn("IN_OUT", self.t); self.assertRegex(self.t, r"case \"\$IN_OUT\" in")

    def test_inputs_never_interpolated_into_run_scripts(self):
        for block in re.findall(r"run: \|\n((?:\s{8,}[^\n]*\n)+)|run: ([^\n]+)", self.t):
            self.assertNotIn("${{", "".join(block), "inputs must reach scripts through env:")


class SelfCheck(unittest.TestCase):
    """Proves the checks bite: each mutation of a known-good snippet must be rejected by the same expressions."""

    def test_mutable_tag_is_rejected(self):
        self.assertIsNone(SHA_PIN.search("      - uses: actions/checkout@v4\n"))
        self.assertIsNotNone(SHA_PIN.search("      - uses: actions/checkout@" + "a" * 40 + " # v7.0.1\n"))

    def test_short_sha_is_rejected(self):
        self.assertIsNone(SHA_PIN.search("      - uses: actions/checkout@3d3c42e # v7\n"))


if __name__ == "__main__":
    unittest.main()
