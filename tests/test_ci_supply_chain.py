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

    def test_only_first_party_actions(self):
        for p in FLOWS:
            for owner in re.findall(r"uses:\s*([\w.-]+)/", text(p)):
                self.assertEqual(owner, "actions", f"third-party action needs a recorded trust decision: {owner}")

    def test_token_is_read_only_and_untrusted_triggers_are_absent(self):
        for p in FLOWS:
            t = code(p)
            self.assertRegex(t, r"(?m)^permissions:\n  contents: read\n", p)
            self.assertNotRegex(t, r":\s*write\b", p)
            self.assertNotIn("write-all", t)
            self.assertNotIn("pull_request_target", t)
            self.assertNotIn("workflow_run", t)
            self.assertNotIn("secrets.", t, "no job may read repository secrets")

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
            for ln in re.findall(r"pip install ([^\n]+)", text(p)):
                for pkg in ln.split():
                    if not pkg.startswith("-"):
                        self.assertRegex(pkg, r"^[A-Za-z0-9_.-]+==[0-9][\w.]*$", f"unpinned package: {pkg}")
            self.assertNotRegex(text(p), r"apt-get install(?!.*\bbubblewrap openssl\b)", "new apt packages need a recorded decision")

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


class CompositeAction(unittest.TestCase):
    """action.yml is what users of this repository run in THEIR pipelines."""

    def setUp(self):
        self.t = text(os.path.join(ROOT, "action.yml"))

    def test_actions_pinned(self):
        for u in re.findall(r"^\s*-?\s*uses:.*$", self.t, re.M):
            self.assertRegex(u, SHA_PIN, u)

    def test_packages_pinned_and_no_unofficial_pypi_names(self):
        for ln in re.findall(r"pip install ([^\n]+)", self.t):
            for pkg in ln.split():
                if not pkg.startswith(("-", '"${GITHUB_ACTION_PATH}"')):
                    self.assertRegex(pkg, r"^[A-Za-z0-9_.-]+==[0-9][\w.]*$", pkg)
                    self.assertNotIn(pkg.split("==")[0], ("gitleaks", "osv-scanner"), "not published on PyPI by the tools' maintainers")
        self.assertNotIn("--upgrade pip", self.t)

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
