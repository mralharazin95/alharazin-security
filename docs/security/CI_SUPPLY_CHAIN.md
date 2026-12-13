# CI/CD supply chain — controls and remaining risks

Scope: `.github/workflows/ci.yml` (this repository's CI) and `action.yml` (the composite action other repositories run).
Enforced by `tests/test_ci_supply_chain.py` (fail-before against the 2298b92 baseline: 9 failures; see acceptance evidence).

| Area | Control | Enforced by |
|---|---|---|
| Action pinning | every `uses:` is a 40-hex commit SHA with a version comment (`checkout` v7.0.1, `setup-python` v7.1.0, `setup-node` v7.2.0, `upload-artifact` v7.0.2; all run on node24) | `test_every_action_is_pinned…`, `CompositeAction.test_actions_pinned` |
| Third-party trust | only `actions/*` (GitHub first-party); any other owner fails the test until a trust decision is recorded | `test_only_first_party_actions` |
| Token permissions | top-level `permissions: contents: read`; no `write`, no `secrets.` | `test_token_is_read_only…` |
| Untrusted PR execution | triggers `push`, `pull_request` only; no `pull_request_target`/`workflow_run`, so fork PRs run with a read-only token and no secrets | same |
| Checkout credentials | `persist-credentials: false` on every checkout | `test_checkout_never_persists_credentials` |
| Downloaded binaries/schema | gitleaks 8.30.1, osv-scanner 2.7.1, hadolint 2.12.0, trivy 0.77.0: written to a file, checked with `sha256sum -c` against the vendor's published checksum (fetched 2026-12-12 from the GitHub release assets); SARIF schema pinned to commit a560296 + sha256 c3b4bb2d… | `test_every_download_is_verified…` |
| Python tools | `semgrep==1.189.0`, `bandit==1.9.4`, `pip-audit==2.10.1`, `jsonschema==4.26.0` (versions observed in CI run 49014468302) | `test_tool_installs_are_version_pinned` |
| Composite action | no PyPI packages named `gitleaks`/`osv-scanner` (not published by those projects); no `pip --upgrade pip`; inputs passed via `env:` (no `${{ }}` in scripts → no expression injection) | `CompositeAction.*` |
| Runner images | `ubuntu-22.04` / `ubuntu-24.04`, never `-latest` | `test_runner_images_are_fixed…` |
| Caches / artifacts | none in CI; `setup-node` `package-manager-cache: false`; no cross-job artifacts | same |
| Container images in tests | `python:3.12-slim@sha256:5b5fe805…` (index digest) | `test_test_containers_are_pinned_by_digest` |
| Thread crashes | gate exit 94 and matrix check (R17-CI-1) | gate-selftest step |

## Remaining risks (not closed by these tests)
1. **Transitive Python dependencies are not hash-locked** (`pip install semgrep==…` resolves its dependency tree at run time). Upgrade path: a
   `--require-hashes` lock file per job generated on Linux.
2. **apt packages** (`bubblewrap`, `openssl`) come from the runner's Ubuntu mirror (signed by Ubuntu, version not pinned).
3. **Vendor checksums share the release channel** with the binaries (a compromised release could ship matching checksums); trivy publishes a
   Sigstore bundle that is not verified yet.
4. **GitHub-hosted runner images and first-party actions** are trusted; their pinned SHAs freeze code, not the runner image.
5. **No provenance/attestation** is produced (no release, no artifacts are published — release is NO-GO).
6. **Dependabot/Renovate** is not configured; pins must be refreshed by hand and re-verified.
7. Users of `action.yml` who need gitleaks/osv-scanner must install verified binaries themselves; the scan reports them missing otherwise.
