# Changelog

## 0.6.0rc1 — release candidate, not released (NO-GO)
Base 0.5.0rc5 (51bfebb), preserved unchanged. Upstream reference for capability work: cloudflare/security-audit-skill ff8913c (text review
only; no upstream code is included). Every new result is a lead (`needs_validation`) unless verified evidence exists.
- History lens (`history`): past security fixes, reintroduced or reverted fixes, removed guards and variants; hardened git only.
- Built-in infrastructure checks (`alharazin-infra`, 41 rules: Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions, nginx, Caddy)
  with vulnerability vs hardening kinds; framework and proxy defaults (30 sections) per review unit. `scan --fail-on` leaves out only
  hardening notes of the built-in rules. Default scans now include one more tool: SDI against 0.5.x scans is marked not comparable.
- AI and agent security (`aisec`): model/tool/MCP surfaces, review units and deterministic candidates for model output reaching sinks.
- Entry points and authorization consistency for JS/TS, Go, Java, PHP and Ruby (lexical).
- Dependencies: per-package registry privacy (private packages are never sent to public advisory services), caret rule, dependency-check
  errors as report gaps, parser-library review units with the library source (never executed).
- Reviewer adapters for Claude Code, Copilot CLI, Antigravity, Gemini CLI and OpenCode (fake-CLI tested, unverified flags), provider
  refusals recorded and never retried; installer targets for omp and `agy`.
- Guidance mode (`guide`, writes nothing); threat model draft and review (`threat-model`), used by every workflow; stated invariants from
  repository documents and spec-2 assertions (`invariants`).
- Differential review (`diff-review`): git-object packets, five lenses, second check that can only remove a block, CI exit codes, SARIF;
  a reply file is graded only against the packet its output directory recorded.
- Attack-class catalog 152 -> 403 classes with guidance, validation rule, safe counter-example and CWE (author-written, not human-reviewed);
  per-unit class selection with stated coverage limits.
- One-step install of skills and a reproducible single-file engine (`install.py`, `scripts/build_engine.py`).
- H-05: opt-in verifier under a separate OS identity (`verifier serve|doctor`, `fix-check --verifier`, `verify-repair --trusted`) with
  owner-run setup scripts; not set up on any machine: results stay RESTRICTED. Engine fingerprint bound to its records.
- Identity-checked reads of target files (device 0 unknown, file id 0 refused, oversized refused); FIFO and symlink-swap defects fixed;
  macOS reviewer sandbox narrowed (still RESTRICTED); R17 review package.
- Estimator calibrated on recorded runs with ranges and an insufficient-data path; mandatory critics reserved first (still experimental).
- Reports: analysis-lens section, SDI evolution over several scans, five-format consistency tests; text is cut only at whitespace before
  redaction (RC5-R1); fingerprints on one line; context-aware redaction of account names that are product words.
- Comparison harness `bench/compare/` (three arms, isolated containers, frozen author-written ground truth): dry run only.
- Version `0.6.0rc1` / `0.6.0-rc.1`.

## 0.5.0rc5 — release candidate, not released (NO-GO)
- RC4-G1 (found in the owner's C7 repeat on 0.5.0rc4): the CWE-89 playbook gate read the `+` marker of an added diff line as a
  concatenation operator, so a parameterized query whose SQL literal opens a line (a multi-line `execute(` call) was always rejected.
  The per-line verdict is unchanged. A line rejected only because of the marker now passes when Python's own parser shows that it is
  (part of) the constant first argument of `.execute`/`.executemany` with a placeholder and bound parameters. Everything else stays
  rejected, including other languages, a parenthesized SQL literal assigned to a variable, and patches whose changed files define their
  own `execute` (known limits, fail closed). No other gate, limit or threshold changed. Tests: `tests/test_rc5_sql_gate_diff_prefix.py`.
- Criterion 8 wording: skills, command help, report labels and product documents now keep four things apart: automated evaluation
  (same-user gates, H-05), model review (independent only across model families), independent human review (none has happened) and
  scoped repair verification. The report label of status `corrected` reads "Absent under scanner after repair (scoped)" (earlier:
  "Corrected (scoped)"); machine status codes and the report schema are unchanged. Stale documents carry a "historical" banner.
  Tests: `tests/test_rc5_wording.py`.
- Version `0.5.0rc5` / `0.5.0-rc.5`. Base 0.5.0rc4 (aedd8f8), preserved unchanged. No other change.

## 0.5.0rc4 — release candidate, not released (NO-GO)
- C7-O1 (found in the owner's C7 run on 0.5.0rc3): Claude Code writes an untracked `.claude/settings.local.json` into the project when
  the user picks "always allow". The trusted git context does not read the user's global excludes, so the file counted as an
  uncommitted change: fix-plan and fix-start refused, and an after-scan was marked dirty so the report could not bind the repair
  (shown as "not applicable"). Only an UNTRACKED file at exactly that path (root or subfolder) is now ignored by the clean-tree checks
  (fix-plan/fix-start/fix-check notice, fix mode, differential review) and by the scan's dirty marker. A tracked or modified copy,
  a look-alike name and any other untracked file still count. `fix-commit` never commits a newly added copy of that file (it stays
  untracked); a tracked copy that changed is still committed and judged. Tests: `tests/test_rc4_host_settings.py`.
- Version `0.5.0rc4` / `0.5.0-rc.4`. Base 0.5.0rc3 (d276817), preserved unchanged. No other change.

## 0.5.0rc3 — release candidate, not released (NO-GO)
- RC2-H1: the report redactor no longer splits an IP-literal hostname (IPv4 or IPv6) into labels, and adds a hostname's first label
  only when it contains a letter. Before, a DHCP-provided hostname such as `192.168.1.107` made "192" a local identifier, and the leak
  check refused the PDF (fail-closed, no leak). The full hostname is still redacted and still refused if it appears unredacted.
  Regression tests: `tests/test_rc3_hostname_redaction.py` (regular, IPv4, IPv6, numeric-label hostnames; numeric report content).
- Version `0.5.0rc3` / `0.5.0-rc.3`. Base 0.5.0rc2 (5107128), preserved unchanged. No other change.

## 0.5.0rc2 — release candidate, not released (NO-GO)
- Version identifier changed from `0.5.0rc1` to `0.5.0rc2` (PEP 440) / `0.5.0-rc.2` (SemVer plugin manifests). 0.5.0rc1 (c3d3a09, ac68816)
  is preserved unchanged; this candidate starts from d226f0e (Cloudflare 15939b9 parity corrections D-Q1..D-Q4, D-Q6, D-Q14, G1, G2)
  and adds the finite-completion corrections listed in the commits that follow. Not released, not merged, not published;
  human review required.

## 0.5.0rc1 — release candidate, not released
- Version identifier changed from 0.4.0 to the release candidate `0.5.0rc1` (PEP 440: `pyproject.toml`, `__version__`, `--version`,
  `doctor` engine_version, report `product.version`, audit tool version) and `0.5.0-rc.1` (SemVer: `.claude-plugin/plugin.json`,
  `.codex-plugin/plugin.json`), so this candidate is no longer indistinguishable by version from the obsolete 0.4.0 plugin build.
  Content listed under the Unreleased sections below is part of this candidate.

## Unreleased (closure)
- Repair and verification (`fix`, `fix-check`, `verify-repair`, `fix-plan`, `fix-commit`) run every git command in a trusted git context:
  an allowlisted environment, no system or global git configuration, the repository's own configuration, hooks and `info/` files are
  never read (a shadow common directory with our own config links to the real objects and refs), and linked worktrees are resolved from
  the repository's records, never from the worktree's `.git` pointer. Repository-configured hooks (including git 2.54 config hooks),
  filters, fsmonitor, signing and diff programs therefore cannot run, and cannot change what the gates see.
- Patch digest v4: the tracked diff is rendered with `--text`, so a binary or `-diff` attribute no longer hides content from the gates and
  the digest; the size gate counts the text of binary-flagged paths. Ledgers record the digest version; v1-v3 ledgers are still
  recomputed with their own encoding (migration: none needed; new runs record v4).
- Native audit path: candidates carry `kind: vulnerability | hardening` (the rule the orchestrated path already had). Hardening notes are
  kept, listed in their own report section and can never be confirmed. Submissions without `kind` default to `vulnerability`.
- The repair path creates `worktrees/`, `logs/` and an empty `packed-refs` in the repository's `.git` if they are missing (link targets
  for the shadow directory); the setup writes nothing else there (git itself still writes objects, refs and worktree records as before).

## Unreleased (rebrand: Alharazin Security, formerly SDI-Drift)
- Product renamed to **Alharazin Security** (الحرازين للأمن السيبراني). Distribution and CLI `alharazin-security`, module `alharazin_security`, plugin `alharazin-security`, skills `alharazin-security` (entry), `alharazin-security-audit`, `alharazin-security-workflows`, `alharazin-security-engine`. The Security Drift Index (SDI) remains the methodology name.
- Backward compatibility: `sdi-drift` stays as a deprecated CLI alias (one stderr note), `sdi_drift` as a deprecated import shim (same module objects). `doctor` reports skills installed under the former names as `legacy`; audit scope still excludes them.
- Unchanged on purpose: schema ids, `run.sdi_drift`, the `sdi-drift-audit` tool id, evidence/attestation identifiers, `sdi-drift-out/`, fix-branch names. See `PROJECT_IDENTITY.md`. Entries below keep the former name.

## Unreleased (Stage 4, standards, SARIF, adapters)
- Versioned standards registry with official URLs and retrieval date (`sdi-drift standards`); OWASP Top 10:2025 CWE mapping added as `owasp_top10_2025` next to the unchanged 2021 key. ASVS 5.0.0 is NOT mapped yet (code still maps 4.0.3).
- `sdi_drift/assessment.py`, `assess-check`: requirement statuses (not_assessed ... not_applicable_with_justification); scanner rules and CWE tags never count as passed; no compliance percentages.
- `sarif-export`: SARIF 2.1.0 out; failed or missing tools become unsuccessful invocations, never zero findings. No CVSS computed.
- Experimental Hadolint and Trivy adapters (synthetic fixtures only, never run against the real tools). New finding category `iac`. Not done: CodeQL, Checkov, CVSS 4.0 calculation. ADR 0005.

## Unreleased (Stage 3b, orchestration)
- `sdi-drift audit-run`, `sdi_drift/orchestrate.py`: adapter-based multi-agent audit (hunters, independent validators, critic, final verification), budget reserves, run metadata and REPORT.md. Agents cannot confirm. Tested with a test double and a stub program only. ADR 0004.

## Unreleased (Stage 3, partial)
- `sdi_drift/audit.py`, commands `recon`, `coverage`, `audit-plan`; 23 hunting playbooks; coverage ledger validator and critic; profiles and budget gate; candidate validation rules. No agent orchestration yet (plans say prompts-only). ADR 0003.

## Unreleased (Stage 2, execution profiles)
- `sdi_drift/execprofile.py`: profiles source-only / sandboxed / strict, docker command lint, live sandbox probe, env sanitizing, safe artifact export. Evidence runner uses them; verifier re-checks. See `docs/adr/0002-execution-profiles.md`.

## Unreleased (Stage 1, evidence integrity; not released)
- SECURITY: `confirmed` can no longer come from self-reported `reproducing_test` / `reproduced_in`. New `sdi_drift/evidence.py`, `sdi-drift evidence-run` (Docker runner, fails closed) and `sdi-drift verify-evidence`; `emit_findings.py --evidence-dir --run-id [--repo] [--key-file] [--strict]`. Legacy claims are labelled `legacy_unverified`. See `docs/adr/0001-trusted-evidence.md`.
- BREAKING (intentional): `findings.validate` rejects `confirmed` without a verified evidence record. The old test that asserted the insecure behavior was replaced.
- Docs: `docs/architecture/` gap analysis, parity matrix, roadmap.

## 0.4.0
- `fix`: optional Docker sandbox for the test commands (`--sandbox auto|docker|off`, `--sandbox-image`): no network, capabilities dropped, read-only root. `auto` labels evidence "unsandboxed" when Docker is missing; only explicit `docker` fails closed. `scripts/verify_docker.sh` checks a local setup.
- `fix --also-scan`: second-opinion scanners must also clear the targeted findings (differential gate).
- `fix` mutation check (default with security tests, `--no-revert-check` disables): the patch is reverted and every security test must fail again, proving the test detects the vulnerability. Evidence labels: mutation-checked / test-backed / scanner-only, in the report, ledger and PR body.
- `fix` playbooks per CWE class (`--no-playbook-gate` disables the gate): fix guidance in the brief and rejection of known fake-fix shapes (escaping instead of parameterizing, splitting a secret, marking output "safe"). SQLi, XSS, path traversal, secrets plus aliases.
- Unsafe-acceptance harness: 9 deliberately bad patches x 2 evidence levels; scanner-only accepted 1/9 (aliased secret, documented gap), test-backed + mutation check 0/9.
- `skills/sdi-drift-audit`: original three-phase manual audit skill (recon, coverage-led hunting on the ASVS requirements scanners cannot cover, adversarial validation). Emits `sdi-findings/1`; `confirmed` only with a container reproduction, otherwise `needs_validation`.
- `merge` command: merges scanner and audit findings documents; cross-tool corroboration now also links a manual audit and a scanner that agree on CWE and place.
- `eval-realfix`: scans the files touched by real CVE fix commits (OSV PyPI sample) at the vulnerable and fixed revisions. Published numbers in `benchmarks/REALFIX.md`: on a 16-advisory sample (9 evaluated, 6 without Python changes, 1 fetch error), both Bandit and Semgrep flagged the touched files at the parent revision in 3/9 cases and the fix cleared them in 2/9.
- `action.yml`: composite GitHub Action wrapping `sdi-drift scan`.
- Fixes: unique branch names per fix run; stale fix-report.json removed at start; bandit B108 false positive in the sandbox module.

- Step 2: `eval-benchmark` measures TPR/FPR per category on OWASP BenchmarkPython; published results in `benchmarks/` (Semgrep +0.059, Bandit +0.191, either +0.229 strict score), reproducible with `scripts/run_benchmark.sh`.
- Step 0 and 1 (standards roadmap): `scan` runs Semgrep, Bandit, gitleaks, OSV-Scanner, pip-audit and npm audit and merges them into `findings.json` (schema `sdi-findings/1`, `validate` command). Provenance per tool run, fail-closed `--require`, cross-tool corroboration, triage with required reasons, OWASP Top 10:2021 and CWE Top 25 (2025) tags, ASVS 4.0.3 coverage status per requirement. Hash in built file names is ignored in fingerprints. `run` accepts findings.json files.
- `fix --pr-body FILE`: Markdown review bundle (findings, per-round evidence, evidence level, not-checked list, reviewer checklist). Built from run data only; never opens a PR.
- `fix --security-test-cmd` / `--security-test-file`: optional test-first gate. The test must fail on the baseline and pass after the patch (worktree and fresh checkout). Results are labelled test-backed or scanner-only.

## 0.2.0
- `sdi-drift fix`: evidence-gated repair loop around an external coding agent (git worktree, gates, hash-chained ledger, repair-induced drift).
- `--html`: single-file offline report.
- Tested against real Semgrep OSS 1.187.0 output. Fixes found that way: constant "requires login" fingerprints no longer merge findings, absolute result paths are made relative to the scan root, rule lists that only contain fired rules are not compared as rulesets.
- CWE lookup also reads SARIF taxa and rule relationships (CodeQL style).
- Symlink and file-mode changes are rejected by the repair gates.

## 0.1.0
- SARIF reader, per-CWE Security Drift Index, gross regression, reintroduced findings, comparability check, `run` and `git` modes, CI exit codes.

## 0.3.0
- `--explain` (per-finding contributors), `noise` command, double baseline scan in `fix`, scan config hash and `--config-file`, fresh-checkout re-verification of every accepted patch, known-limitation test (obfuscation passes the gates, on purpose).
- Ideas from an outside review by muse.ai and Claude panels; none changes the honest claims.

## 0.2.1
- README limits section, THREAT_MODEL.md; ledger wording corrected (detects corruption, not tampering).
