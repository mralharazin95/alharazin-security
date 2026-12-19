# Alharazin Security skill-first architecture (Round 6 design)

> **Design history (Round 6).** Statements such as "No test has run a real host agent" describe that round. Current per-host status:
> [PLATFORM_MATRIX.md](PLATFORM_MATRIX.md).

Product principle: simple for the user, rigorous underneath. Status of this document: design plus the parts implemented in Round 6. Release stays NO-GO. Nothing here is pushed, published or tested inside a real Claude Code or Codex session.

## 1. Architecture

```
user sentence ──> host agent (Claude Code / Codex) ──> entry skill `alharazin-security` (router, plain language, hard rules)
                                                        │ picks a workflow skill, never re-implements it
              ┌─────────────────┬──────────────────────┼──────────────────────┐
         alharazin-security-audit   alharazin-security-workflows      alharazin-security (drift)      doctor (readiness)
              └─────────────────┴──────────────────────┴──────────────────────┘
                                   deterministic engine: `alharazin-security` CLI (unchanged, still public for CI and developers)
                                   recon, audit-submit/report, coverage, revalidate, evidence-run, verify-evidence, fix, run/git, standards
                                   boundaries: Docker (tests, scanner, agent) with role-specific mounts, protected tests, ledger
```
Rules of the split: Markdown carries intent, ordering and honest wording. The engine carries every check, hash, gate and status. A skill never decides that something is confirmed, fixed or compliant; the engine's output does.

## 2. Capability to skill mapping

| User intent (plain language) | Skill and workflow | Engine commands behind it | Needs Docker | Output status words |
|---|---|---|---|---|
| Audit my project / security assessment | `alharazin-security` -> `alharazin-security-audit` (workflow 1) | `recon`, `audit-submit`, `audit-report`, `coverage` | no (read-only) | candidates, needs validation |
| Review against OWASP | same, then standards mapping | `standards`, `assess-check` | no | coverage by requirement, not compliance |
| Verify / confirm findings | `alharazin-security-audit` phase 3 | `evidence-run`, `verify-evidence`, `approve-test` | yes (fails closed) | confirmed only with trusted evidence |
| Fix the vulnerabilities | `alharazin-security-workflows` workflow 3, only on explicit intent | `fix` (separate branch, never merges) | for isolation | accepted by gates, human review required |
| Verify the fixes work | verdict and ledger of `fix` | baseline proof, mutation check, fresh checkout | for isolation | mutation-checked, boxed scope |
| Did recent changes add regressions | workflows 4, 5, 6 | `git`, `run`, `revalidate` | no | drift, reintroduced, not comparable |
| Security report | `alharazin-security-audit` report step | `audit-report`, `sarif-export` | no | lists missing inputs |
| Ready to deploy? | `alharazin-security` evidence summary | reads the above | no | evidence for a human, never a certificate |
| Install / is everything ready? | `alharazin-security` readiness step | `doctor` (read-only), `skills/install.py` | no | ok / missing / needs your approval |

## 3. Gap analysis (honest)

Done in Round 6 (tested at the level stated in the tracker):
- Unified entry skill `alharazin-security` (router, 50 lines, structural tests only).
- `alharazin-security doctor`: read-only readiness report with plain-language limits and approval-needed items; skill integrity against the packaged copy.
- Idempotent installer that preserves user settings and other skills and refuses to overwrite a modified skill without `--force`.
- Claude Code plugin manifest and a local marketplace manifest (`.claude-plugin/`). The repository root is the plugin root; `skills/` is the default skills directory. Format follows the Claude Code plugin docs (fetched 2026-12-04: https://code.claude.com/docs/en/plugins and /plugins-reference). NOT validated with `claude plugin validate` or loaded by Claude Code here (no Claude Code in the authoring environment).
- Round 5 live failure corrected (section 5).

Still missing:
1. No test has run a real host agent. Natural-language discovery, permission handling in a live session and interrupted-session behaviour are untested. Owner protocol covers them.
2. Codex plugin packaging: the verified Codex path today is skill folders (`$HOME/.agents/skills` or `.agents/skills` in a repo), which the installer already does. The Codex plugin manifest schema was not verified in detail, so no Codex plugin manifest is shipped. Next step: verify the current schema from OpenAI's plugin build guide, then add it.
3. `fix` still needs `--scan-cmd`, `--test-cmd`, `--agent-cmd`. A non-technical user cannot write these. Needed: a project profile step that proposes them from the repo (language, test runner, scanner available), shows them, and asks approval. Not built.
4. Native remediation evaluation (section 4): `fix-check` is BUILT on branch `roadmap/native-remediation` (fixture-tested, tests/test_fix_check.py). Not yet run with a real host agent.
5. Real Docker LedgerLite run has not been executed by the authors (Docker unavailable). Only a Docker emulator test ran.
6. A pinned scanner image (tag or digest that contains Semgrep) must be chosen and verified by the owner on a machine with Docker and network. Not guessed here.
7. Packaging via pip carries no skills: `doctor` reports that case. A plugin or the installer from a checkout is the supported route today.
8. Interrupted-workflow behaviour is limited to: the engine refuses to build a report from nothing and rejects an invalid submission whole. There is no resume command.
9. macOS: path logic and the doctor `system` field are covered by tests; nothing ran on a Mac by the authors.

## 4. Native host-agent remediation (evaluation)

Goal: the user's own coding agent proposes the patch through its authorized tools. Alharazin Security evaluates it. No extra model API account, no nested paid agent.

Roles stay separate:
- Discovery: audit skills produce candidates (the agent reads; the engine records).
- Remediation: the host agent edits a separate branch or worktree under the host's own permission system.
- Validation: the engine evaluates the resulting diff. The agent does not grade itself.

Command (built 2026-12-12, fixture-tested only): `alharazin-security fix-check --base <rev> --repo . --branch <agent-branch> --scan-cmd ... --test-cmd ... [--security-test-cmd ... --security-test-review ...]`. It reuses the existing gates on an existing diff:

| Gate | Holds with a host agent? |
|---|---|
| Protected tests and scanner config not edited | yes, checked on the diff |
| Patch scope limits, no suppression markers, no deletions, no mode or symlink changes, no agent commits to history | yes, checked on the diff |
| Baseline scan, scanner delta, repair-induced drift | yes (scanner may be boxed) |
| Security test proven failing for the intended reason on baseline, same fingerprint after revert (mutation check) | yes |
| Fresh-checkout verification | yes |
| Ledger and evidence integrity, human review required | yes |
| Agent isolation (no network, read-only source, no credentials) | NO. The host agent runs under the host's permissions, not in our container. Report it as "agent not isolated by Alharazin Security" in the label. |
| Stop on denial, no bypass of host classifiers | yes, by rule: the skill stops and reports |

If the host cannot supply a boundary the evidence label needs, the result is labelled with the missing boundary and is not described as isolated. A patch accepted this way is evidence level "host-agent, gates enforced on result", below the boxed-agent level.

## 5. Round 5 live-failure corrections

Owner result: Docker self-check passed; the LedgerLite end-to-end failed with `baseline scan failed; cannot establish evidence`. Cause, reproduced with a Docker emulator (tests/fake_docker.py) against the Round 5 code: the end-to-end script passed the HOST interpreter path and HOST temp-directory script paths into a Linux container where neither exists; no role mounts existed for scanner and agent helper scripts or for local Semgrep rules; the default Python image has no Semgrep; and the error carried no subprocess output. Corrections:
- `--mount ROLE=HOST:CONTAINER[:ro|rw]` (roles test, scanner, agent). Read-only by default. Refused: relative paths, root, Docker socket, missing sources, container paths that collide with `/work`, `/out`, `/brief`.
- `--scanner-image`, `--agent-image`: per-role images. Pin a tag or digest yourself.
- End-to-end script in container mode uses container-native commands (`python3`, `semgrep`), stages helper scripts in one tools directory mounted read-only at `/tools`, mounts the pinned rule file directory read-only at `/rules`, and refuses `--scanner semgrep` without `--scanner-image`.
- Failed scans now report exit code, whether SARIF appeared, a plain hint (exit 127: command not in the image, use a container-native name and `--mount`; 125: Docker itself; 126: not executable) and a bounded, control-character-stripped tail of the output, marked untrusted.
- Isolation unchanged: network none, capabilities dropped, read-only root, scanner source read-only. The ledger and report record images and extra mounts.
Not claimed: that the real Docker run now passes. The emulator proves paths and mounts are consistent; it does not enforce read-only, network or resource limits.

## 6. Phased plan

| Phase | Content | Exit evidence |
|---|---|---|
| 1 (this round) | Entry skill, doctor, installer, plugin manifest, Round 5 fixes | tests as listed in the tracker; owner Docker run |
| 2 | `fix-check` for host-agent patches; project profile (propose scan/test commands, ask approval) | fail-before tests per gate; owner run with a real host agent |
| 3 | Live conversational acceptance on macOS and Linux with real Claude Code; permission-mode recording | owner transcripts, not synthetic |
| 4 | Codex plugin manifest after schema verification; plugin validation with `claude plugin validate` | validation output |
| 5 | Pinned scanner images with digests; real Semgrep end-to-end in Docker | owner run; independent review of security assertions |
Release remains NO-GO until independent review and the evidence above exist. P0 conditions 5 and 6 and R-17 stay BLOCKED.
