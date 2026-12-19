# Compatibility matrix (evidence only)

> **Historical (2026-12-12, branch `codex/integration`).** Superseded by [PLATFORM_MATRIX.md](PLATFORM_MATRIX.md) and the acceptance evidence of each
> candidate. No cell below is a claim about any 0.5.0 release candidate. "Repair VERIFIED" below means an automated same-user gate result
> (RESTRICTED, H-05), not an independent verification and not a human review.

Rule: a cell says **VERIFIED** only when this repository's acceptance evidence shows a real run. Everything else is **UNVERIFIED** (designed or
structurally tested only), **BLOCKED** (cannot be run here without an owner decision) or **NOT SUPPORTED**. Evidence paths are relative to the
owner's checkout `~/sdi-drift-src-r6/acceptance/` (local, not in the repository). Last updated 2026-12-12 (gates round) on branch `codex/integration`.

## Host agents

| Host | Skills install path | Conversational use | Repair (`fix` / `fix-check`) | Evidence |
|---|---|---|---|---|
| Claude Code 2.1.336, model claude-opus-5-5, macOS | `.claude/skills` (project) and plugin `--plugin-dir` | **VERIFIED**, with limits: 6 standard prompts EN+AR. `af1f3f4`: 6/6 on one pass. `ae8182d` (renamed): 2/6 on the first pass, 4/4 on a re-run of the failed prompts. Routing is a model choice; n is small | `fix`: scripted/synthetic agents only. `fix-check`: fixture-tested only. No real host-agent repair run | `integration/final/conversational/`, `rebrand/verify/conversational/` |
| Codex CLI 0.177.1 (bundled in ChatGPT.app), plugin via `codex plugin add` | `.codex-plugin/plugin.json` + local marketplace; also `.agents/skills` | **VERIFIED routing**: 16/16 security prompts, 0/8 unrelated (n=1, `codex-ci/`) | **VERIFIED with narrow per-command approval** (app-server, `workspace-write` + `on-request`, reviewer `user`, only `alharazin-security ...` approved once): gx-en first attempt FAIL (criterion 1, plan only in turn 2), continuation 2-8 PASS; after skill fix f2e3753: gx-ar and gx-en-r2 PASS 8/8 first attempt (harness re-grade ACCEPTED mutation-checked, verify-repair VERIFIED, hidden ground truth PASS). `exec` mode stays BLOCKED | `codex-ci/`, `gates/codex/` |
| OpenCode 1.14.20 | reads project `.claude/skills` and `.agents/skills` | **VERIFIED discovery only**: `opencode debug skill` lists all 4 skills from a fixture (no model run: no provider credential, none created) | UNVERIFIED | `gates/platforms/opencode-debug-skill.json` |
| Antigravity IDE 2.8.0 | `.claude/skills` (static: bundled workbench has `findClaudeSkillsInFolder`) | UNVERIFIED at runtime (GUI + owner sign-in) | UNVERIFIED | `gates/platforms/` |
| Gemini CLI, Cursor, VS Code + Copilot | none shipped | NOT INSTALLED on the test Mac; UNVERIFIED | UNVERIFIED | — |
| Any agent via `orchestrate.CommandAdapter` | n/a | n/a | UNVERIFIED with a real agent (scripted adapters only) | `r17/BYO_AGENT.md` |

## Platforms and runtimes

| Item | Status | Evidence |
|---|---|---|
| macOS 26.6.2 arm64, Python 3.15.2 | **VERIFIED**: full suite 909 run, 0 failures, 24 skips | `rebrand/roadmap/full-suite.txt`, `rebrand/verify/full-suite.txt` |
| Python 3.9–3.12 on ubuntu-22.04 (CI matrix) | UNVERIFIED for the renamed code: CI needs a push, which is not authorized | `.github/workflows/ci.yml` |
| Python 3.13/3.14 | UNVERIFIED in CI (not in the matrix; R17 TLS risk, see TRACKER/INTEGRATION_CHECKPOINT §3) | — |
| Linux host (non-CI) | UNVERIFIED | — |
| Windows | NOT SUPPORTED / untested | — |
| Fresh `pip install` from a source archive (Python 3.15.2) | **VERIFIED**: 60/60 files byte-identical, both console scripts | `rebrand/verify/venv-*.txt` |

## Execution isolation

| Item | Status | Evidence |
|---|---|---|
| Docker Desktop 29.8.0 (macOS arm64), `--sandbox docker`, scope `all` | **VERIFIED**: network none, caps dropped, read-only root, tmpfs `/tmp`, limits, uid 501:20 (live probe) | `rebrand/verify/verify-new-evidence.json` |
| Docker unavailable | **VERIFIED** fail-closed (`--sandbox docker` refuses and runs nothing) | `rebrand/verify/owner-docker-check.*.attempt1-docker-down.log` |
| Podman, rootless Docker, Linux Docker Engine | UNVERIFIED | — |

## Scanners

| Scanner | Status | Evidence |
|---|---|---|
| Semgrep in Docker, pinned `semgrep/semgrep@sha256:6b9720fe…f880c8` (semgrep 1.188.0, linux/arm64) | **VERIFIED** end to end (LedgerLite, pinned local rule) | `rebrand/verify/docker-run-semgrep/` |
| Semgrep 1.182.0 on host | detected by `doctor`; used in earlier conversational scans | `rebrand/verify/doctor.txt` |
| gitleaks 8.30.1, osv-scanner 2.7.0 on host | **VERIFIED** in conversational audits (`scan --tools gitleaks,osv-scanner`) | `integration/final/conversational/runs/` |
| Bandit, pip-audit | UNVERIFIED on this Mac (not installed); Bandit runs in CI config only | — |
| CodeQL and other SARIF producers | UNVERIFIED (SARIF format support, no real fixtures) | README |
