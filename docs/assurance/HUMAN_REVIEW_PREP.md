# Human security review — preparation (maturity round, updated at closure)

Nothing in this repository has had a human security review. Claude–Codex cross-review and CI are inputs to that review, not a substitute.
Each section: what to read, how to reproduce, a checklist, and the **decisions that need a human** (an AI must not make them).

Reproduce everything locally: `python3 -m unittest discover -s tests -v` (Linux with bubblewrap for the isolation tests); CI evidence is in the
runs listed in `RISK_REGISTER.md` and the generalization/maturity acceptance reports.

## 1. R17 isolation environment and egress proxy
Read `R17_HUMAN_REVIEW_PACKAGE.md` (threat model, architecture, invariants, positive/negative cases, Linux results, checklist).
**Decisions:** accept or block each limitation in its section 8; whether the production Docker/VM design must run before any release; key
custody (HSM/OS keystore) requirement; acceptable connection cap (64) and backlog (128).

## 2. Trusted external verification runner
Read `EXTERNAL_RUNNER_SECURITY_REVIEW.md`, `docs/security/TRUSTED_RUNNER_THREAT_MODEL.md`, `alharazin_security/runner.py`.
Reproduce: `python3 -m unittest tests.test_runner tests.test_rr4_containers -v`; end-to-end procedure in `docs/release/INSTALL.md` §4.
Checklist: request schema; plan binding (hash, branch, base, sandbox docker + digest images, scope all); private clone (`--no-tags`, hooks off);
spool fd handling; evidence verification (`runner verify --expect-head`); container cleanup (run tag, fail closed when Docker is unreachable).
**Decisions:** RUN-F1 (no disk quota for containers: accept, require a quota-capable storage driver, or block); whether failing container
cleanup should reject an otherwise completed verification (current: yes, fail closed); key file location and rotation.

## 3. Routing hook
Read `hooks/hooks.json`, `hooks/routing.md`, `tests/test_routing_hook_audit.py`; behavioural evidence acceptance/hardening/03-routing (50/50).
**Decisions:** whether a SessionStart note is acceptable for users at all (it is added to every session of a plugin user).

## 4. Evidence integrity
Read `alharazin_security/evidence.py`, `alharazin_security/repairverify.py` (ledger chain, MAC, patch digest — v5 at closure: exact bytes
and modes per path, independent of diff rendering — report commits bound to the ledger start record), `tests/test_verify_binding.py`.
**Decisions:** whether v1 ledgers (digest without added files) may still be accepted with a note (current: accepted, flagged); whether an
unsigned archived report may ever be trusted without the runner's signed manifest (current: verify-repair checks chain/MAC only).

## 5. Execution boundaries
Read `alharazin_security/sandbox.py`, `alharazin_security/execprofile.py` (strict docker argv policy), `alharazin_security/repair.py`
(`run_argv`, `DOCKER_CLIENT_ENV`, and at closure `run_git` / `_shadow_common` / `_git_dirs` / `trust_repo`: the trusted git context). Checklist: no Docker socket in containers; `--network none`; caps dropped; read-only
root; digest-pinned images; host-side Docker client variables never forwarded into containers.
**Decisions:** whether host execution (`--sandbox off`) should remain available to users at all.

## 6. Installer
Read `skills/install.py`, `tests/test_platform_install.py`. **Decision:** RR-12 installer race — accept as residual (an attacker racing the
installer as the same user already has that user's rights) or require an fd-based copy/remove.

## 7. CI supply chain
Read `docs/security/CI_SUPPLY_CHAIN.md`, `.github/workflows/ci.yml`, `action.yml`, `tests/test_ci_supply_chain.py`.
**Decisions:** hash-locked transitive dependencies (required before release?); Sigstore verification of trivy; Dependabot/Renovate policy.

## 8. Detection claims
Read `BENCHMARK_METHODOLOGY.md`, `BENCH3_FAILURE_ANALYSIS.md`, the bench4 failure analysis and bench5 results.
**Decisions:** adjudicate the "flagged by both tools" locations (possible ground-truth omissions); whether any comparison with Cloudflare may
be published (current: no superiority claim).

## 9. Closure: exact invariants that need a human sign-off
Each line is a property the code is meant to enforce. AI review rounds and tests are evidence for it, not approval of it. A reviewer marks
each one **holds / does not hold / accepted with residual**, with name and date. No line is pre-filled.

| # | Invariant | Where enforced | Evidence to start from | Sign-off |
|---|---|---|---|---|
| I1 | During fix, fix-check, verify-repair, fix-plan and fix-commit, no program chosen by the repository or the agent (git config, hooks, filters, fsmonitor, signing, diff drivers, `.git` pointer) runs on the host | `repair.run_git` (trusted git context) | `tests/test_verify_binding.py` ClosureRound8TrustedGit (fail-before / pass-after), closure review round 8/9 | |
| I2 | Gates and the patch digest see the true content: tracked diff with `--text`, added files with mode and content (digest v4), submodule pointer changes rejected, ignored additions rejected | `repair.diff_gates`, `patch_digest`, `gitlink_changes`, `ignored_additions` | review rounds 2-8 tests | |
| I3 | Nothing becomes `confirmed` without a verified trusted evidence record; a candidate, an agent or a reviewer cannot self-confirm; a hardening note can never be confirmed | `evidence.py`, `auditemit.check_evidence`, `auditio` kind rule | bench3/4/5: 0 unsupported confirmed; `test_finding_kind.py` | |
| I4 | verify-repair binds the report to the ledger start record (branch, base), round commits to an unbroken parent chain, and each round's digest to its version | `repairverify.verify` | CodexRound2..7 tests | |
| I5 | Containers: `--network none`, capabilities dropped, read-only root, digest-pinned images, no Docker socket; run-tagged cleanup fails closed | `sandbox.py`, `execprofile.py`, `runner.py` | test_rr4_containers (real Docker), runner review | |
| I6 | R17 agents reach the network only through the egress proxy and within budget | `r17/` | `R17_HUMAN_REVIEW_PACKAGE.md`, Linux CI isolation job | |
| I7 | A patch cannot weaken tests, scanner configuration or rule files (protected inputs) or touch files outside the plan | `diff_gates` scope and protection rules, `fixplan.integrity_problems` | test_fix, test_rr1_config_paths | |
| I8 | Untrusted inputs (scanner output, SARIF, agent submissions, imported upstream reports) are parsed with size caps and never executed or followed through symlinks | `auditio`, `adapters`, `interop/cloudflare.py`, `_io` | RR-2, RR-6, RR-12 tests | |
| I9 | The installer writes only the documented host skill paths and removal removes exactly what it installed | `skills/install.py` | test_platform_install; RR-12 residual (§6) | |
| I10 | CI cannot leak secrets or run unpinned actions; a skipped mandatory test fails the job | `.github/workflows/ci.yml`, `r17/ci_gate.sh` | test_ci_supply_chain, CI runs | |

Record each decision with the reviewer's name and date in `RISK_REGISTER.md`. Release stays NO-GO until sections 1, 2, 4 and 5 are signed off.

## Additions from the verification cycle (rounds 1–3, 2026-12-13/14), for the human reviewer

I1–I10 are **unsigned**. Nothing below was reviewed by a human. AI reviews (Codex, Claude subagents) are recorded as AI reviews.
- `VER2_FINDINGS_LEDGER.md` gives, per finding, the fix, the fail-before and pass-after tests, and the open residuals.
- `PARITY_MATRIX_VER2.md` gives the status of every row.

| # | Area for human review | Where | Why it needs a human |
|---|---|---|---|
| H1 | macOS reviewer isolation (Seatbelt, deny-by-default files, root checks, classification by construction, RESTRICTED label) | `alharazin_security/reviewiso.py` | The kernel profile semantics and the six named restrictions decide what an isolated reviewer can still read and reach |
| H2 | Invocation budget: exclusive lock, durable reservations, started invocations never refunded, provider-limit breaker | `unitreview.py` (lock, `_reserve`), `budget.py`, `orchestrate.py` | A hard spending limit is an owner-facing guarantee |
| H3 | Dependency source review CLI (offline default, network approval, extraction) | `depsource.py`, `cli.py` `dep-source` | Handles untrusted archives and a network path |
| H4 | Trust-separation prototype (H-05) | `prototypes/h05_separation/`, `H05_PROTOTYPE.md` | The design that would lift the "trusted verification restricted" state; its independent review found a HIGH controller race (F1) |
| H5 | Final-report wording (criterion 8): verdict strings, skill step 9, screen v3 | `repair.py`, `skills/alharazin-security/SKILL.md`, `bench/trials/criterion8.py` | What users are told about a repair. Criterion 8 itself stays the owner's decision (BORDERLINE preserved) |
| H6 | Matrix reclassification of rows 40, 42, 43 (FV → P) and rows 5, 23, 27 (M → IN) | `PARITY_MATRIX_VER2.md` | Status claims shown to readers |
