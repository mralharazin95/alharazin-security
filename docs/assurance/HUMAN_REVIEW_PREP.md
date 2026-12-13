# Human security review — preparation (maturity round)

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
Read `alharazin_security/evidence.py`, `alharazin_security/repairverify.py` (ledger chain, MAC, patch digest v2 binding added files, report
commits bound to the ledger start record), `tests/test_verify_binding.py`.
**Decisions:** whether v1 ledgers (digest without added files) may still be accepted with a note (current: accepted, flagged); whether an
unsigned archived report may ever be trusted without the runner's signed manifest (current: verify-repair checks chain/MAC only).

## 5. Execution boundaries
Read `alharazin_security/sandbox.py`, `alharazin_security/execprofile.py` (strict docker argv policy), `alharazin_security/repair.py`
(`run_argv`, `DOCKER_CLIENT_ENV`, `no_repo_hooks`). Checklist: no Docker socket in containers; `--network none`; caps dropped; read-only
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

Record each decision with the reviewer's name and date in `RISK_REGISTER.md`. Release stays NO-GO until sections 1, 2, 4 and 5 are signed off.
