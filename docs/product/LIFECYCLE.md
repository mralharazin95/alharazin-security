# Lifecycle ordering: CLI versus library (G5)

Status: RESTRICTED. Human review required. Same-user checks only (H-05): nothing below is tamper-proof.

## What enforces the order

| Path | Order validate -> verify -> remediate | Enforced by |
|---|---|---|
| CLI (`audit-submit`, `audit-report`, `fix-plan`, `fix-start`, `fix-commit`, `fix-check`, `verify-repair`) | skill-enforced | the `alharazin-security` and `alharazin-security-workflows` skills tell the agent the order; the CLI does not refuse a repair because no validation ran |
| `alharazin_security.lifecycle.run_lifecycle` (Python) | code-enforced | the function itself: Discover/Validate, then Verify (signed evidence), then Remediate and Re-verify, with per-stage status |

`run_lifecycle` is EXPERIMENTAL and library-only. There is no `lifecycle` CLI command.

## What the CLI does enforce in code

- `fix-plan` refuses audit targets whose verdict is `rejected` and records each target's audit verdict (shown as "unconfirmed (needs_validation)").
- `fix-start`, `fix-commit` and `fix-check --plan` need the full 64-hex plan fingerprint the user authorized.
- `fix-check` grades only the committed branch tip in a clean checkout. Uncommitted local changes are ignored, and it says so.
- `fix-check` keeps every attempt: the ledger is append-only across attempts and earlier reports are kept as `fix-check-report.<attempt>.json`. `verify-repair` checks the latest attempt.

What the CLI does not enforce: that a critic or validation pass ran before `fix-plan`, or that any finding was reproduced with signed evidence before repair.

## Why it is not a CLI command yet

`run_lifecycle` takes Python objects, not files: agent adapters (hunter, validator, critic), a `TrustedExecutor`, approved reproduction requests per candidate, a signing key, an evidence store and a repair configuration. Exposing it would need a file format and validation for each of these. That is new surface, not a small change, so for now the CLI ordering stays skill-enforced and this page says so.

Tests: `tests/test_rc2_evidence.py` (G5LifecycleOrderingDocumented); the lifecycle gates themselves: `tests/test_lifecycle.py`, `tests/test_lifecycle_positive.py`, `tests/test_e2e_lifecycle.py`.
