# Estimator investigation (owner decision 2026-12-14 04:11, item 8)

**Status: UNVERIFIED.** Not usable for Bench7 budget authorization.

The ±25% target is retained. Calibration and validation configurations are kept separate, and a configuration is never validated on
itself.

## Stage errors measured so far

| Configuration | Role then | Stage | Expected | Measured | Cause |
|---|---|---|---:|---:|---|
| acceptance (comprehensive) | first validation attempt | retries | 6 | 19 | Codex usage limit hit mid-run (external event); retries are not model-predictable |
| acceptance | " | cross-unit | 8 (old 0.25/unit) | 1 | one unit per connected cluster since the ACC-2 fix; the constant was 0.1 after that fix |
| acceptance | " | pass-critics | 29 | 23 | follows the pass-unit error |
| lang-target (standard) | excluded validation | chain | 4 (0.75/unit) | 0 | see below |
| lang-target | " | total | 21 | 12 | +75%: the chain and pass-critic error |

## The chain-pass assumption

A chain unit pairs an **enabler** weakness with an **impact** weakness:
- enabler: authorization, authentication or business-logic CWEs (`passes.ENABLER`);
- impact: injection, SSRF, deserialization, ... (`passes.IMPACT`).

The old estimate applied one rate per first-pass unit (0.75, from run1). It ignored where enabler candidates come from.

| Config | First-pass units | Enabler-class units | Enabler CWEs found | Impact CWEs found | Chains built |
|---|---:|---:|---:|---:|---:|
| run1 | 16 | 7 | 16 | 14 | 12 (cap) |
| acceptance | 31 | 8 (+12 boundary-review) | 35 | 50 | 12 (cap) |
| lang-target | 6 (all general-review) | 0 | 0 | 4 | 0 |

## Revised model (round 3, `budget.estimate`)

- **Chain:** expected chain units = min(cap, 1.7 × enabler-class units), and 0 when there are no impact-class units. Max stays at the cap,
  because a general-review unit can still produce an enabler CWE.
- **Classes:** the enabler and impact class lists are explicit in `budget.py` (`ENABLER_CLASSES`, `IMPACT_CLASSES`).
- **Calibration set:** every remaining constant is now marked with its calibration set, which is run1, acceptance and lang-target.
- **In-sample fit:** acceptance −8%, lang-target +8%. These configurations informed the constants, so this is **not validation**.
  - **Remaining in-sample stage errors:** retries are dominated by external quota events; cross-unit 3 vs 1.

## What validation requires (not done)

- **New configurations:** at least two complete runs on configurations outside the calibration set, with estimates recorded before any
  invocation and ±25% on the total and per stage.
- **Retries:** report them separately, as they depend on the provider. The next runs need legitimate Codex quota (no purchases) or
  host-dispatched reviewers labelled as such.

## Hard-limit properties (independent verification still pending)

These are implemented and tested:
- atomic reservation before launch or dispatch;
- a started invocation is never refunded by cancellation;
- a per-output exclusive lock;
- a crash keeps its reservation counted;
- the cap held in every live run (140/135 used, 45/12 used, 2/2 used).

They remain to be confirmed by the independent re-review (codex-ver2).
