# Release readiness — maturity round (2026-12-13)

**Decision: NO-GO.** Only the owner can change it, after the human review below.

## Blocking (each one alone blocks a release)
| # | Blocker | Where it stands | What clears it |
|---|---|---|---|
| B1 | No human security review | prepared: `HUMAN_REVIEW_PREP.md`, `R17_HUMAN_REVIEW_PACKAGE.md` | a named reviewer signs off sections 1, 2, 4 and 5 |
| B2 | Detection targets not met (P/R/F1 ≥ 0.95) | bench5 (held-out): P 0.836, R 0.933, F1 0.882; code-track precision 0.652 (`BENCH5_RESULTS.md`) | a new held-out set that meets the targets, after improvements made without seeing it |
| B3 | R17 production isolation design not run | prototype only, Linux CI evidence | the Docker/VM design run and reviewed |
| B4 | Owner decisions pending | RUN-F1 (container disk quota), RR-12 installer race, v1 ledger acceptance, host execution mode, hash-locked transitive CI deps | owner decisions recorded in `RISK_REGISTER.md` |
| B5 | Repair-verification path still yielding new AI-review findings | 7 Codex rounds this round; see `SECURITY_REVIEW.md` | human review of fix / fix-check / verify-repair (possibly a redesign: verify in a fresh configuration-free clone) |

## Not blocking, stated plainly
- Platforms: Claude Code and Codex functionally verified; OpenCode and Antigravity blocked by account/plan (no purchase made); others not
  installed (`PLATFORM_COMPATIBILITY_MATRIX.md`). No universal compatibility claim.
- Cloudflare: parity per capability in `CLOUDFLARE_PARITY_MATRIX.md`; no superiority claim.
- Visual work: postponed by the owner.

## Evidence for this candidate
- Tests: 1105 (24 skipped on macOS) pass locally; Linux CI on the pushed review branch: see the maturity report for the final run.
- Reviews: `SECURITY_REVIEW.md` (AI cross-reviews only; wording: "absent under <scanner>, tests passing, human review required").
- Evidence manifest summary: `EVIDENCE_MANIFEST.json` (claims → file hashes; 0 claims without evidence).
- Nothing published: no main push, no merge, no release, no package, no marketplace entry.
