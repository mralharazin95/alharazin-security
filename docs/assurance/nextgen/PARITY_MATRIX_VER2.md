# 48-row parity matrix: verification round 2 status (2026-12-14)

**Rules** (owner decisions 2026-12-14, item 10):
- The criteria are unchanged: `VERIFICATION_ACCEPTANCE_CRITERIA.md`, pre-registered in 7b9a4e1 and byte-identical since.
- A row is promoted only when P, N, G and R are all satisfied.
- Implementation and verification are recorded separately. There is no artificial progress.
- "AI review" is not human review. I1–I10 are unsigned.

**Previous status** (`PARITY_MATRIX_UPDATE_ORCHESTRATOR.md`): FV 14, IN 21, P 10, M 3.

## Result of this round

| Status | Previous | Current | Change |
|---|---:|---:|---|
| FV (verified) | 14 | 14 | **0 promotions to FV** |
| IN (implemented, not verified) | 21 | 23 | +2: rows 5 and 27 moved from M (implementation now exists; NOT verified) |
| P (partial) | 10 | 10 | rows 3, 10, 14, 24 and 28 stay P (see below) |
| M (missing) | 3 | 1 | row 23 stays M (see below) |

## Why no row was promoted to FV

R (independent review of the row's code with no open High or Medium defect) is not satisfied for any row in this round:
- The independent review of 8dec0f0 (codex-ver1) found R satisfied only for row 16, and row 16's P and N evidence is incomplete.
- The re-review of the corrected candidate (codex-ver2) **has not happened yet**. Attempt 1 stopped at the Codex usage limit with no review
  produced. Attempt 2 is scheduled after the quota reset.
- A context-independent review by a Claude subagent is running. It is the same model family as the implementer, so it does not count as
  model-independent R.
- G is satisfied only where genuine integrated execution exists:
  - the acceptance run (31 units plus 27 pass units, 58 critiques: 12 Claude and 46 Codex os-sandbox);
  - the round-2 live runs (2 + 12 Codex os-sandbox reviews);
  - remediation and Security Drift.

  G alone does not promote a row.

## Reclassifications (named, with evidence)

| Row | From → to | Evidence | Why not higher |
|---|---|---|---|
| 5: org context | M → IN | `orgcontext.py`; v2 `M08`, `test_nextgen_ver2_semantics` M08; the org-context file is fenced as data in every packet, including critic packets after M-07 | Not independently re-reviewed |
| 27: second unit pass, ranked | M → IN | `passes.rank_second`; acceptance run built 4 second-pass units and reviewed and criticised them; v2 `L03` ranking order | Not independently re-reviewed; independence for ranking now needs a known model family (M-05) |

## Rows that stay where they were

| Row | Status | Reason |
|---|---|---|
| 23: approved dependency-source fetch | M | `depsource.py` is implemented and hardened (M-11 to M-13), but there is still **no CLI action**, so a user cannot use it. Adding one was not authorized as a new feature in this round |
| 3, 10, 14, 24, 28 | P | Corrections exist (`PARTIAL_ROWS_CORRECTIONS.md`). Codex challenged 3, 10, 14 and 24, and disproved the earlier claim for 28 (H-06, now corrected and pending re-review). Not re-reviewed |
| 33, 36, 37, 45, 46 | P | Unchanged; reasons in `PARTIAL_ROWS_CORRECTIONS.md` and the codex-ver1 challenges |
| 44: install simplicity | IN | ACC-3 cause removed on this machine (old 0.4.0 plugin uninstalled with the official command; fresh Codex sessions load only the project's lite or full skills). Residuals: the host shows no version; M-27 corrected; pending re-review |
| 6, 47: estimate / cost | IN | **Estimator not validated.** On the excluded configuration (lang-target, standard) expected 21, measured 12 (+75%). The cap held |
| 8, 48: read-only reviewers / isolation | IN | macOS os-sandbox is now deny-by-default and live-checked. The H-05 same-user residual is not accepted; separation is a design only |
| all other IN rows (4, 7, 9, 11, 12, 15–22, 26, 32, 35, 38) | IN | Fixes for the ver1 findings are in place with fail-before and pass-after tests (`VER2_FINDINGS_LEDGER.md`); R pending |

## Not counted as progress

- Passing unit tests.
- AI agreement between two models.
- The implementer's own ledger.
- Coverage of reviewed units: covered units do not mean every vulnerability was detected.

## Round 3 (owner decisions 2026-12-14 04:11): reassessment and row 23

Criteria are unchanged. FV is not kept by precedent (item 9).

| Status | Round 2 | Round 3 |
|---|---:|---:|
| FV | 14 | **11** |
| IN | 23 | **24** |
| P | 10 | **13** |
| M | 1 | **0** |

**Promotions to FV: 0.**

### Changes, each with its evidence

| Row | Change | Evidence and reason |
|---|---|---|
| 23: approved dependency-source review | M → IN | The `dep-source` CLI is connected to the audit workflow, together with a skill section.<br>P and N: 15 tests (fail-before on 66c9c42).<br>G: an offline demo on a hand-built archive (`ver3/row23-demo.log`), and a genuine conversational run by a Claude host. From a natural-language request, the host verified the pin, extracted the archive offline with nothing executed (no marker files; `executed: false`, 0 bytes downloaded), and reported the planted risks. Two skill deviations were recorded: shell `cat`/`find` were used to read files.<br>R: **pending** (codex-ver2). Not FV |
| 40: repair verification gates | **FV → P** | New evidence: in the H-05 prototype's same-user baseline, an agent running as the controller's user read the key, rewrote the ledger and got a forged passing verdict accepted (A1, A10, A14). The product's fix/fix-check workflow runs the host agent as the same user, so its acceptance can be forged by a hostile same-user agent. The FV rested on an unstated non-hostile-agent assumption. P until trust separation is implemented and verified (H-05) |
| 42: evidence hash-chain ledger | **FV → P** | Same evidence: tamper detection holds only against parties that cannot read the MAC key. A same-user agent can re-key or rewrite the chain consistently (prototype A14 baseline). This is "MAC key custody unproven", now shown |
| 43: trusted external runner | **FV → P** | The runner signs evidence with a key that the same user can read. The same reason applies |

### Rows that keep their status

- 30 (Docker reproduction), 39 (remediation flow), 41 (SDI) and the other FV rows: the new evidence does not contradict what they claim.
- All IN rows: R is pending the independent re-review of the final candidate.
- 6 and 47: the estimator is UNVERIFIED.
- 8 and 48: macOS os-sandbox is RESTRICTED (named restrictions; the container is the isolated alternative).
