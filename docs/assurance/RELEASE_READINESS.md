# Release readiness — closure round (2026-12-13)

**Decision: NO-GO.** Only the owner can change it, after the human review below. Reference checkpoint: `main` 8a51c7f (not modified).

## Blocking (each one alone blocks a release)
| # | Blocker | Where it stands | What clears it |
|---|---|---|---|
| B1 | No human security review | package ready: `HUMAN_REVIEW_PREP.md` §1-9 (10 invariants with an empty sign-off column), `R17_HUMAN_REVIEW_PACKAGE.md` | a named reviewer signs I1-I10 and sections 1, 2, 4, 5 |
| B2 | Detection targets not met (aggregate P/R/F1 >= 0.95) | bench6 (unseen, pre-registered, `BENCH6_RESULTS.md`): aggregate P 0.330 / R 0.907 / F1 0.484 — 204 of 217 FPs are transitive-dependency advisories outside the pins-only ground truth; without dependency P 0.859 / R 0.878; code track P 0.935 / R 0.967 (bench5: 0.652 / 1.0) | dependency reporting per package with direct/transitive relation, sink-line reporting, then bench7; owner decision on thresholds (Muse's proposal) |
| B3 | R17 production isolation design not run | prototype only, Linux CI evidence | the Docker/VM design run and reviewed |
| B4 | Owner decisions pending | source-code thresholds; RUN-F1; RR-12 installer race; MR2-5 rest; severity on `needs_validation` (parity row 10); host execution mode (`--sandbox off`); hash-locked transitive CI deps; single-writer assumption for repair (MR10-1); the criterion-8 human read of the Claude trials | decisions recorded in `RISK_REGISTER.md` |
| B5 | Repair-verification path | redesigned at closure as a trusted git context (no repository config, hooks, info/ or attributes; digest v5 over bytes and modes; one commit per round bound to the graded tree before the ledger). Six AI review rounds (R8-R13; R12-R13 narrow) each closed the previous items and found narrower ones; open after them: MR9-1 rest (fix-plan path), MR9-3 rest (unknown `.git` registration), MR10-1, MR10-2, MR13-1 | human review of the whole design, not of individual patches |

## Next-generation cycle (2026-12-13)
Still **NO-GO**. Blockers B1 (human review), B2 (targets; Bench7 not run by design), B3 (R17) unchanged.
B4 shrinks: RUN-F1, RR-12, MR2-5 rest, severity vs confidence, hash-locked transitive CI deps (pip), and the repair single-writer
assumption now have implemented corrections with fail-before evidence (`RISK_REGISTER.md`, next-generation section). Remaining
owner decisions: source-code thresholds sign-off, host execution mode (`--sandbox off` for advanced use only), criterion-8 human read.
B5: MR9-1 rest, MR9-3 rest, MR10-1, MR10-2, MR11-1, MR13-1 corrected; the redesigned path needs a fresh independent review and the
human review. New detection capabilities (structured SCA, control existence, variant leads, run correlation) are implemented and
tested but NOT measured; see `DETECTION_ARCHITECTURE_GAP_ANALYSIS.md` and `CATEGORY_SPECIFIC_IMPROVEMENT_PLAN.md`.

## Orchestrator cycle (2026-12-13 20:34 directive)
Decision unchanged: **NO-GO**. Bench7 not authorized, not run. Main untouched.
- New, implemented and tested, not independently reviewed yet: deterministic unit orchestrator with parallel read-only reviewers (Codex
  launched by the orchestrator; Claude Code subagents through host-dispatch), independent critic, entry-point / lifecycle / chain /
  variant / cross-unit passes, differential selection and drift, estimator; framework defaults for 12 frameworks; Poetry/Cargo/Maven/
  Gradle/Go dependency paths and import-level reachability; secrets with context; installer lite profile, safe update, readiness check;
  Linux subreaper containment for unboxed agents.
- Genuine execution (author-planted fixtures, not ground truth, no metric claimed): `acceptance/orchestrator/README.md`.
- Release blockers unchanged: thresholds unmet (bench6), REV-2 human review (I1–I10 unsigned), R17, criterion 8 open until the owner's read.

## Assurance reconciliation (closure brief, step 6)
| Area | State at this candidate | Evidence | Open | Needs a human decision |
|---|---|---|---|---|
| R17 isolation / egress proxy | prototype; budgets and proxy gate in CI | Linux CI isolation job; `R17_HUMAN_REVIEW_PACKAGE.md` | production design never run (R17) | yes (§1) |
| Container isolation (`sandbox.py`, `execprofile.py`) | `--network none`, caps dropped, read-only root, digest-pinned images, run-tagged cleanup failing closed | test_rr4_containers (real Docker), runner review | RUN-F1 (no disk quota) | yes (§2, §5) |
| Trusted runner | plan binding, private clone, spool fd handling, signed evidence | `EXTERNAL_RUNNER_SECURITY_REVIEW.md`, runner E2E | RUN-F1 | yes (§2) |
| Evidence integrity | `confirmed` only with a verified trusted record; hardening never confirmed (also in merged documents) | 0 unsupported confirmed in bench3/4/5; test_finding_kind | — | yes (I3) |
| Repair / verification | trusted git context; digest v5; refusals for submodules and nested repositories | review rounds R8-R12 with fail-before/pass-after; 3 genuine Claude trials | B5 items | yes (I1, I2, I4) |
| Routing hook | SessionStart note only | acceptance/hardening/03-routing (50/50) | — | yes (§3) |
| Native remediation (fix-plan / fix-start / fix-commit / fix-check) | host agent, not isolated, labelled `host-agent`; fix-plan/fix-commit now use the trusted git context | genuine Claude trials (closure) | MR9-1 rest | yes (§5) |
| Protected inputs (tests, scanner config, rule files) | scope and protection gates, plan integrity | test_fix, test_rr1_config_paths | — | yes (I7) |
| Installer / update | documented host paths only | test_platform_install | RR-12 installer race | yes (§6) |
| CI supply chain | actions pinned by SHA, no secrets in PR workflows, skipped mandatory tests fail the job | test_ci_supply_chain, CI runs | SC-3 (transitive deps not hash-locked, no Sigstore) | yes (§7) |
| Untrusted input (scanner output, SARIF, submissions, upstream imports) | size caps, O_NOFOLLOW reads, schema validation, never executed | RR-2/RR-6/RR-12 tests | — | yes (I8) |

## Not blocking, stated plainly
- Platforms (status at 2026-12-13; superseded for 0.5.0rc1/0.5.0rc2: Claude Code acceptance was on e58d1a3 and not repeated, Codex C5–C15 were blocked by the provider, Antigravity/Gemini not run — see README "Status and current restrictions"): Claude Code and Codex verified; OpenCode and Antigravity blocked (account/plan; nothing bought); others experimental
  (installer path only) — `PLATFORM_COMPATIBILITY_MATRIX.md`. The first release covers Claude Code and Codex only.
- Cloudflare: consolidated capability parity in `CLOUDFLARE_PARITY_MATRIX.md` (21 rows, mandatory/optional per row); no parity or
  superiority claim from metrics.
- Visual work: postponed by the owner.

## Evidence for this candidate
See the closure report (`acceptance/CLOSURE_REPORT.md`) for the exact commit, test counts, CI run, wheel hashes and trial results.
Wording in reports: "absent under <scanner>, tests passing, human review required". Nothing published: no main push, no merge, no
release, no package, no marketplace entry.
