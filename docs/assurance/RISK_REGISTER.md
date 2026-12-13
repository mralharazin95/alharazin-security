# Risk register — consolidated (generalization round, 2026-12-13). Release: NO-GO.

Historical registers are kept unchanged (`acceptance/RISK_REGISTER.md`, `acceptance/hardening/RISK_REGISTER_HARDENING.md`). IDs are stable.
Implementer: Claude Code (Opus 5.5). Reviewers: Codex (gpt-6.3-astra, read-only), independent Claude subagents (fresh context). "Corrected"
means a fix with fail-before/pass-after evidence; it is **not** closed until a human security reviewer accepts it.

## Open security review items (second Codex review, RR-1..RR-13), critical/high first
| ID | Sev | Component | Root cause | Impact | Correction (commit) | Verification | Status |
|---|---|---|---|---|---|---|---|
| RR-1 | High | engine fix-check / plan | config files recorded as absolute paths; diff paths are repo-relative, so custom rule files were never protected; integrity read the original workspace | an agent patch could weaken a custom scanner rule file unnoticed; override mode read another checkout | relative protection + integrity of the committed base content in the evaluated checkout (7e94533) | test_rr1_config_paths (fail-before ERROR+FAIL, pass-after) | Corrected, awaiting human review |
| RR-2 | High | scan output | ordinary opens followed symlinks | a checkout could redirect report writes outside the output dir | refuse symlinked dir/ancestors, `O_NOFOLLOW` writes (7e94533) | test_rr2_scan_output (3 FAIL before, OK after) | Corrected, awaiting human review |
| RR-3 | Med | runner | own precedence for DOCKER_HOST/CONTEXT; remote daemons | wrong daemon or a remote one that cannot mount the clone | docker CLI decides; local unix sockets only (7e94533) | RR3 tests (FAIL before) | Corrected |
| RR-4 | Med | runner/engine | containers are owned by dockerd, not the runner's process group | a container can outlive the runner timeout | — | — | **Open** (needs container labels allowed by the strict docker argv policy) |
| RR-5 | Med | runner verify | no inventory reconciliation | unlisted files, orphan runs, interrupted requests unnoticed | full inventory + accepted/finished reconciliation (7e94533) | RR5 test (FAIL before) | Corrected |
| RR-6 | Med | audit-submit --input | ancestors not checked | redirected input copied into the audit | input confined to the audit root, no symlinked folder (7e94533) | SubmitFromFile test (FAIL before) | Corrected |
| RR-7 | Med | triage T3/T4 | launcher denylist | unlisted launcher after `--` dismissed | non-launcher allow-list (7e94533) | RR7 test (FAIL before) | Corrected |
| RR-8 | Med | triage T5 | only subprocess calls counted | wrong call analysed when os.system shares the line | other launchers make the line ambiguous (7e94533) | RR8 test (FAIL before) | Corrected |
| RR-9 | Med/Low | triage stale-scan check | truncated hashes accepted; sub-dir scans compared with the root | context decisions on unbound source; fresh sub-dir scans skipped | complete hash + scanned sub-tree (7e94533) | RR9 test (FAIL before) | Corrected |
| RR-10 | Med | R17 proxy | streaming not bounded by wall clock | a slow stream holds a slot past the budget | stream cut when the wall-clock budget is spent (7e94533) | StreamDeadline (FAIL before, OK after) | Corrected (part of R17, open) |
| RR-11 | Med | CI policy test | regex gaps | policy bypass by indexed token, toJSON(secrets), `apt install`, whitespace | extended checks + mutation tests of the real workflow (7e94533) | MutatedFixtures | Corrected |
| RR-12 | Med/Low | installer, triage reads | TOCTOU with a concurrent same-user attacker | redirected copy/delete or read | — | — | **Open / accepted residual** (an attacker racing as the same user already has those rights) |
| RR-13 | Low | CLI, reports, CWE labels, gate | abbreviations; archived ledger paths; adapter fallback CWE labelled tool-published; gate needs the source path in the traceback | silent wrong repo; confusing archives; labels; evasion by format | abbreviations refused (7e94533); others open | RR13 test (FAIL before) | Partly corrected |

## Runner adversarial review (fresh Claude reviewer, commit 7e94533)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| RUN-F1 | Med-Low | container writes to the bind-mounted clone are not covered by RLIMIT_FSIZE (disk exhaustion, transient) | — (needs a quota-capable storage driver or a size-capped mount) | **Open** |
| RUN-F2 | Low | plan file allowed inside repo/spool (DoS only: hash binding holds) | refused at configuration (fdb6598) | Corrected |
| RUN-F3 | Low | swapping the spool folder ended the serve loop | audited and skipped, loop continues (fdb6598) | Corrected |
| — | — | Not broken: clone config injection (fsmonitor, sshCommand, filters, uploadpack hooks), verifier shadowing, result/audit forgery, commit/plan/base rebinding, replay, planted symlinks, request injection, env leakage | — | Evidence of the review in the security review document |

## Other open items
| ID | Sev | Risk | Status |
|---|---|---|---|
| R17 | High | isolation environment not independently reviewed by a human; production Docker/VM design never run | **Open** — package: `R17_HUMAN_REVIEW_PACKAGE.md` |
| BENCH-T | High (claim) | detection targets (P/R/F1 >= 0.95) not met on any untouched set so far | Open — see bench4 results in the generalization report |
| BENCH-S1 | Med | bench3's pre-registered scorer truncated paths containing `/repo/` | Documented; corrected rescoring post-hoc; bench4 scorer fixed before its runs |
| PLAT-1 | Med | only Claude Code and Codex verified end to end; OpenCode blocked by provider limit/payment; Antigravity blocked by account verification; others not installed | Open |
| SC-3 | Med | transitive dependencies not hash-locked; apt unpinned; no Sigstore | Open |
| REV-2 | High | no human security review of this or the previous round | **Open — required before any release** |
