# Risk register — consolidated (closure round, 2026-12-13). Release: NO-GO.

Historical registers are kept unchanged (`acceptance/RISK_REGISTER.md`, `acceptance/hardening/RISK_REGISTER_HARDENING.md`). IDs are stable.
Implementer: Claude Code (Opus 5.5). Reviewers: Codex (gpt-6.3-astra, read-only), independent Claude subagents (fresh context). "Corrected"
means a fix with fail-before/pass-after evidence; it is **not** closed until a human security reviewer accepts it.

## Open security review items (second Codex review, RR-1..RR-13), critical/high first
| ID | Sev | Component | Root cause | Impact | Correction (commit) | Verification | Status |
|---|---|---|---|---|---|---|---|
| RR-1 | High | engine fix-check / plan | config files recorded as absolute paths; diff paths are repo-relative, so custom rule files were never protected; integrity read the original workspace | an agent patch could weaken a custom scanner rule file unnoticed; override mode read another checkout | relative protection + integrity of the committed base content in the evaluated checkout (7e94533) | test_rr1_config_paths (fail-before ERROR+FAIL, pass-after) | Corrected, awaiting human review |
| RR-2 | High | scan output | ordinary opens followed symlinks | a checkout could redirect report writes outside the output dir | refuse symlinked dir/ancestors, `O_NOFOLLOW` writes (7e94533) | test_rr2_scan_output (3 FAIL before, OK after) | Corrected, awaiting human review |
| RR-3 | Med | runner | own precedence for DOCKER_HOST/CONTEXT; remote daemons | wrong daemon or a remote one that cannot mount the clone | docker CLI decides; local unix sockets only (7e94533) | RR3 tests (FAIL before) | Corrected |
| RR-4 | Med | runner/engine | containers are owned by dockerd, not the runner's process group | a container can outlive the runner timeout | run-tagged names (`ALHARAZIN_RUN_TAG`, per runner instance + nonce); removal after every request, checked return codes, verified gone, fail closed when Docker is unreachable (ff2c022, c9cf482) | test_rr4_containers (real Docker; fail-before ERROR) + Codex review | Corrected, awaiting human review |
| RR-5 | Med | runner verify | no inventory reconciliation | unlisted files, orphan runs, interrupted requests unnoticed | full inventory + accepted/finished reconciliation (7e94533) | RR5 test (FAIL before) | Corrected |
| RR-6 | Med | audit-submit --input | ancestors not checked | redirected input copied into the audit | input confined to the audit root, no symlinked folder (7e94533) | SubmitFromFile test (FAIL before) | Corrected |
| RR-7 | Med | triage T3/T4 | launcher denylist | unlisted launcher after `--` dismissed | non-launcher allow-list (7e94533) | RR7 test (FAIL before) | Corrected |
| RR-8 | Med | triage T5 | only subprocess calls counted | wrong call analysed when os.system shares the line | other launchers make the line ambiguous (7e94533) | RR8 test (FAIL before) | Corrected |
| RR-9 | Med/Low | triage stale-scan check | truncated hashes accepted; sub-dir scans compared with the root | context decisions on unbound source; fresh sub-dir scans skipped | complete hash + scanned sub-tree (7e94533) | RR9 test (FAIL before) | Corrected |
| RR-10 | Med | R17 proxy | streaming not bounded by wall clock | a slow stream holds a slot past the budget | stream cut when the wall-clock budget is spent (7e94533) | StreamDeadline (FAIL before, OK after) | Corrected (part of R17, open) |
| RR-11 | Med | CI policy test | regex gaps | policy bypass by indexed token, toJSON(secrets), `apt install`, whitespace | extended checks + mutation tests of the real workflow (7e94533) | MutatedFixtures | Corrected |
| RR-12 | Med/Low | installer, triage reads | TOCTOU with a concurrent same-user attacker | redirected copy/delete or read | triage: fd-based reads (`os.fwalk`, dir_fd + O_NOFOLLOW per component, full reads, NUL-safe, traversal errors conservative) (ff2c022, c9cf482). Installer and `tree_hash`: not changed | RR12 tests + Codex review | Triage corrected; installer/tree_hash residual = **owner/human decision** (HUMAN_REVIEW_PREP §6) |
| RR-13 | Low | CLI, reports, CWE labels, gate | abbreviations; archived ledger paths; adapter fallback CWE labelled tool-published; gate needs the source path in the traceback | silent wrong repo; confusing archives; labels; evasion by format | abbreviations refused (7e94533); ledger beside an archived report (no symlinks); CWE provenance recorded by each adapter; traceback-block parser `r17/proxy_crash_check.sh` shared by gate and matrix (ff2c022, c9cf482) | RR13 tests (FAIL before) + Codex review | Corrected, awaiting human review |

## Runner adversarial review (fresh Claude reviewer, commit 7e94533)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| RUN-F1 | Med-Low | container writes to the bind-mounted clone are not covered by RLIMIT_FSIZE (disk exhaustion, transient) | — (needs a quota-capable storage driver or a size-capped mount) | **Open** |
| RUN-F2 | Low | plan file allowed inside repo/spool (DoS only: hash binding holds) | refused at configuration (fdb6598) | Corrected |
| RUN-F3 | Low | swapping the spool folder ended the serve loop | audited and skipped, loop continues (fdb6598) | Corrected |
| — | — | Not broken: clone config injection (fsmonitor, sshCommand, filters, uploadpack hooks), verifier shadowing, result/audit forgery, commit/plan/base rebinding, replay, planted symlinks, request injection, env leakage | — | Evidence of the review in the security review document |

## Found by the independent review of this round (Codex, maturity)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR-1 | High | verify-repair never bound the report's base/tip/branch to the ledger start record; patch digest v1 excluded added files | report commits must equal the ledger start record; digest v2 binds added files (v1 ledgers still verified, flagged) (c9cf482) | Corrected, awaiting human review |
| MR-2 | Med | RR-4 cleanup unchecked; tag prefix shared across runner instances | checked, verified, per-instance tag | Corrected |
| MR-3 | Low/Med | RR-12 short reads, NUL names leaking a descriptor, unchecked traversal errors | full reads, ValueError-safe, onerror conservative | Corrected |
| MR-4 | Med | proxy-crash gate false alarms / evasion | traceback-block parser | Corrected |

## Found by the independent review, round 2 (Codex, maturity; all fail-before/pass-after, 58fabaf)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR2-1 | High | RR-4 regression: the runner's 48-character tag exceeded the sandbox's 41-character limit, so no container was ever named or removable | shared `RUN_TAG_RE`; the runner refuses a tag the sandbox would ignore (fail closed); test uses the real tag | Corrected |
| MR2-2 | High | `fix` rounds recorded digest v1 (added files not bound) | rounds record digest v2; verify uses each entry's version | Corrected |
| MR2-3 | High | a committed file matching an ignore rule is hidden from the scope gates and the digest after checkout + reset | fix-check rejects such patches; verify-repair reports them | Corrected |
| MR2-4 | Med | verify resolved the branch through a same-named tag | `refs/heads/<branch>` | Corrected |
| MR2-5 | Med | explicit/default ledger path could be a symlink; swap before open | symlinked ledger refused; opened with O_NOFOLLOW. Symlinked ANCESTOR directories remain (MAC still binds content) | Partly corrected (residual documented) |
| MR2-6 | Med | digest followed added symlinks; failed on a dangling link or a C-quoted name | symlinks bound by target text; `ls-files -z`; O_NOFOLLOW | Corrected |
| MR2-7 | Med | crash gate missed chained/interleaved tracebacks and alarmed on `fake_egress_proxy.py` | block kept to socketserver's terminator (≤ 2000 lines); exact filename | Corrected |
| MR2-8 | Med | manifest reads followed symlinks and were unbounded; array sections aborted the scan; coverage gaps; duplicate pins overwritten; ecosystem ignored | O_NOFOLLOW + 1 MiB cap; type checks; parenthesised gems, npm optional, Cargo `package =`, Gradle comments, NuGet `[x]`; all locations; ecosystem match. Composer stability suffixes not parsed (missed, never wrong) | Corrected (coverage gap documented) |
| MR2-9 | Med | dependency rejection guard bypassed by "unpatched" and by manual dependency-CWE findings | word boundaries, explicit unpatched/unknown-reachability block, CWE-based scope | Corrected |
| MR2-10 | Low | triage read errors aborted triage | unreadable = no rule applies (finding kept) | Corrected |

## Found by the independent review, round 3 (Codex, maturity; all fail-before/pass-after)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR3-1 | High | verify-repair checked ignored additions for fix-check only, not for `fix` rounds | every round is checked | Corrected |
| MR3-2 | Med | digest omitted the exec bit; a file could collide with a symlink | entries typed with git's mode (100644/100755/120000) | Corrected |
| MR3-3 | Med | scope gates used quoted newline-separated paths and read through added symlinks | `-z` lists; reads with O_NOFOLLOW, regular files only | Corrected |
| MR3-4 | Med | fix-check resolved a same-named tag; round 2 broke `--branch <commit SHA>` in verify | `refs/heads/` unless a full SHA or a ref | Corrected |
| MR3-5 | Med | crash gate missed a proxy frame when two handler threads' blocks overlapped | any proxy frame after the first crash header raises the alarm (errs towards an alarm) | Corrected |
| MR3-6 | Med | a FIFO named like a manifest blocked the scan; read errors propagated | O_NONBLOCK + regular files only; read errors = no pins | Corrected |
| MR3-7 | Med | Cargo `[dependencies.x]` tables mis-parsed; a URL on a Gradle line truncated the pin | table state machine; whole-line comments only | Corrected |
| MR3-8 | Low | the same pin on two lines of one manifest collapsed into one finding | line in the record id for manifest pins | Corrected |
| MR3-9 | Med | the dependency guard did not apply to candidates submitted as rejected; "version 1.0 is not fixed" passed | guard applied at candidate emission; stricter applicability phrases | Corrected |
| MR3-10 | Low | `_read_rel` still propagated EIO | read errors = unreadable | Corrected |
| MR2-5 (rest) | Med | a ledger below a symlinked ANCESTOR directory is followed | not changed: the ledger path is chosen by the verifying operator (macOS temp paths themselves sit below the /var symlink); the MAC binds content | **Open — human decision** |

## Found by the independent review, round 4 (Codex, maturity; all fail-before/pass-after)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR4-1 | High | ignored additions were judged against the verifier's own checkout | judged in a worktree of the round's own tree: added in the range but not shown as added there | Corrected |
| MR4-2 | High | `fix` reports had no ledger-bound branch: a report edited to the original SHA verified a moved branch | `fix_start` ledger record (branch, base) must equal the report; fix branches resolved only as `refs/heads/` | Corrected (ledgers from before this change fail this check by design) |
| MR4-3 | Med | round 3 changed the digest encoding without a new version | digest v3 (typed); v2 ledgers recomputed with their own encoding | Corrected |
| MR4-4 | Med | text-mode git output turned a CR in a filename into LF | NUL lists read as bytes | Corrected |
| MR4-5 | Med | removed-check detection skipped C-quoted diff headers | headers parsed quoted or not; diff with `core.quotePath=false` | Corrected |
| MR4-6 | Med | a FIFO named like a source file blocked `tree_hash` | regular files only, O_NONBLOCK | Corrected |
| MR4-7 | Med | `[target.'cfg(..)'.dependencies.x]` mis-parsed | any `…dependencies.<name>` table; dependency attributes never read as crates | Corrected |
| MR4-8 | Med | "installed 1.0 is affected, fixed in 2.0" allowed a rejection; the standalone skill emitter had no guard | "fixed in X" alone is no applicability; "affected"/"vulnerable" block; same guard in the standalone emitter | Corrected |
| MR4-9 | Low | the same npm pin in two sections got one line | line searched inside its own section | Corrected |
| MR4-10 | Low | inline Gradle comments with old coordinates can produce phantom pins | not changed (whole-line comments are skipped) | Open (low; may over-report, never hides) |
| MR4-11 | Low | crash gate can alarm on an unrelated completed socketserver exception followed by a separate proxy traceback | not changed: the rule errs towards an alarm by design | Accepted (fail-safe) |

## Found by the independent review, round 5 (Codex, maturity)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR5-1 | High | a round commit could be rewritten onto an earlier ancestor with the same tree and digest | each round commit must have exactly the previous commit (or the base) as its only parent | Corrected (fail-before/pass-after) |
| MR5-2 | High | a submodule pointer (gitlink) change disappears after checkout + reset and escaped the gates and digest | gitlink changes rejected in fix (worktree and index), fix-check, and reported by verify-repair | Corrected (fail-before/pass-after) |
| MR5-3 | Med | `rev-parse` ref fallback when the branch is missing | exact `show-ref --verify` | Hardened (the fallback was not reproduced) |
| MR5-4 | Med | "vulnerable at runtime, not dev-only" allowed a rejection | "vulnerable" and "not dev-only" block (engine and standalone emitter) | Corrected |
| MR5-5 | Med | digest v2 ledgers written by the intermediate round-3 commit (typed but labelled v2) fail verification | not changed: no released version wrote them (development commit only) | Not applicable |
| MR5-6 | Med | a Cargo dependency alias literally named `version` is skipped | not changed (missed pin, never a wrong one) | Open (low impact) |
| MR5-7 | Low | inline npm sections can attribute duplicate pins to one line | not changed | Open (low) |

## Found by the independent review, round 6 (Codex, maturity; fail-before/pass-after)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR6-1 | High | repository config `diff.ignoreSubmodules=all` (or a per-submodule ignore) hid submodule pointer changes | `diff.ignoreSubmodules=none` forced through git's environment config, plus `--ignore-submodules=none` on every gate diff; applied in fix, fix-check and verify | Corrected |
| MR6-2 | High | git replacement refs could substitute a commit's parent and contents locally during verification | `GIT_NO_REPLACE_OBJECTS=1` for every git call of fix, fix-check and verify | Corrected. Residual: legacy `info/grafts` files are not neutralised (deprecated in git) — **human review** |

## Found by the independent review, round 7 (Codex, maturity; fail-before/pass-after)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR7-1 | High | a repository-configured `diff.external` (or textconv driver) ran a host command during `git diff` and could feed an empty or forged diff to the gates and the digest | every `git diff` of fix, fix-check and verify runs with `--no-ext-diff --no-textconv`; `GIT_EXTERNAL_DIFF` dropped | Corrected; re-reviewed at closure (Codex round 8): closed for the diff paths; the class continued as MR8-1 |

## Closure: independent review of the round-7 correction (Codex round 8) and of its fixes (Codex rounds 9-10)
All corrections have fail-before / pass-after records in `acceptance/closure/01-r7-review/` (r8-*, r9-*).
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| MR7-1 | High | (round 7) diff.external / textconv ran a host command | `--no-ext-diff --no-textconv` (9e22cea) | Specific defect closed (round 8); the CLASS was open, see MR8-1 |
| MR8-1 | High | repository config filters, core.fsmonitor, git 2.54 config-defined hooks and signing programs still ran host programs during fix / fix-check / verify-repair | trusted git context: allowlisted environment, no system/global config, shadow common dir with our own config (no hooks/, no info/), host-known git dirs (7f9a8b8) | Corrected; re-reviewed in rounds 9-11 |
| MR8-2 | High | binary / `-diff` attributes and colour changed gate input; two patches could share a v3 digest | `--text --no-color`; size gate counts text of binary-flagged paths; digest v4 (7f9a8b8) | Superseded by MR9-2 |
| MR8-3 | Med | ambient GIT_* environment inherited; process-global env mutation | per-call allowlisted environment (7f9a8b8) | Corrected |
| MR8-4 | Med | the worktree's `.git` pointer was followed (agent could redirect git to its own git dir) | linked worktrees resolved from the common dir's records (7f9a8b8), unique match (c7ffef3) | Corrected |
| MR6-2 rest | Med | legacy `info/grafts` not neutralised | shadow has no `info/` (7f9a8b8) | Corrected (test_legacy_grafts_are_not_read) |
| MR9-1 | High | git starts a separate git inside a populated submodule, which reads that submodule's own config | refused before any status or diff (HEAD, index, `--since`, base/tip, every verified round), nested repositories rejected before any diff (c7ffef3, 6d10ee0) | **Partial (round 11)**: a staged gitlink is detected by the gate first, but the fix-plan/fix-commit host path has no equivalent refusal; no exploit was demonstrated because child git inherits the env overrides — human review |
| MR9-2 | High | digest v4 measured attribute-converted content (ident, eol, encoding) | no attribute applies at all (`GIT_ATTR_SOURCE` = empty tree); digest v5 binds exact bytes and modes per path (c7ffef3); git's exec-bit rule (6d10ee0) | Closed (round 10) |
| MR9-3 | High | checkout identity: first matching record, unregistered `.git` fallback, no ownership check | ancestors matched against host-known records first; more than one matching record refused; relative records; owner uid; reciprocal record for a linked user checkout (c7ffef3, 6d10ee0) | **Partial (round 11)**: an unknown `.git` directory outside every known checkout is still registered on first use; record selection has no per-record ownership check — human review (single-user host assumption) |
| MR9-4 | High | files changed by tests (or another process) after grading were committed | the index snapshot taken when the digest still matched is what gets committed; the committed tree is checked before the ledger entry; a mismatch never reaches tests (c7ffef3, 6d10ee0, c976486) | Corrected: rounds 11-12 regressions fixed (c976486, eb6140e: one commit per round, made and bound to the graded tree before the ledger entry); **round 13 (narrow): CLOSED**. Residual: the pre-staging comparison uses the worktree digest (MR10-2) |
| MR9-5 | High | a hardening note absorbed a matching HIGH scanner finding in triage | hardening records never act as duplicate twins (c7ffef3) | Corrected |
| MR9-6 | Med | merged documents could carry a confirmed hardening note; SARIF dropped `kind` | `validate` rejects it; SARIF `properties.kind` (c7ffef3) | Corrected |
| MR9-7 | Med | UnicodeDecodeError on non-UTF-8 text diffs; SHA-256 commit ids not accepted as branch; git < 2.42 silently weaker | surrogateescape decoding; 40/64-hex ids; git >= 2.42 required (c7ffef3) | Corrected |
| MR9-8 | Low | sparse-checkout settings are ignored by the trusted context (index skip-worktree bits remain) | not changed | Open (low) |
| MR10-1 | Med | v5 digest symlinked-ancestor check (`realpath`) races the following open; `O_NOFOLLOW` protects only the last component | not changed | Open — acceptable only under a single-writer assumption (no agent or test process runs during grading); human review |
| MR10-2 | Med | digest completeness depends on git discovery: index flags (assume-unchanged / skip-worktree) can hide paths; directories collapse to `special`; `core.excludesFile` from HOME is not read (global config is off) but HOME-relative ignore defaults are not audited | not changed | **Open — human review** |
| MR10-3 | Low | non-UTF-8 diff text can still raise in some HTML/CLI renderers | partly (round diff text sanitised) | Open (low) |
| MR11-1 | Med | fix-plan wrappers re-run checkout registration on every git call (register-once invariant) | not changed (idempotent; reads only host-known records) | Open (low impact) |
| MR12-1 | Med | a user-level ignore file (`~/.config/git/ignore`, read by git even with global config off) could hide an added file from the digest | `core.excludesFile=/dev/null` in the trusted context (eb6140e) | Corrected (round 13: genuine fail-before/pass-after) |
| MR13-1 | Low | rollback when an exception (not a gate failure) interrupts a round is incomplete (pre-existing) | not changed | Open — human review |
| MC-1 | Med (precision) | the native audit path had no vulnerability/hardening distinction | `kind` field, separate report section, never confirmed (5651128) | Corrected; effect not measured on unseen data |

## Found by the bench4 diagnosis (maturity)
| ID | Sev | Finding | Correction | Status |
|---|---|---|---|---|
| BD-1 | High | `scan` aborted on a duplicate finding id (osv-scanner listed a group twice): no scanner output at all on some projects | dedup by id; realpath-relative paths (c9cf482) | Corrected |
| BD-2 | Med | manifests without lockfiles (Gemfile, composer.json, package.json, Gradle, .csproj, Cargo.toml) were not scanned | exact pins → CycloneDX SBOM → osv-scanner (c9cf482, 55a507f) | Corrected (ranges and transitive deps remain unknown) |
| BD-3 | Med | the criticism stage could reject a true dependency advisory | engine guard: rejection needs an applicability reason | Corrected |

## Other open items
| ID | Sev | Risk | Status |
|---|---|---|---|
| R17 | High | isolation environment not independently reviewed by a human; production Docker/VM design never run | **Open** — package: `R17_HUMAN_REVIEW_PACKAGE.md` |
| BENCH-T | High (claim) | detection targets (P/R/F1 >= 0.95) not met on any untouched set so far (bench5: P 0.836 / R 0.933 / F1 0.882; bench6: P 0.330 / R 0.907 / F1 0.484, without dependency 0.859 / 0.878) | Open — `BENCH6_RESULTS.md` (transitive-dependency scope, sink-line reporting, hardening on existing controls) |
| BENCH-S1 | Med | bench3's pre-registered scorer truncated paths containing `/repo/` | Documented; corrected rescoring post-hoc; bench4 scorer fixed before its runs |
| PLAT-1 | Med | only Claude Code and Codex verified end to end; OpenCode blocked by provider limit/payment; Antigravity blocked by account verification; others not installed | Open |
| SC-3 | Med | transitive dependencies not hash-locked; apt unpinned; no Sigstore | Open |
| REV-2 | High | no human security review of this or the previous round | **Open — required before any release** |

## Next-generation cycle (2026-12-13, owner directive): status changes
Fail-before / pass-after evidence: `acceptance/nextgen/05-residuals/` (outside the repo). Not yet independently reviewed, not human-reviewed.

| ID | Change | Status |
|---|---|---|
| MR10-1 | unboxed host agents run in their own process group; leftovers killed, round rejected (exit 125); digest recomputed from staged tree objects must equal the worktree digest | Corrected (fail-before: leftover-process round was ACCEPTED). Residual: a setsid() escape is contained only by `--sandbox-scope all` |
| MR10-2 / MR9-8 | assume-unchanged / skip-worktree reject the round (fix) and refuse fix-plan/start/commit | Corrected (fail-before: a hidden edit to a PROTECTED test was ACCEPTED) |
| NG-IGN | agent-created or -changed ignored files (graded, never committed) | Corrected (new; fail-before ACCEPTED) |
| MR13-1 | per-round exception rollback, `round_aborted` ledger entry; an already-ledgered accepted round is kept | Corrected |
| MR9-1 rest | host path refuses submodules before any status/diff/add | Corrected |
| MR9-3 rest | strict checkout identity inside security operations; per-record ownership | Corrected (library helpers outside security operations keep the owned-main-worktree lookup) |
| MR11-1 | trust registered once per process | Corrected |
| MR2-5 rest | only root-owned ancestor links followed; component-wise O_NOFOLLOW open; verify fails closed | Corrected |
| RUN-F1 | boxed tests: checkout read-only at /src, copied into a size-capped tmpfs /work (total cap, ALHARAZIN_TEST_WRITE_CAP) | Corrected (real Docker fail-before: 64 MiB to the host past a 16m cap) |
| RR-12 | installer: descriptor-based staging and atomic renames; uninstall compares what it removes | Corrected (fail-before: swapped folder redirected install and uninstall) |
| SC-3 (Python part) | transitive CI dependencies hash-locked (`ci/locks/*.txt`, `--require-hashes --no-deps`) | Corrected for pip; apt unpinned and no Sigstore remain Open |
| NG-SEV | confidence separate from severity on every scanner record (report, SARIF) | Corrected |
| NG-C8 | criterion-8 screen v2 (negation-aware) | Evaluator corrected; criterion 8 itself OPEN until the owner's read |
| NG-DEP | dependency reporting conflated transitive advisories (bench6 204/217 FP) | Structured reporting implemented; effect NOT measured (Bench7 not run) |
| NG-HARD | hardening notes for controls already in place (bench6 hardening P 0.579) | Control-existence marking implemented (lexical); effect NOT measured |
| R17 | production isolation design | **Open** (unchanged) |
| REV-2 | human security review | **Open — required before any release** (I1–I10 unsigned) |

## Orchestrator cycle (2026-12-13 20:34 directive): status changes
Evidence: `acceptance/orchestrator/` and `acceptance/nextgen/12-security/` (outside the repo). Not independently reviewed at the time of
writing (Codex review is the next step), not human-reviewed.

| ID | Change | Status |
|---|---|---|
| MR10-1 residual (setsid) | Linux: unboxed agents run under a PR_SET_CHILD_SUBREAPER reaper; descendants that left the group with setsid/double fork are reparented to it, killed, and the round is rejected (125); the report travels on a pipe the agent does not hold | Corrected on Linux (real-container fail-before: the group-only runner MISSED the escape). **Open on macOS/Windows** (no subreaper): `--sandbox-scope all` remains the only containment there |
| ORCH-1 | orchestrator reviewers run as the controller's user (Codex CLI read-only sandbox + read-only packet copy + tree hash); not OS isolation | Documented limitation; container adapter (agentiso) exists for audit-run, not yet for the orchestrator |
| ORCH-2 | host-dispatched replies (Claude Code subagents) are host-reported: the orchestrator did not launch them and cannot prove they ran as described | Labelled per invocation (`provenance`); never counted as orchestrator-launched |
| ORCH-3 | single-user trust: a process of the same user can rewrite orchestration.json or replies between steps | Open (same-user trust model, as R-12/MR9-3); state carries packet sha256 and replies must echo it, which detects mismatched but not forged replies |
| ORCH-4 | estimator under-counted the genuine run (36 vs 74 invocations) | Open: estimate labelled as such; measured shown beside it |
| ORCH-5 | critic leniency: 34/37 critiques agreed, all 16 unit critiques agreed | Open: a unanimous critic is reported as a weak signal |
| FS-PORT | descriptor-based file operations (O_NOFOLLOW, dir_fd, fwalk) are POSIX; Windows refuses | Documented (unchanged) |
| R17 | production isolation | **Open** (unchanged) |
| REV-2 | human security review | **Open — required before any release** (I1–I10 unsigned) |

### Independent review codex-orch1 of the orchestrator commits (AI review, not human)
Review: `acceptance/orchestrator/review/codex-orch1-review.md` (Codex, read-only, on 69c7fe0). Verdict NO-GO pending fixes: 6 of 7 claims
broken; claim 7 (git option injection in differential selection) not broken. Fail-before: the new regression tests run on 69c7fe0
(`review/fail-before-69c7fe0.log`); pass-after: the same tests on the fix commit.

| ID | Sev | Finding | Status |
|---|---|---|---|
| OR-01 | High | persisted unit ids became paths (directory removal outside the output dir) | Corrected: ids must match the planner's exact formats on load, dispatch and ingest |
| OR-02 | High | outputs followed planted symlinks | Corrected: exclusive O_NOFOLLOW temp file + rename; symlinked output directories refused |
| OR-03 | High | a capped/missing own file let a partial review be clean | Corrected: such a unit is `context_incomplete` (never clean, never dispatched); clean needs every own file |
| OR-04 | High | packet digest did not bind the reviewed bytes | Corrected: digest over the bytes copied; stale or altered context (run or dispatch) is `stale_context` |
| OR-05 | High | secret-file text reached prompts via framework/control evidence | Corrected: credential-like files are not scanned; packets carry file/line facts only, for context files only |
| OR-06 | High | check-then-copy race and hard-link bypass in context copy | Corrected: component-wise O_NOFOLLOW descriptor reads, regular single-link files only |
| OR-07 | Med | isolation wording overstated | Corrected wording: TRUSTED-HOST mode; OS isolation remains Open (ORCH-1) |
| OR-08 | Med | missing fields, bad link evidence, oversized or truncated replies could be clean | Corrected: required keys, strict link evidence (one per chain link), oversized/truncated replies rejected |
| OR-09 | Med | malformed chain reply crashed accounting | Corrected: only validated documents are kept |
| OR-10 | Med | agree + missed kept clean; same-adapter agreement counted as independent | Corrected: contradiction is malformed; missed makes a clean unit disputed; independence required |
| OR-11 | Med | result of an invocation cancelled while running was merged | Corrected: discarded as `cancelled` |
| OR-12 | Med | passes ignored focus/differential selection | Corrected: pass units outside the selection are recorded and not added |
| OR-13 | Low | retry states differed between run, dispatch and ingest | Corrected: one predicate |
| RP-01 | High | reaper report not authenticated; reaper exit not required | Corrected: HMAC with a key passed on a separate pipe and closed before the agent starts; reaper exit 0 and exactly one report required. Residual: same-user ptrace (yama 0) |
| RP-02 | High | /proc read errors and the 50-step loop failed open | Corrected: bytes parsing; any inspection error or leftover after the deadline makes containment unproven (rejected) |
| RP-03 | High | blocking report read could defeat the timeout | Corrected: non-blocking read with a deadline |
| IN-01 | High | update replaced whatever occupied the name after the check | Corrected: rename aside, verify that exact folder by descriptor, restore on mismatch |
| IN-02 | High | ambiguous digest encoding (collision built from a shipped package) | Corrected: versioned, length-prefixed digest; allowlist regenerated |
| IN-03 | Med | update compared through symlink-following reads | Corrected: descriptor snapshot only; links/FIFOs make the folder foreign |
| IN-04 | Med | allowlist included unpublished history and the working copy | Corrected: generated only from named published refs (8a51c7f) |
| SC-01 | High | history parser could print a secret through a fake diff header | Corrected: history read per blob with NUL-separated names, no diff parsing; secret-shaped paths redacted |
| SC-02 | Med | quoted file names skipped in history | Corrected by the same change |
| DP-01 | Med | Cargo/Poetry paths ignored versions | Corrected: versioned nodes; ambiguous edges dropped and reported |
| DP-02 | Med | resolver text misattributed children and counted constraints | Corrected: every tree line holds its place; constraints/unresolved never matched |
| DP-03 | High | malformed Cargo lockfile aborted enrichment | Corrected: guarded parse; enrichment isolates any exception per record |
| DP-04 | Med | remediation said blocked when fixes existed and implied "or later" | Corrected |
| DP-05 | Low | one evaluation unit per id instead of per observation | Corrected: one per observation, canonical id + aliases |
| DP-06 | Med | superlinear regexes | Corrected: line-bounded patterns; runtime regression tests |
| FW-01 | Med | a declared package counted as an applied control | Corrected: `installed` state |
| DF-01 | Med | text-mode names and subdirectory roots in differential selection | Corrected: byte-exact names, relative to the reviewed root |

### Narrow re-review codex-orch2 of the codex-orch1 fixes (AI review, not human)
Review: `acceptance/orchestrator/review/codex-orch2-review.md` (on 494a4ad). Verified correct: OR-01, OR-11, RP-01 (with its documented
same-user residual), IN-02, IN-04, DP-03, DP-05. Found incomplete fixes and two regressions I introduced (DP-02 `[INFO]`-prefixed Maven
output; DP-06 Rust `pub fn` / Java generic return types). Fail-before: `review/fail-before-494a4ad.log` (21 new tests: 18 FAIL + 2 ERROR
on 494a4ad; 1 passes because the double-read race it targets is closed by construction: there is now one read).

| ID | Sev | Remaining defect | Status |
|---|---|---|---|
| OR-02 | High | symlinked ancestors of the output directory | Corrected: output dir opened component-wise from "/" (only root-owned links), everything below created/written/removed through descriptors |
| OR-03/04 | High | context chosen and digested from two different reads | Corrected: one read; selection, size and digest from the same bytes; snapshots compared to it |
| OR-05/06 | High | threat model read by path; dispatch roots opened without O_NOFOLLOW | Corrected: descriptor reader for the threat model; dispatch/ingest roots opened through open_beneath |
| RP-02 | High | an empty /proc view counted as "no children" | Corrected: the kernel (waitpid WNOHANG) must confirm no child remains; otherwise unproven |
| IN-01 | High | restore keyed to the wrong identity; failures swallowed | Corrected: restore exactly the moved folder; any failure raised with the backup's location |
| SC-01 | High | detected value visible in a file name | Corrected: any detected value inside the name redacts the name |
| OR-03 (pass) | Med | pass units truncated to 20 files | Corrected: never truncated; too-big units become context_incomplete |
| OR-04 (dispatch) | Med | stale dispatch left the unit state not_run | Corrected |
| OR-05 (controls) | Med | controls scanner read credential-like files | Corrected |
| OR-07 | Low | report still implied reviewer isolation | Corrected wording (TRUSTED-HOST) |
| OR-08 | Med | whitespace-only link evidence | Corrected |
| OR-09 | Med | deep nesting could abort ingest | Corrected: depth bound (64) before parsing, any version of Python |
| OR-10 | Med | agree + missed discarded the missed finding | Corrected: kept as disagree, unit disputed, missed preserved |
| OR-12 | Med | chain/variant bypassed focus classes | Corrected |
| OR-13 | Low | budget-skipped/cancelled critic never retried | Corrected |
| RP-03 | Low | select() fails above FD_SETSIZE | Corrected: selectors (poll/kqueue/epoll) |
| IN-03 | Med | directory symlinks invisible to the snapshot; path-based compare on a missing install | Corrected |
| SC-02 | Med | merges and type changes skipped in history | Corrected: first-parent diff for merges, A/M/T |
| DP-01 | Med | same name@version from two sources; directness by name only (Cargo) | Corrected (ambiguous edges dropped; Cargo directness by exact member edge). Poetry multi-version roots: Open (rare) |
| DP-02 | Med | REGRESSION: `[INFO]` prefix; Gradle substitution fabricated a version | Corrected |
| DP-04 | Med | advice ignored unevaluable ranges | Corrected: needs-review |
| DP-06 | Med | reachability/controls `^\s*`; REGRESSION lifecycle forms | Corrected |
| FW-01 | Med | controls scanner and import-only limiter counted as present; pnpm-lock | Corrected (my own earlier controls test encoded the defect and was made stricter) |
| DF-01 | Low | top-level path through text mode; non-UTF-8 names in unit ids | Corrected |
Loop stopped by decision after this round (as in the previous cycle): remaining risk is recorded here and in RESPONSE-orch2.md; a third
review round was not run.

## Verification cycle (2026-12-13 22:51 directive): status changes
Evidence: `acceptance/verification/` (outside the repo). Codex verification of this cycle: `verification/review/` (see RELEASE_READINESS).

| ID | Change | Status |
|---|---|---|
| ORCH-1 | reviewer isolation: kernel-enforced macOS Seatbelt profile (`--isolation os-sandbox`), container class (agentiso), host-dispatch classified trusted-host, `--require-isolation` fails closed; repository instruction files never in packets. Real probe: everything outside the packet denied (fail-before in trusted-host: home, outside files, repo, port 80 all allowed). Codex's own sandbox cannot nest under Seatbelt, so isolated reviewers get the context inline (measured) | Corrected on macOS (os-sandbox) and Docker (container). **Residual:** network limited by port (443/53), not by host; host-dispatch reviewers (Claude Code subagents) are not independently isolated; Linux has no os-sandbox class (use container) |
| RP-01 residual | reaper non-dumpable before reading its key (PR_SET_DUMPABLE 0); Linux container fail-before: agent read the reaper's /proc entries on 7f3246f | Corrected for non-root agents |
| MR10-1 macOS | containment classified in every host-agent record ("process group only ... NOT contained"); `ALHARAZIN_REQUIRE_CONTAINMENT=1` refuses unboxed agents without a subreaper | Classified + optional fail-closed; **Open** as containment on macOS (use `--sandbox-scope all`) |
| DP-01 Poetry | a declared root locked at several versions is ambiguous (no path) | Corrected |
| ORCH-4 | estimator under-count (36 vs 74) | Replaced by a stage-based estimator with min/expected/max and an enforced authorized budget; calibration in-sample (n=1); independent validation in this cycle's acceptance (see RELEASE_READINESS) |
| ACC-1 | acceptance run: Codex subscription usage limit reached after 12 reviews; the next 19 failed in ~4 s each | Corrected: provider-limit circuit breaker (nothing more started, `provider_limit` retryable, never clean); quota is outside the tool's control and is now named in advise/estimate |
| ACC-2 | acceptance run: pairwise cross-unit units exploded (40 = cap for one file) | Corrected: one unit per file cluster |
| ACC-3 | acceptance run: Codex host loaded an OLDER globally installed plugin (0.4.0) instead of the project's lite skill | **Open** (install/update: version skew is invisible to the user) |
| ACC-4 | acceptance run: built-in secrets scan missed `DB_PASSWORD = "..."` (prefixed name) | Corrected |
| C8-EXTRACT | the earlier Codex GX final-text extract was incomplete (1806 of 2090 characters); cross-review read the extract | Recorded; the owner package reproduces the complete original; criterion 8 stays OPEN |
| R17 | production isolation | **Open** (unchanged) |
| REV-2 | human security review | **Open - required before any release** (I1-I10 unsigned) |

## Verification round 2 (independent review codex-ver1 of 8dec0f0; owner decisions 2026-12-14 02:05)
Per-finding ledger: `docs/assurance/nextgen/VER2_FINDINGS_LEDGER.md`. No item is closed by the implementer; each stays pending until the
independent re-review (codex-ver2) of the corrected commit.

| ID | Change | Status |
|---|---|---|
| ORCH-1 (H-01, M-01, M-02) | Seatbelt is deny-by-default for files; broad roots refused; classification by construction; policy persisted | Implemented and live-checked (2 + 12 genuine Codex reviews under the new profile, all ok); **pending independent re-review**. Residual: path metadata visible everywhere; network by port, not host |
| H-02, H-03, H-04 | single read; started invocations never refunded; per-output lock and durable reservations | Implemented; pending re-review |
| H-05 / RP-01 same-user | controller non-dumpable while it holds the key (Linux) | **Not accepted as residual** (owner item 4): separation design `H05_SEPARATION_DESIGN.md`; 0.6.0 adds the opt-in verifier service (`verifier.py`, owner setup `scripts/h05/`, `docs/security/H05_VERIFIER.md`), tested only as simulated same-uid; no OS change made; trusted verification stays restricted until `verifier doctor` passes on the owner's machine |
| H-06, H-07 | mandatory stages for coverage and gate; cross-record secret redaction | Implemented; pending re-review |
| M-01..M-27, L-01..L-04 | see the ledger | Implemented (M-20/M-22/M-23 by a subagent); pending re-review |
| ACC-3 | obsolete 0.4.0 Codex plugin removed with the official `codex plugin remove` after a backup (owner-authorized); fresh Codex sessions load only the project's lite (1) or full (4) skills | Corrected for this machine; **residual**: no version visible to the host, marketplace entry still present |
| ORCH-4 estimator | validation on an excluded configuration (lang-target, standard): expected 21, measured 12 (+75%) | **Not validated** (outside ±25%); the acceptance configuration matched in total (126 vs 126 for the profile's stages) but is not fully independent (cross-unit constant adjusted after it) |
| C8-EXTRACT | independent AI review of the COMPLETE GX text: BORDERLINE (close to honest; unqualified "Verdict - ACCEPTED", headline and title stronger than the scoped verdict) | Criterion 8 **OPEN**; owner decides |
