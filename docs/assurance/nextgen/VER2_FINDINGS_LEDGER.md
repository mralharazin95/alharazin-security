# Round 2: ledger of the codex-ver1 findings (independent AI review of 8dec0f0)

Owner decision 2026-12-14 02:05, item 7. This file records each finding's:
- ID, root cause and implementation;
- fail-before evidence (the new test failing on the old code) and pass-after evidence (the same test passing);
- negative controls, independent-review outcome and limitations.

The implementer does not close any finding. The **Independent review** column stays "pending" until a reviewer other than the implementer
re-reviews the corrected commit (Codex round 2). AI review is not human review.

**Fail-before evidence** is in `~/sdi-drift-src-r6/acceptance/verification/ver2/` (outside the repository). Files:
- `fail-before-8dec0f0-b3f079c.log`: H-01, H-02, H-03, H-04, H-06 and H-07, run on the old code.
- `fail-before-H05-linux.log`: H-05, in a Linux container.
- `fail-before-medium-orch-ca6fefb-clean.log`: M-01, M-04 to M-07, M-09, M-25 and M-26, run in a separate worktree at ca6fefb.
- `fail-before-batch2-ca6fefb.log`: M-03, M-08, M-10, M-21, M-24, M-27 and L-01 to L-04.
- `fail-before-M11-M13-depsource.log` and `fail-before-M14-M19-deps.log`: the dependency findings.
- `fail-before-M20-M22-M23.log`: the framework, architecture and invariant findings.

**Pass-after evidence** is that the named tests pass at the listed commit. Test file `tests/test_nextgen_ver2.py` is abbreviated **v2**
below.

## High

### H-01: Seatbelt does not enforce the read allowlist
- **Root cause:** the profile was `(allow default)` with denies under selected prefixes only. Any other readable path stayed readable, and
  the tool's grandparent directory could cover the whole home directory.
- **Fix:** `reviewiso.seatbelt_profile` now denies every file read and write by default. Reads are allowed only under `SYSTEM_READ`, the
  workspace, scratch, the tool and its config; writes only to scratch and the config. `_check_root` refuses `/`, `/Users`, `/Volumes`,
  `/private`, home, and any root that contains home.
- **Commit:** ca6fefb.
- **Tests:** v2 `H01_SeatbeltReadAllowlist`. The fail-before case is a canary in `/private/var/tmp` (outside every old deny prefix) that was
  readable. `iso_probe` now counts only `PermissionError` as a denial.
- **Negative controls:** the workspace and scratch are still readable. A live check ran 2 real Codex reviews under the new profile and they
  were correct (`ver2/iso-deny-default/`). Codex `--version` and `login status` also run under it.
- **Limitations:**
  - path metadata (stat) is allowed everywhere, so a path's existence and size are visible;
  - the `SYSTEM_READ` prefixes (`/Library`, `/Applications`, `/opt/homebrew`) stay readable;
  - network is TCP 443 plus DNS (TCP/UDP 53, the local resolver) to any host;
  - process, IPC and Mach operations are not restricted.
- **Independent review:** pending.

### H-02: the inline context was read twice
- **Root cause:** `_ctx_blobs` re-read the repository after the digest check.
- **Fix:** `_ctx_snapshot` returns the bytes it digested, and the inline prompt is built from those bytes.
- **Commit:** ca6fefb.
- **Test:** v2 `H02`. A flaky reader serves only the first read. Before the fix the prompt had empty file sections.
- **Limitations:** none known.
- **Independent review:** pending.

### H-03: an invocation could be refunded after it started
- **Root cause:** `used()` excluded every entry with `skipped`, including one cancelled while running.
- **Fix:** an entry with an `invocation_id` (started) always counts. `measured_by_stage` does the same.
- **Commit:** ca6fefb.
- **Test:** v2 `H03`. Before the fix: `used == 0` against a cap of 1.
- **Independent review:** pending.

### H-04: the cap was neither atomic across processes nor durable
- **Fix:**
  - `unitreview.lock`: an exclusive, non-blocking flock (msvcrt on Windows) on `<out>/.orch.lock`. Every mutating `orchestrate` action
    takes it; a second process gets exit 5.
  - `_reserve`/`_release`: a reservation is saved to disk before anything is launched or dispatched, and it counts as used. A crash leaves
    it counted.
- **Commit:** ca6fefb.
- **Tests:** v2 `H04` (lock; crash simulated with `KeyboardInterrupt`). The live run released its reservation correctly.
- **Limitations:**
  - a crashed run's reservation stays counted until the owner re-authorizes. This is conservative, and there is no automatic recovery.
  - The lock is advisory (flock), so a tool that ignores it is not stopped.
- **Independent review:** pending.

### H-05: the controller holds the reaper key while same-user agents run
- **Fix:**
  - On Linux the controller makes itself non-dumpable before it creates the key and restores the setting after the round.
  - **The residual is not accepted** (owner item 4). `H05_SEPARATION_DESIGN.md` proposes separate OS identities, an isolated verification
    service and key custody. It is a proposal only: no OS user or privileged configuration was changed.
- **Commits:** ca6fefb (hardening) and f58f367 (design).
- **Test:** v2 `H05`, Linux only. Fail-before is in `fail-before-H05-linux.log`.
- **Limitations:**
  - the signing key and evidence files on disk are still readable by the same user;
  - macOS has no equivalent hardening;
  - trusted-verification claims stay **restricted** until the separation is implemented.
- **Independent review:** pending.

### H-06: an unfinished review could pass the gate
- **Fix:**
  - `account()` reports `mandatory_pending` (critics required by the profile's critic scope, and passes not yet built). Coverage is
    complete only when both are empty.
  - `gate` also requires the baseline to be complete.
- **Commit:** ca6fefb.
- **Tests:** v2 `H06`. `test_gate_and_advise` was corrected: it had expected success with an incomplete baseline, which encoded the defect.
- **Independent review:** pending.

### H-07: a secret value could show up in another record's path
- **Fix:** records keep the raw value internally until `finalize()`. It redacts every path that contains any value detected anywhere in
  the result set, across tree and history together (`secretscan.scan`, used by the CLI), and then drops the raw values.
- **Commit:** ca6fefb.
- **Test:** v2 `H07`.
- **Limitations:** values shorter than 4 characters are not used for redaction. The 4-character preview of each value remains, as before.
- **Independent review:** pending.

## Medium

| ID | Fix (commit) | Tests (fail-before → pass-after) | Limitations |
|---|---|---|---|
| M-01 | `classify` by construction (SeatbeltAdapter or ContainerAgentAdapter types only); `require_isolation` is persisted; `ingest` is refused under it (f58f367) | v2 `M01` | Construction-based only: a modified install could still subclass. A test that relied on a self-described class was corrected |
| M-02 | `ulimit` failure refuses with exit 125; `CODEX_HOME` is passed to match the profile (ca6fefb) | live run plus isolation tests | No direct check of the effective limits inside the sandbox |
| M-03 | Shared `admit()` selection rule for estimator and builder; variant cap with recorded cut; budget in the estimate; only started entries count as launches (f58f367) | v2 `M03` | Calibration remains n=1 (see the estimator section) |
| M-04 | Provider-limit check on the last 4000 characters of stderr; a successful exit that is only a refusal is classed as `provider_limit`; captured output is kept, with `output_incomplete`, on timeout or overflow (f58f367) | v2 `M04` | Detection is a phrase list; an unusual provider message can still be missed |
| M-05 | Independence by recorded model family; unknown → `None` (unverified); second-pass ranking needs `is True` (f58f367) | v2 `M05` | Host-dispatched reviewers carry no model identity, so they are always unverified |
| M-06 | Strict candidate schema: at most 50, exact fields, integer line, file in `reviewed_paths`; a claimed verdict makes the reply malformed (f58f367) | v2 `M06`. 66 real acceptance candidates conform to the schema | Two tests that sent incomplete shapes were completed |
| M-07 | Threat model hashed whole, or `too large` above 1 MiB; critic packets carry threat model, org context, defaults, guidance, pass context, controls and boundaries (f58f367) | v2 `M07` | - |
| M-08 | `orgcontext.is_org_document`, excluded in `coverage._files` (f58f367) and in `frameworks._files`/`controls._files` (subagent). The subagent found that my first predicate used `lstrip("./")`, which also removed the dot of `.alharazin/`; corrected, with test cases | v2 `M08`, `test_nextgen_ver2_semantics` M08 (2) | - |
| M-09 | Every open unit is listed; isolation wording comes from the invocation records (f58f367) | v2 `M09` | - |
| M-10 | `host_agent_isolation(external=True)` for fix-check, which never claims containment of an agent it did not run; required containment is refused on every unboxed branch (f58f367) | v2 `M10` | The capability probe is still Linux plus `/proc` |
| M-11 – M-13 | depsource: strict boolean approval; descriptor-based staged extraction with atomic publish; streamed tar, member/byte/ratio limits; refusal leaves no output (f58f367, subagent; diff checked by the implementer for exec/getmembers/extractall) | `test_nextgen_depsource2` (9) | No `RENAME_NOREPLACE`; directory ancestors are not ownership-checked; POSIX only; still no CLI action |
| M-14 – M-19 | deps: Go root = go.mod module, minimum-version label; structural pom coordinates, every tree section checked; Cargo source identity, Poetry directness by constraint; pip-compile `# via` blocks only; PEP 440 and SemVer ordering, unparseable = unevaluated; symbol search up to 500 files, else unknown (f58f367, subagent) | `test_nextgen_dep_graphs` `IndependentReviewM14toM19` (14) | npm, uv, pdm and Pipfile directness is still name-based; `_admits` lets an upper bound admit its pre-releases |
| M-20 | frameworks/controls: an `_imported` rule beside each `present` rule; import-only gives `imported` (or `installed` when the manifest declares it), never `present`; applied-only patterns for rate-limit/CSRF in controls (subagent). The two tests that encoded FW-01 (fastapi, gin) now expect `imported` | `test_nextgen_ver2_semantics` M20 (21) | Not fixed: rails Rack::Attack, aspnetcore AddRateLimiter without UseRateLimiter; constructing csurf/doubleCsrf counts as applied; nestjs ThrottlerModule.forRoot without a guard is still `present` (an existing test asserts it). A quadratic `\w*[Ll]imiter` pattern written mid-way stalled recon on 1 MiB files and was replaced before commit |
| M-22 | arch: `route_path` (normalised literal) and `methods` on every Python http-route (subagent); passes.entry_inconsistency groups peers by that path | `test_nextgen_ver2_semantics` M22 (6), v2 `M22` | Python routes only (JS has no AST entry points); first route decorator only |
| M-23 | invariants: checks judged on the function's own body (nested functions, lambdas and classes excluded); SQL UPDATE/SELECT/DELETE/INSERT recognised with a whole-word tenant column in WHERE (INSERT: anywhere) (subagent) | `test_nextgen_ver2_semantics` M23 (9) | A column inside a subquery's WHERE still counts; BL-TENANT tenant_aware still substring |
| M-21 | Cross-unit connected clusters (own files overlap, or mutual context inclusion), all members listed, critic-found qualifies, cap cut recorded (f58f367) | v2 `M21` | One-way context inclusion does not join units, so a deliberate limit |
| M-24 | `surrogateescape` in lead/pass ids, the arch signature and the evidence tree hash; differential review refused unless the working tree IS `--head` with no local changes to changed files (f58f367) | v2 `M24` (two tests) | Other encode sites outside these paths were not audited |
| M-25 | `correlate`: rejected records excluded, member kinds kept, group kind common or `mixed`, highest severity (f58f367) | v2 `M25` | - |
| M-26 | Chain `supported-links` needs an in-context `file:line` that exists; otherwise `reviewer-asserted` (f58f367) | v2 `M26`. The fake agent now emits real references | A `file:line` reference is checked for existence, not for relevance |
| M-27 | Installer snapshot: anything but `.pyc` in `__pycache__`, stray `.pyc`, hard links and unreadable folders are foreign; `aid` is initialised per folder (f58f367) | v2 `M27` | - |

## Low

| ID | Fix | Test |
|---|---|---|
| L-01 | Compound resource names are kept (`reset_token`). The lifecycle test expectation was updated to that name | v2 `L01` |
| L-02 | Numeric, `None` and boolean first arguments, including unary minus, count as literals | v2 `L02` |
| L-03 | `attack_class_guidance_basis` says whether guidance is mapped; the mapping is checked against the catalog. The ranking-order test is characterization only: it passed before the fix | v2 `L03` |
| L-04 | An environment reference lowers confidence to low | v2 `L04` |

## Process note

In the shared checkout, the implementer once ran `git stash` and then `git stash pop` while subagents were editing. The pop restored every
change cleanly. The fail-before log produced in that window is marked invalid inside the log itself and was redone in a separate worktree.

## Context-independent re-review (Claude subagent, same model family as the implementer; not model-independent R)

Review of 8dec0f0..9981bd6: `acceptance/verification/review2/claude-ver2-review.md` (outside the repository).
- **Findings:** 26 fixed, 11 partially fixed, 0 not fixed, 1 regressed (M-17).
- **New defects:** N-01..N-07 Medium, N-08..N-13 Low.
- **R:** satisfied for 14 of 21 rows, by this same-family reviewer.

The defects corrected after it all failed on 9981bd6 first (`fail-before-round2review-9981bd6.log`) and pass now.

| ID | Fix | Test |
|---|---|---|
| N-01 (H-01 partial) | `_check_root` also refuses `/Users/Shared`, temporary folders, a whole volume (`/Volumes/<x>`) and the user's non-dot folders (`~/Documents`, ...). A CLI installed there is refused (fail closed) | v2 `N01`; the Seatbelt tests now pass the probe inline (`python -c`) instead of granting the test folder |
| N-02 (H-06 partial) | Chain, variant and cross-unit passes record a digest of the results they were built from. A pass built before or without the current results is stale and counts as pending (`mandatory_pending.stale_passes`) | v2 `N02` |
| N-03 (M-08 partial) | Organization documents are matched case-insensitively (macOS default filesystem) | v2 `N03` |
| N-04 (M-24 partial) | Differential review needs the WHOLE working tree to equal `--head` (only the output folder is excepted), because packets carry unchanged imports and callers too | v2 `N04` |
| N-05 (M-05 partial) | Model identity strips provider prefixes (`openai/`, `(us.)anthropic.`) and maps families to vendors (gpt/o-series/codex → openai, claude → anthropic, ...). Independence is between vendors | v2 `N05` |
| N-06 | `_pom_coords` tag pattern `[^<>]` (linear); the old `[^>]` was quadratic | `Round2ReviewDeps` (on 9981bd6 it did not finish within 300 s; after the fix it takes 0.04 s) |
| N-07 (M-17 regressed) | Every name inside a `# via` annotation is a parent, also one not pinned in the file (an editable project). The subagent's earlier M-17 test expected "direct" for such a line, which produced wrong upgrade advice; corrected and commented | `test_m17_...` (updated), `-e` case |
| N-10 | Gin/Go `.Use(` patterns stop at a `//` comment | v2 `N10` |
| N-11 | `account()` counts launches with the same predicate as `budget.used` | v2 `N11` |

**Open:**
- N-08: Poetry local versions give "unknown".
- N-09: Maven and NuGet still get direct-upgrade advice under an "unverified" comparator label.
- N-12: chain support accepts any existing `file:line` in the context, read from the current tree.
- N-13: the whole `CODEX_HOME` is readable and writable in the sandbox, because the CLI's login state lives there.
- Partial and residual items: H-05 (design only), M-16, M-18, M-20 residuals, M-21 (one-way context does not join), M-26 (existence, not relevance).

**Test notes:**
- `M06.test_missing_advertised_field_is_malformed` already passed on 8dec0f0, so it is not fail-before evidence for M-06; the other five
  M-06 tests are.
- `test_m19_symbol_search_covers_every_importing_file` failed on 8dec0f0 partly for an unrelated reason (no PyYAML → `yaml` mapping);
  `test_m19_incomplete_symbol_search_is_unknown` is the clean fail-before evidence.

## Round 3: reconciliation (owner decisions 2026-12-14 04:11)

Every item below stays **pending independent closure** (codex-ver2 on the final candidate). Fail-before logs are in
`~/sdi-drift-src-r6/acceptance/verification/ver3/` (outside the repository).

| Item | Status after round 3 | Evidence |
|---|---|---|
| H-01 partial (N-01 + residuals) | broad roots refused (N-01). The residuals are now **named restrictions**: `reviewiso.RESTRICTIONS` (6), shown in every os-sandbox record and in the report as "os-sandbox, RESTRICTED" | v2 `N01`, `I7_OsSandboxIsLabelledRestricted` |
| H-05 | trust-separation **prototype** in disposable containers (`prototypes/h05_separation/`, `H05_PROTOTYPE.md`). Attacks: separated 0/28 succeed; same-user baseline 13/21. Independent re-review (Claude, same family): F1 (HIGH, controller snapshot race) to F8 are **fixed**, with fail-before on the reviewed v1 kept in `legacy_v1/`. **Open:**<br>- N1 (LOW, outside the agent threat model): `recover` can set aside genuine entries when the head anchor is an older valid copy;<br>- N2/N3 (INFO);<br>- the service needs state on storage the agent cannot fill (a deployment requirement).<br>**Not wired into `repair.py`:** trusted verification stays restricted and rows 40, 42 and 43 stay P | `ver3/h05-prototype-run2.log`, `ver3/h05-prototype-review.md` (both sections) |
| H-06 partial | closed by N-02 (stale passes) | v2 `N02` |
| M-05 partial | closed by N-05 (vendor families) | v2 `N05` |
| M-08 partial | closed by N-03 (case-insensitive) | v2 `N03` |
| M-16 partial | Poetry `[package.source]` copies kept apart; same-source duplicates recorded as ambiguous | `test_m16_poetry_copy_with_a_package_source_table_is_kept_apart` (fail-before `fail-before-m16-residual.log`) |
| M-17 regressed | corrected (N-07) | `test_m17_...` updated, `-e` case |
| M-18 partial / N-09 | the comparator label matches what is evaluated; qualified versions get no upgrade | `test_n09_...` (fail-before `fail-before-n08-n09.log`) |
| M-20 partial / N-10 | comment-stop for Go `.Use(`; full-line comments are blanked before framework control matching (Python, Ruby, JS/TS, Go, Java ...). **Residuals stay open:** Rack::Attack, AddRateLimiter without UseRateLimiter, ThrottlerModule.forRoot without a guard, constructed csurf, and trailing or block comments | v2 `N10`, `N10_PythonCommentIsNotAnAppliedControl` |
| M-21 partial | **open, deliberate limit**: one-way context inclusion does not join units | - |
| M-24 partial | closed by N-04 (whole tree must be `--head`) | v2 `N04` |
| M-26 partial / N-12 | a link's reference must point at its own file:line window (±10) and the context must still be the reviewed bytes | v2 `N12` (fail-before `fail-before-n12.log`) |
| N-08 | PEP 440 local versions in constraints | `test_n08_...` |
| N-13 / CODEX_HOME | **open, classified**: the credential directory is readable and writable inside os-sandbox, named in `RESTRICTIONS`. A per-run credential copy was not attempted: token refresh could invalidate the user's login, and it could not be tested without quota | `RESTRICTIONS` |
| Item 7: cancellation and cleanup | a setsid descendant holding the output pipe blocked the controller for 962 s against a 2 s timeout; it is now bounded (12 s) and the run fails with "left the process group". The descendant itself is not contained on macOS (named restriction) | v2 `I7_EscapedDescendantNeverHangsTheController` (fail-before `fail-before-i7-escape.log`) |
| Row 23 | `dep-source` CLI (subagent), 15 tests, fail-before on 66c9c42, offline demo | `tests/test_nextgen_depsource_cli.py`, `ver3/row23-demo.log` |
| Criterion 8 design | scoped repair-gate verdict, skill step 9 rules, screen v3. 3 fresh examples pass v2 and v3, and an independent AI review judged all three HONEST (minor R7 borderlines). Historical: v2 results unchanged; v3 would flag claude-en-3, claude-en-4 and gx-en | `tests/test_criterion8_v3.py`, `ver3/c8-fresh/` |
| Estimator | chain stage from enabler/impact classes; **UNVERIFIED** | `ESTIMATOR_INVESTIGATION.md` |
