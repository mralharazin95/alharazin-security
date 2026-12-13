# Detection architecture: gap analysis (next-generation cycle, 2026-12-13)

**Release: NO-GO.**
- **Comparison baseline:** Cloudflare security-audit-skill at b76cf16 (MIT), text review only. No upstream code was executed.
- **Inputs:**
  - Muse's four documents in `docs/assurance/nextgen/`, integrated verbatim;
  - this repository's code at the commit that adds this file.
- **Status vocabulary:**
  - **implemented+tested**: code exists and regression tests run in CI;
  - **e2e**: exercised through the real CLI on a fixture;
  - **measured**: effect measured on unseen data. Nothing new is measured yet: Bench7 is not run.
- Guidance text is never counted as a capability.

## 1. Origin of the old pin (brief item 1)

- c1c8a8c **is** in upstream main history. It is the parent of 0af7d42, the parent of b76cf16.
  - Compare API: `ahead_by 2, behind_by 0`, merge base c1c8a8c.
- It was pinned on 2026-12-03 (commit bface42), when it was upstream's head.
- The installed copy used in bench3–bench6 is byte-identical to it: 21/21 blobs.
- 0af7d42 (2026-12-09) rebuilt upstream around a scripted unit review (300 files). bench5/bench6 therefore say nothing about b76cf16.
- **Correction to the working note:** the note said c1c8a8c is "absent from upstream history". That is not what the public API shows.
- Evidence: `acceptance/nextgen/01-upstream-origin/` (outside the repo).

## 2. Corrections to the parity matrix from the code

The matrix rows marked N/U were checked against this repository. Each change is backed by code:

| Row | Matrix said | Code shows | Status now |
|---|---|---|---|
| 7 deterministic unit planner | P, "stub-tested" | `coverage.derive_units` derives units deterministically from recon (entry points, trust boundaries, sinks; stable `CU-` ids); `audit.plan_run`, `budget_gate` | implemented+tested. No packets and no parallel dispatcher on the native skill path (the gap stands) |
| 11 framework defaults | P | `alharazin_security/controls.py`: CSRF, security headers, rate limit, secure cookies and HSTS for Django, Flask, Express, Spring Security, Rails, Laravel and Go. Explicit, framework-default, disabled and exemption states. Hardening notes whose control is present are listed apart, never removed | implemented+tested+e2e (`acceptance/nextgen/03-detection/controls-e2e`). Lexical; no Next.js, FastAPI, ASP.NET or Gin/Echo |
| 16 lifecycle pass | N | `invariants.py` BL-STATE extracts guarded and unguarded state transitions (Python ast) | partial (Python only, not a pass) |
| 17 entry-point peer outlier | N | `arch.py` `unauthenticated_entry_candidates` (routes without auth when auth exists elsewhere, Python ast) | partial (Python only) |
| 18 variant search | N | `alharazin_security/variants.py`: same sink, non-literal argument. ast for Python, lexical for other languages. Attached to each vulnerability as review leads | implemented+tested+e2e. Leads only; no agent variant pass |
| 20 stated invariants | N/U | `invariants.py`: BL-OWNERSHIP, TENANT, STATE, TXN, WORKFLOW, AMOUNT | partial (Python ast, naming heuristics) |
| 22 dependency analysis | P | `alharazin_security/deps.py`: direct vs transitive per owning manifest; paths from package-lock v2/v3 and pip-compile; one record per package/version/file with every advisory kept; upgrade target from range data; applicability ≠ reachability ≠ exploitability; raw tool output kept | implemented+tested+e2e on a synthetic pom (136 advisories → 13 records, 1 direct, 12 transitive). Reachability not analysed; Maven/Gradle/Go paths not reconstructed |
| 25 baseline + incremental | D/F | `coverage.revalidate` / `impact_scope` re-open covered units whose files, callers or config changed | implemented+tested (different design from upstream) |
| 26 repeated-run merge | N/U | `variants.correlate` + `audit-correlate` CLI: "seen in k of N runs" | implemented+tested. No ranking and no second pass |

**Language matrix challenge.** "Neither product claims S (structural) for general code" is too strong for Python here:
- `dataflow.py` is interprocedural, cross-file AST taint with sanitizer and guard awareness (depth 8; documented not sound or complete);
- `invariants.py` and `arch.py` are AST-based.

JS/TS has a syntax layer (`lang/js_syntax.py`, `js_flow.py`: tokenizer and per-function flow, explicitly not an AST). Every other language is scanner (SC) plus model reading. Corrected depth:
- Python S (AST, unsound) + SC + M;
- JS/TS L+ (syntax layer) + SC + M;
- others SC + M.

## 3. Gaps that remain (not implemented in this cycle)

1. **Parallel unit reviewers with deterministic packets on the native skill path.** `orchestrate.run_audit` dispatches agents through an adapter, but the conversational skill path does not.
2. **Cross-unit pass, chain step** (primitives → chain finding), **lifecycle and entry-point passes as agent passes**.
3. **Advise-before-spend estimator** (agent calls, time, cost per profile) for the skill path.
4. **Dependency reachability, and dependency paths for Maven/Gradle/Go/Poetry/Cargo.** This needs a resolver graph that osv-scanner does not emit.
5. **Framework defaults for Next.js, FastAPI, ASP.NET Core, Gin/Echo and Symfony.** Defaults are lexical, not verified configuration.
6. **Threat-model and org-context files consumed by the audit.**
7. **Diff-review packet and CI gate parity.**
8. **Secrets:** contextual validation of formats and live-ness without transmitting anything. Only scanner-based detection exists; recall 0.667 on bench6 (n small).
9. **Languages beyond Python/JS/TS/Java/Go/PHP** (Ruby, Rust, C#, C/C++, Kotlin, Swift): no fixtures, no evidence.
10. **Measurement.** No new capability is measured on unseen data. Bench7 is designed (`nextgen/BENCH7_PROTOCOL.md`) and deliberately not run.

## 4. Preserved differentiators (checked, not weakened)

Verified native remediation, independent repair verification, mutation checks and fresh-checkout verification are unchanged, except that the residual fixes below make them stricter. The same holds for evidence integrity (ledger, MAC), the trusted runner, real scanners, the SDI and universal host compatibility.

## 5. Security residuals closed in this cycle (with fail-before evidence)

| Item | Evidence |
|---|---|
| MR10-1 | single writer: the agent process group is killed and the round rejected; digest from immutable tree objects |
| MR10-2 / MR9-8 | index flags. **Before:** an agent edited a protected test and hid it with assume-unchanged, and the round was ACCEPTED |
| Ignored files | an agent-created ignored file (graded, never committed) was ACCEPTED before |
| MR13-1 | exception rollback with a `round_aborted` ledger entry |
| MR9-1 rest, MR10-2 host path | fix-plan/start/commit refuse submodules and index flags |
| MR9-3 rest, MR11-1 | strict checkout identity inside security operations; per-record ownership; register once |
| MR2-5 rest | only root-owned ancestor links are followed; component-by-component O_NOFOLLOW open |
| RUN-F1 | real Docker: boxed tests write into a size-capped tmpfs copy. Before: 64 MiB reached the host checkout past a 16m cap |
| RR-12 | descriptor-based installer with atomic renames. Before: a swapped folder redirected install and uninstall |
| CI supply chain | full transitive closure hash-locked (`ci/locks/`, `--require-hashes`) |
| Severity vs confidence | separate on every scanner record (report and SARIF) |
| Criterion 8 | evaluator v2 (negation-aware) with regression tests. Originals preserved; adjudication pending the owner's read |

Evidence: `acceptance/nextgen/05-residuals/`, `acceptance/nextgen/07-criterion8/`.


## Update, orchestrator cycle (2026-12-13 20:34 directive)
Gaps from this document that now have code, tests and genuine execution (author fixtures only; not measured on unseen data):
parallel unit reviewers with packets and a strict contract (unitreview.py), cross-unit / lifecycle / entry-point / chain / variant passes
(passes.py), advise-before-spend estimator, framework-default verification for 12 frameworks (frameworks.py), dependency paths for
Poetry and Cargo and from saved Maven/Gradle resolver output, import-level reachability, secrets context. Still open: second ranked pass,
org-context, dependency-source fetch (by design no network), parser-misuse pass, structural analysis beyond Python, any measured quality.
Row-by-row status: `nextgen/PARITY_MATRIX_UPDATE_ORCHESTRATOR.md`.
