# Parity matrix update: orchestrator cycle (2026-12-13, Claude Code)

This updates all 48 rows of `COMPLETE_CAPABILITY_PARITY_MATRIX.md` (Muse's document, kept unchanged) from the code and from genuine
execution evidence. Cloudflare reference is cloudflare/security-audit-skill @ b76cf16 (text review only; no upstream code executed).
Evidence paths `acceptance/...` are under the local evidence tree `~/sdi-drift-src-r6/acceptance/` (outside the repository).

Status vocabulary (brief item 12):
- **FV** fully implemented and verified: code, tests, genuine execution AND an independent review (Codex review rounds, earlier cycles)
- **IN** implemented, not independently verified: code, tests and (where stated) genuine execution, but no independent review or benchmark yet
- **P** partial · **G** guidance only · **M** missing · **U** unknown
Instructions are not functionality: a SKILL.md sentence never raises a status. No row claims detection quality: no category meets the
0.95 thresholds (release NO-GO); the orchestrator runs below are on author-planted fixtures, not ground truth.

| # | Capability | Cloudflare b76cf16 | Alharazin implementation (actual) | Status | Tests | Genuine execution evidence | Limitations |
|---|---|---|---|---|---|---|---|
| 1 | Conversational entry EN | SKILL.md trigger | skills/alharazin-security/SKILL.md routing | FV | test_round6_skill_first, test_skills_compat | earlier rounds (routing tested) | host-dependent triggering |
| 2 | Conversational entry AR | not stated | same skill, Arabic triggers | FV | as 1 | earlier: Arabic routing 5/5, report 3/3 | |
| 3 | Guidance mode, no files | SKILL.md choose a workflow | workflows skill routes; `install.py --profile lite` installs the entry skill only | P | test_nextgen_install_simple | none new | guidance mode is skill text |
| 4 | Threat-model file draft + use | THREAT-MODEL.md | `unitreview.threat_model`: THREAT_MODEL.md / threat-model.md / docs/ / .alharazin/ consumed into every packet (sha256 + excerpt) | IN (consume) / M (draft) | test_nextgen_orchestrator Planning.test_focus_and_threat_model | run1: "not provided" recorded (fixture has none) | no drafting of a threat model |
| 5 | Org-context file | ORG-CONTEXT-TEMPLATE.md | none (grep: no org-context code) | M | - | - | |
| 6 | Advise before spend | advise.cjs | `unitreview.estimate` + `orchestrate estimate`: units, invocations, wall time, tokens, optional cost from user prices; estimate and measured reported separately | IN | Planning.test_estimate_is_labelled_and_separate_from_measured | run1: estimated <=36 invocations, measured 74: the estimator UNDER-COUNTED critics of pass units | pass units guessed (25%); no questions-to-user step |
| 7 | Deterministic unit planner + packets | plan-units.cjs | `unitreview.plan` / `make_packet`: derive_units + analysis leads (or file units), per-unit packet with only context files, frameworks, controls, framework defaults, threat model, trust boundaries, question, contract, sha256 | IN | Planning (4 tests), determinism test | run1 (16 unit packets), lang1 (6 file units) | context = impact_scope (Python imports) or same file; capped 60 files / 1.5 MB, cap recorded |
| 8 | Parallel read-only unit reviewers | UNIT-REVIEW.md, run-agents.cjs | `unitreview.execute`: bounded ThreadPool (<=8), budget slots, timeout, cancel, failure isolation; Codex preset `codex exec -s read-only`; host-dispatch/ingest for Claude Code subagents | IN | Execution (5 tests, real child processes incl. overlap timing) | run1: 37 Codex invocations at parallel 4 (wall 151 s vs 500 invocation-s for 16); 37 Claude subagent critiques | standalone `claude` CLI not logged in here: Claude runs only as host subagents; same-user host processes (no OS isolation beyond the CLIs' own sandbox + read-only copy + tree hash) |
| 9 | Two-pass reviewer (present code / absent control) | instructions.md, candidate-rules.md | reviewer + independent critic (different model where available), critic can add missed and dispute | IN | Criticism test | run1: 3 of 37 critiques disagreed (2 missed added, 1 disputed) | unanimous critics are a weak signal |
| 10 | Per-unit attack-class selection | attack-classes.cjs | unit attack_class from sinks/auth; question per pass; no per-class companion text in packets yet | P | - | - | catalog guidance is in orchestrate.class_guidance, not yet in packets |
| 11 | Framework-defaults injection | FRAMEWORK-DEFAULTS.md (19), framework-defaults.cjs | `frameworks.scan`: 12 frameworks x csrf/headers/hsts/rate-limit, states inherited/present/overridden/disabled/ineffective/no-default; matrix in every packet | IN | test_nextgen_frameworks (17: positive+negative per framework) | run1 inventory: flask detected, all no-default | lexical; defaults as documented for current majors; not route-level |
| 12 | Merge + contract validation, missing != clean | merge-units.cjs | `validate_result`/`validate_critic`; states failed/timeout/malformed/budget_skipped/cancelled/not_run never clean; clean needs own files in reviewed_paths | IN | Validation (3), Execution, HostDispatch | run1: 37/37 valid | |
| 13 | Second check, unclear verdict | verify.md | orchestrate validators + evidence gate (earlier) | FV | earlier suites | bench6: 0 unsupported confirmed | |
| 14 | Primitives vs exploitable vs hardening | merge-units.cjs | kind vulnerability/hardening; chain links; no "primitive" state | P | - | - | |
| 15 | Cross-unit pass | cross-unit.cjs/.md | `passes.cross_unit` (overlapping context, different class/boundary, one with a candidate) | IN (not run genuinely) | unit-level via build_passes | not in run1 (standard profile has no cross-unit) | comprehensive profile only |
| 16 | Lifecycle pass | lifecycle-inventory/flow.md | `passes.lifecycle` (create/modify/expire/revoke/delete/use/read per resource; AST names for Python, lexical names otherwise) | IN | Passes.test_entry_inconsistency_and_lifecycle_on_fixture | run1: 2 units, both found the reset-token weakness; critic added 2 missed | name heuristics |
| 17 | Entry-point peer-outlier pass | entry-inventory/group.md | `passes.entry_inconsistency` (routes per resource with different authentication; Python AST routes) | IN | Passes tests (positive + negative) | run1: found DELETE without auth | Python decorators only |
| 18 | Variant search | variant.md | `passes.variant` (variants.variant_leads per correlated group) | IN | test_variant_is_one_unit_per_weakness_not_per_report | run1: found admin.py variant once (and missed it once); critic disputed it | per-report units in run1 (fixed after) |
| 19 | History lens | cross-unit.cjs --history | `plan --base/--head` differential selection through trusted git; `orchestrate drift`; `secrets --history` | IN | Differential, Drift tests; secrets history test | none genuine | match by file/CWE/line window |
| 20 | Stated invariants | UNIT-REVIEW.md | `invariants.load_spec` (.sdi-invariants.json: must_check_before_call, tenant_column) | IN | test_invariants | none new | two kinds only |
| 21 | Chain step | chain.md | `passes.chains` over correlated groups, link_evidence per link, status speculative / supported-links, never confirmed; capped with recorded cut | IN | chain tests (3) | run1: 12 chains reviewed, all broken at link 2 (independent weaknesses) | 6 of 18 proposed pairs cut by the cap |
| 22 | Dependency OSV + reachability | scan-deps.cjs, parsers.cjs | deps: direct/transitive, npm/pip-compile/Poetry/Cargo paths, Maven/Gradle from user-saved resolver output, Go explicit not-analysed; import-level reachability (PyPI/npm); remediation feasibility; advisory_units expansion | IN | test_deps_structured, test_nextgen_dep_graphs (12) | none on real projects this cycle | reachability is import-level only; no paths for Go or without resolver output |
| 23 | Approved dependency-source fetch | --dep-sources | none (no network by design) | M | - | - | |
| 24 | Parser-library misuse pass | dep-parser.md | scanner rules only | P | - | - | |
| 25 | Baseline + incremental | baseline.json, --stale-only | SDI drift + coverage.revalidate + differential selection | FV (drift, earlier) / IN (differential) | earlier + Differential | none new | |
| 26 | Repeated-run merge + agreement | final-report.cjs --also | audit-correlate (earlier) + `unitreview.correlate` keeps every reporter | IN | Drift, correlate in account | run1: 25 reports -> 10 groups, reporters listed | approximate (line window) |
| 27 | Second unit pass, ranked | --second-pass | none | M | - | - | |
| 28 | Diff/PR review + gate + SARIF | build-packet.cjs, gate.cjs | differential selection, fix-check gates, SARIF export, CI | P | as 19 | none new | no PR packet builder |
| 29 | Coverage ledger | validate-coverage-ledger.cjs | coverage ledger + orchestrator unit states | FV (ledger) / IN (unit states) | earlier + orchestrator | run1 coverage complete 37/37 | |
| 30 | Sandboxed reproduction | OS sandbox | Docker evidence-run, RUN-F1 copy-in fixed (previous cycle) | FV | earlier | earlier | R17 open |
| 31 | Report schema + validators | report-schema.json | findings schema, CWE policy, SARIF | FV | earlier | earlier | |
| 32 | Final ranked report, gaps header | final-report.cjs | orchestrator REPORT.md: states, open units, groups, chains, estimate vs measured, limits | IN | Cli test | run1/REPORT.md | not ranked by severity yet |
| 33 | Attack-class breadth | 12 class files | standards mapping, catalog | P | earlier | - | |
| 34 | Scanner integration SARIF | none | Semgrep/CodeQL/Bandit/Trivy/Hadolint pinned | FV | earlier | earlier CI | advantage |
| 35 | Secret detection | guidance | gitleaks + `secrets` built-in formats + context (test path, placeholder, env ref, entropy, test-mode) + redaction + authorized history | IN | test_nextgen_secrets (7) | none on real repos | no provider validation by design (would transmit) |
| 36 | Infra/IaC/container/CI | guidance | scanners | P | earlier | bench6 small n | |
| 37 | AI/agent security | guidance | bench6 small n | P | earlier | | |
| 38 | Business logic | lifecycle/entry/cross-unit guidance | invariants + lifecycle + entry passes | IN | as 16, 17, 20 | run1 | heuristics |
| 39 | Native conversational remediation | none | fix-plan/fix/fix-check | FV | earlier | earlier | advantage |
| 40 | Repair verification gates | none | repair gates, trusted git | FV | earlier + previous cycle residuals | earlier | single-user trust model |
| 41 | Security Drift Index | baseline dedup | SDI | FV | earlier | earlier | advantage |
| 42 | Evidence hash-chain ledger | none | ledger + tamper detection | FV (chain) | earlier | earlier | MAC key custody unproven |
| 43 | Trusted external runner | none | runner V2, RUN-F1 fixed | FV | earlier | earlier | |
| 44 | Install simplicity | copy one folder | installer: 11 hosts, `--profile lite` (one skill, no Python needed for a conversational audit), `--update` (replaces only exact shipped versions), `--check` readiness | IN | test_nextgen_install_simple (5) + earlier installer suites | none on a fresh machine | the CLI engine still needs Python for recorded reports |
| 45 | Harness coverage | OpenCode/Claude/Codex/omp | Claude + Codex verified earlier; this cycle Codex CLI as orchestrated reviewer, Claude Code subagents as host reviewers | P | earlier | run1 | other hosts unverified |
| 46 | Shipped benchmark | bench/ 451 cases | bench2-6 internal; Bench7 protocol only (not run) | P | - | - | Bench7 not authorized |
| 47 | Cost/time estimation | measured tables | estimator + measured section | IN | as 6 | run1 shows under-count | |
| 48 | Safety: read-only reviewers, approvals | SKILL.md, DELEGATION.md | read-only workspace copy of packet context, CLI read-only sandbox, tree hash, host permissions; host-dispatch provenance labelled | FV (host permissions) / IN (orchestrator) | earlier + orchestrator | run1: workspace_modified false x37 | same-user processes |

Counts (parsed from the table): FV 14 rows (all from earlier cycles' verified work), IN 21, P 10, M 3, G 0 (rows with two statuses counted by the first). No
row moved to FV in this cycle: the new code has had no independent review yet (Codex review is the next step).
