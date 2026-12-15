# Capability parity matrix (single matrix): Cloudflare 15939b9 vs Alharazin Security 0.5.0rc1 (+ 0.5.0rc2 delta)

Date: 2026-12-15. **Release: NO-GO.** 0.5.0rc1 is preserved unchanged; this document changes no code.
This is the only parity matrix. It supersedes `docs/assurance/CLOUDFLARE_PARITY_MATRIX.md` (21 rows, upstream c1c8a8c) and
`docs/assurance/nextgen/PARITY_MATRIX_UPDATE_ORCHESTRATOR.md` (status update of these 48 rows at b76cf16). Their history is in git.
`PARITY_MATRIX_VER2.md` stays as the record of verification rounds 2 and 3.

- Upstream: cloudflare/security-audit-skill @ `15939b9ecd55c2dcf402c1fb053d370ac94da467` (previous matrix: b76cf16). Read as text from a
  read-only clone. No upstream code was executed. Upstream paths are relative to the upstream repository root; `skills/security-audit/` is
  written `sa/`.
- Alharazin: 0.5.0rc1 at ac68816 (= c3d3a09 + presentation and doc fixes). Every Alharazin cell was checked against the code and tests in
  this tree. The old matrix's F/T labels were not used as evidence.

## Classes (exactly one per row, applied strictly)

- **Missing**: no implementation in Alharazin.
- **Partial**: the implementation covers part of the upstream capability.
- **Implemented-unverified**: implemented and covered by our own tests or CI, or by our own AI-operated acceptance runs, but not verified by
  an independent party. Our own CI, our own unit tests and AI cross-review (Codex or Claude) are not independent. AI review is not human
  certification.
- **Independently verified**: verified by a party other than the implementers, with reproducible recorded evidence such as a human
  reviewer's sign-off. No row qualifies: the I1–I10 and H1–H6 lines of the human sign-off sheet are blank.
- **Alharazin-specific**: no upstream counterpart. The Evidence cell still says whether it is verified. None is independently verified.

## Evidence keys

| Key | Location | What it is |
|---|---|---|
| Suite | `python3 -B -m unittest discover -s tests` in this tree | our own unit and integration tests |
| CI-A / CI-B | GitHub Actions runs 49337298378 (tree of c3d3a09) and 49391633752 (tree of ac68816, via 202df42) | our own CI; 14 of 14 jobs recorded green in `~/sdi-drift-src-r6/acceptance/final-owner-review/FINAL_OWNER_REVIEW_REPORT.md` (not re-queried from this worktree, which has no GitHub remote) |
| CC | `~/alharazin-acceptance/product/claude-code/20261214-1834-e58d1a3/EVIDENCE.md` | Claude Code product acceptance C1–C17, all PASS with stated residuals; run by an AI operator, not the owner; C7 approvals were operator-scripted |
| CX | `~/alharazin-acceptance/product/codex/20261214-1711-17ad29b/EVIDENCE.md` | Codex acceptance: C1–C4 and C16–C17 PASS; C5–C15 BLOCKED by the provider (no assessment, no report) |
| FD | `~/alharazin-acceptance/product/final-demo/20261214-2306-c3d3a09/EVIDENCE.md` | final before/after demo on 0.5.0rc1; the operator agent was also the reviewing agent; nothing confirmed |
| ORCH | `~/sdi-drift-src-r6/acceptance/verification/accept/` and `~/sdi-drift-src-r6/acceptance/orchestrator/` | orchestrator runs on author-planted fixtures, earlier candidates; AI-operated |
| HRP | `~/sdi-drift-src-r6/acceptance/HUMAN_REVIEWER_PACKAGE-0.5.0rc1/` | human review package; `SIGNOFF_SHEET.md` is blank; the AI reviews in `5-reviews/` (codex-ver1, Claude re-review) are not independent verification |

Restriction labels used below: **H-05** (trusted verification restricted: controller, verifier and agent run as the same OS user; the
same-user check is not tamper-proof; human review required). **R17 open** (agent-isolation human review open). **os-sandbox RESTRICTED**
(macOS Seatbelt reviewer isolation, named restrictions in `alharazin_security/reviewiso.py`). **Estimator experimental** (unverified, measured
error up to +75%, not for budget authorization). **Codex provider-blocked**. **Antigravity not run** (no claim).

## Matrix

| # | Capability | Cloudflare @15939b9 (file path) | Alharazin 0.5.0rc1 (implementation file path(s)) | Evidence (path / CI run / test name) | Class | Release impact |
|---|---|---|---|---|---|---|
| 1 | Conversational entry (EN) | `sa/SKILL.md` (description, Choose a workflow) | `skills/alharazin-security/SKILL.md`, `skills/alharazin-security-workflows/SKILL.md`, `skills/install.py` | `tests/test_routing_integration.py`, `tests/test_product_ux.py`, `tests/test_round6_skill_first.py`; CC C2/C3 PASS; CX C2/C3 PASS; CI-A, CI-B | Implemented-unverified | none beyond NO-GO; triggering depends on the host |
| 2 | Conversational entry (AR) | none: no Arabic triggers in `sa/SKILL.md` | `skills/alharazin-security/SKILL.md` (Arabic triggers, reply-language rule); `alharazin_security/reportrender.py` (RTL) | `tests/test_routing_and_review_keys.py::test_entry_description_carries_arabic_trigger_phrases`, `tests/test_report_formats.py::test_arabic_rtl_with_ltr_paths`; CC C4 PASS with residual (English progress notes, English finding titles in the AR report); CX C4 PASS. Implemented, own tests and AI-operated runs; not independently verified | Alharazin-specific | residual D13 (partly English AR output) open |
| 3 | Guidance mode, no files | `sa/SKILL.md` (guidance mode; no retained target files) | `alharazin_security/cli.py` `orchestrate advise` (plans in a throwaway directory, keeps no files); entry-skill routing | `tests/test_nextgen_verification.py::Partials::test_gate_and_advise`; Codex ver1 (HRP `5-reviews/codex-ver1-review.md`): the no-retained-files claim is insufficiently tested | Partial | gap: no general guidance mode for security questions without an audit |
| 4 | Threat-model file: draft and use | `sa/THREAT-MODEL.md` (drafted, then used by every workflow) | `alharazin_security/unitreview.py` `threat_model()` (consumed into every packet, sha256 + excerpt) | `tests/test_nextgen_orchestrator.py::Planning::test_focus_and_threat_model`, `tests/test_nextgen_ver2.py::M07_ThreatModelAndCriticContext` | Partial | gap: no drafting of a threat model |
| 5 | Org-context file | `sa/ORG-CONTEXT-TEMPLATE.md`, `sa/org-context.cjs` | `alharazin_security/orgcontext.py` (`.alharazin/org-context.json` or `ORG-CONTEXT.md`, fenced as data) | `tests/test_nextgen_verification.py::OrgContext` (2), `tests/test_nextgen_ver2_semantics.py::M08OrgDocumentsAreNotEvidence` | Implemented-unverified | no shipped template |
| 6 | Advise before spend: passes, agents, time, cost, questions | `sa/advise.cjs` | `alharazin_security/budget.py`, `unitreview.estimate()`, `cli.py` `orchestrate advise/estimate/authorize` (the authorized budget is a hard cap) | `tests/test_nextgen_verification.py::Estimator` (4), `tests/test_release_restrictions.py` (G7 labels), `tests/test_nextgen_ver2.py::H03_StartedInvocationIsNeverRefunded`, `H04_DurableAndExclusiveBudget`; `docs/assurance/nextgen/ESTIMATOR_INVESTIGATION.md` (UNVERIFIED) | Implemented-unverified | **Estimator experimental**: not for budget authorization |
| 7 | Deterministic unit planner + packets | `sa/unit-review/plan-units.cjs` | `alharazin_security/unitreview.py` `plan()`, `make_packet()` | `tests/test_nextgen_orchestrator.py::Planning` (4); ORCH run1 (16 unit packets) and acceptance run (31 units) | Implemented-unverified | none beyond NO-GO |
| 8 | Parallel read-only unit reviewers | `sa/UNIT-REVIEW.md`, `sa/delegate/run-agents.cjs`, `sa/DELEGATION.md` | `alharazin_security/unitreview.py` `execute()`, `ingest()`, `preset_adapter()`; `alharazin_security/reviewiso.py` (os-sandbox, container) | `tests/test_nextgen_orchestrator.py::Execution` (5, real child processes), `HostDispatch`; `tests/test_nextgen_isolation.py` (Seatbelt, Container, FailClosed); ORCH acceptance run (12 Claude + 46 Codex os-sandbox critiques) | Implemented-unverified | **os-sandbox RESTRICTED**; **H-05**; trusted-host dispatch runs as the same user |
| 9 | Two-pass reviewer (present code / absent control) | `sa/unit-review/instructions.md`, `sa/unit-review/candidate-rules.md` | `alharazin_security/unitreview.py` `validate_critic()` (independent critic; can add missed findings and dispute) | `tests/test_nextgen_orchestrator.py::Criticism`, `tests/test_nextgen_ver2.py::M05_IndependenceByModelIdentity`; ORCH run1 (3 of 37 critiques disagreed) | Implemented-unverified | none beyond NO-GO |
| 10 | Per-unit attack-class selection (companion text, ~6 KB) | `sa/attack-classes.cjs` | `alharazin_security/unitreview.py` `class_guidance()` + `CLASS_DOMAINS` | `tests/test_nextgen_verification.py::Partials::test_class_guidance_is_per_unit_and_capped`; Codex ver1: only part of the catalog domains is mapped | Partial | gap: guidance mapped for a subset of the 23 catalog domains |
| 11 | Framework-defaults injection | `sa/FRAMEWORK-DEFAULTS.md` (20 sections, including nginx, Caddy, Envoy, Workers, Terraform), `sa/framework-defaults.cjs` | `alharazin_security/frameworks.py` (12 application frameworks x csrf/headers/hsts/rate-limit), `alharazin_security/controls.py` | `tests/test_nextgen_frameworks.py` (17), `tests/test_nextgen_ver2_semantics.py::M20FrameworksImportOnly`, `M20ControlsImportOnly` | Partial | gap: no proxy, edge-platform or IaC defaults; lexical, not route-level |
| 12 | Merge + output-contract validation; missing is not clean | `sa/unit-review/merge-units.cjs` | `alharazin_security/unitreview.py` `validate_result()`, `validate_critic()` (failed/timeout/malformed/budget_skipped/cancelled/not_run are never clean) | `tests/test_nextgen_orchestrator.py::Validation` (3), `tests/test_nextgen_ver2.py::M06_StrictReplyValidation` | Implemented-unverified | none beyond NO-GO |
| 13 | Second check; unclear verdict; nothing confirmed without evidence | `sa/unit-review/verify.md` | `alharazin_security/evidence.py` (confirmed only with a verified trusted record), `alharazin_security/triage.py`, critic review in `skills/alharazin-security-audit/SKILL.md` | `tests/test_evidence.py::Gates`, `test_forged_confirmed_is_downgraded`, `tests/test_critic_gaps.py`; FD critic pass (nothing confirmed); HRP I3 unsigned | Implemented-unverified | I3 needs human review |
| 14 | Primitive vs exploitable vs hardening states | `sa/unit-review/merge-units.cjs`, `sa/unit-review/final-report.cjs` | `alharazin_security/unitreview.py` (candidate kind `vulnerability` / `hardening` / `primitive`; a primitive is never confirmed); `correlate()` keeps member kinds | `tests/test_nextgen_verification.py::Partials::test_primitive_kind_is_accepted_and_never_confirmed`, `tests/test_nextgen_ver2.py::M25_CorrelationSemantics`, `tests/test_finding_kind.py` | Implemented-unverified | none beyond NO-GO |
| 15 | Cross-unit pass + round-2 context repos | `sa/unit-review/cross-unit.cjs`, `sa/unit-review/cross-unit.md` | `alharazin_security/passes.py` `cross_unit()` (connected clusters) | `tests/test_nextgen_verification.py::CrossUnit::test_one_unit_per_file_cluster_not_per_pair`, `tests/test_nextgen_ver2.py` (M21); ORCH acceptance run (1 cross-unit unit) | Implemented-unverified | one-way context inclusion does not join units |
| 16 | Lifecycle pass | `sa/unit-review/lifecycle-inventory.md`, `sa/unit-review/lifecycle-flow.md` | `alharazin_security/passes.py` `lifecycle()` (Python AST names; lexical names in other languages) | `tests/test_nextgen_orchestrator.py::Passes::test_entry_inconsistency_and_lifecycle_on_fixture`; ORCH run1 (2 units found the reset-token weakness) | Implemented-unverified | name heuristics |
| 17 | Entry-point peer-outlier pass | `sa/unit-review/entry-inventory.md`, `sa/unit-review/entry-group.md` | `alharazin_security/passes.py` `entry_inconsistency()` over the AST routes of `alharazin_security/arch.py` | `tests/test_nextgen_orchestrator.py::Passes` (positive + negative), `tests/test_nextgen_ver2_semantics.py::M22RouteFacts`; ORCH run1 (DELETE without auth found) | Partial | gap: Python route decorators only; no pass for other languages |
| 18 | Variant search | `sa/unit-review/variant.md` | `alharazin_security/passes.py` `variant()`, `alharazin_security/variants.py` | `tests/test_nextgen_orchestrator.py::Passes::test_variant_is_one_unit_per_weakness_not_per_report`, `tests/test_nextgen_variants.py` | Implemented-unverified | none beyond NO-GO |
| 19 | History lens: past security fixes to variants | `sa/unit-review/cross-unit.cjs --history` | `alharazin_security/unitreview.py` `plan(base, head)` (differential selection), `orchestrate drift`, `secretscan` history | `tests/test_nextgen_orchestrator.py::Differential`, `Drift`; `tests/test_nextgen_secrets.py::TreeAndHistory` | Partial | gap: no mining of past security-fix commits for variants |
| 20 | Stated-invariants check | `sa/UNIT-REVIEW.md` "Stated invariants" (statements from SECURITY.md, threat model, docs, AGENTS.md) | `alharazin_security/invariants.py` (`.sdi-invariants.json`: `must_check_before_call`, `tenant_column`) | `tests/test_invariants.py` (17), `tests/test_nextgen_ver2_semantics.py::M23Invariants` | Partial | gap: invariants stated in repository documents are not extracted; two invariant kinds only |
| 21 | Chain step: primitives to chain finding | `sa/unit-review/chain.md` | `alharazin_security/passes.py` `chains()` (speculative / supported-links; never confirmed) | `tests/test_nextgen_orchestrator.py::Passes::test_chain_without_link_evidence_stays_speculative`, `test_chain_pairs_distinct_weaknesses_once`; ORCH run1 (12 chains reviewed) | Implemented-unverified | cap cuts are recorded |
| 22 | Dependency OSV + reachability | `sa/deps/scan-deps.cjs`, `sa/deps/parsers.cjs` | `alharazin_security/deps.py`, `alharazin_security/scan.py` (osv-scanner, pip-audit) | `tests/test_deps_structured.py`, `tests/test_nextgen_dep_graphs.py`, `tests/test_osv_manifest_pins.py` | Implemented-unverified | Go/Maven/Gradle paths need saved resolver output; reachability is import- or symbol-level |
| 23 | Approved, sized dependency-source fetch | `sa/unit-review/cross-unit.cjs --dep-sources` | `alharazin_security/depsource.py`, `cli.py` `dep-source` (offline by default; network only with approval and a pin) | `tests/test_nextgen_depsource_cli.py` (15), `tests/test_nextgen_depsource2.py`, `tests/test_nextgen_verification.py::DependencySource`; HRP H3 unsigned | Implemented-unverified | H3 needs human review |
| 24 | Parser-library misuse pass | `sa/unit-review/dep-parser.md` (reads the dependency's parser code that the repository reaches) | `alharazin_security/passes.py` `parser_misuse()` (lexical patterns in repository code) | `tests/test_nextgen_verification.py::Partials::test_parser_misuse_positive_and_negative`; Codex ver1: not in any default profile | Partial | gap: dependency parser source is not reviewed; the pass needs explicit selection |
| 25 | Baseline + incremental audit | `sa/SKILL.md`, `sa/UNIT-REVIEW.md` (baseline, incremental audit) | `alharazin_security/core.py` (SDI drift), `alharazin_security/coverage.py` (revalidate), `unitreview.plan(base, head)` | `tests/test_sdi_drift.py`, `tests/test_workflows_skill.py::Revalidate`, `tests/test_nextgen_orchestrator.py::Differential` | Implemented-unverified | none beyond NO-GO |
| 26 | Repeated-run merge + agreement statistics | `sa/unit-review/final-report.cjs --also` | `alharazin_security/unitreview.py` `correlate()`, `cli.py` `audit-correlate`, `alharazin_security/variants.py` | `tests/test_nextgen_variants.py`, `tests/test_nextgen_ver2.py::M25_CorrelationSemantics`; ORCH run1 (25 reports to 10 groups) | Implemented-unverified | grouping by line window (approximate) |
| 27 | Second unit pass, ranked | `sa/advise.cjs --second-pass` | `alharazin_security/passes.py` `rank_second()` | `tests/test_nextgen_verification.py::SecondPass` (2); ORCH acceptance run (4 second-pass units) | Implemented-unverified | none beyond NO-GO |
| 28 | Diff/PR review + CI gate + SARIF | `sa/diff-review/build-packet.cjs`, `sa/diff-review/gate.cjs`, `sa/diff-review/verify.md`, `sa/diff-review/examples/` | `cli.py` `orchestrate gate`, `unitreview.plan(base, head)`, `alharazin_security/sarif_export.py`, `action.yml` | `tests/test_nextgen_verification.py::Partials::test_gate_and_advise`, `tests/test_nextgen_ver2.py::H06_GateNeedsTheAuthorizedStages`, `tests/test_ci_gate.py` | Partial | gap: no diff-review packet builder or diff verify step |
| 29 | Six-phase deep audit + coverage ledger | `sa/SKILL.md`, `sa/validate-coverage-ledger.cjs` | `alharazin_security/coverage.py`, `alharazin_security/audit.py`, `alharazin_security/sourcecov.py`, `skills/alharazin-security-audit/SKILL.md` | `tests/test_coverage_integration.py`, `tests/test_audit_native_io.py`; CC C10 residual (EN coverage table empty when no ledger is passed); FD coverage step | Implemented-unverified | none beyond NO-GO |
| 30 | Sandboxed reproduction | `sa/SKILL.md` (six-phase reproduction in a sandbox) | `alharazin_security/evidence.py` (`evidence-run`, Docker), `alharazin_security/sandbox.py`, `alharazin_security/agentiso.py` | `tests/test_evidence.py::RealDocker`, `tests/test_sandbox.py`, `tests/test_rr4_containers.py`; FD: no reproduction ran (nothing confirmed); HRP I5/I6 unsigned | Implemented-unverified | **R17 open** |
| 31 | Report schema + validators | `sa/report-schema.json`, `sa/validate-findings.cjs` | `alharazin_security/findings.py`, `alharazin_security/cwe.py`, `alharazin_security/auditio.py`, `alharazin_security/sarif_validate.py`, `alharazin_security/interop/cloudflare.py` | `tests/test_audit_native_io.py`, `tests/test_cwe_policy.py`, `tests/test_interop_cloudflare.py` (vendored upstream schema at c1c8a8c, not 15939b9) | Implemented-unverified | interop is pinned to an older upstream schema |
| 32 | Final ranked report, gaps header, owner facts | `sa/unit-review/final-report.cjs` | `alharazin_security/reportmodel.py`, `alharazin_security/reportrender.py` (HTML, PDF, MD, JSON, SARIF; EN/AR), `unitreview.report()` | `tests/test_report_formats.py` (64); CC C10–C14 PASS with residuals; FD `report-en/`, `report-ar/`; HRP `9-acceptance/FIVE_FORMAT_VERIFICATION_K.md` (an AI agent, not independent) | Implemented-unverified | residual D6 (EN assessment mode, coverage table) |
| 33 | Attack-class breadth | `sa/ATTACK-CLASSES.md` + 11 domain files | `alharazin_security/data/attack_class_catalog.json` (23 domains), `security_domains.json`, `hunting_playbooks.json` | `tests/test_attack_class_catalog.py`, `tests/test_security_domains.py`; `docs/remediation/parity/CLASS_LEVEL_APPENDIX.md` (class-level gaps) | Partial | gap: catalog not expanded; class-level gaps listed in the appendix |
| 34 | Scanner integration with SARIF | none (no SAST scanner integration) | `alharazin_security/scan.py`, `alharazin_security/adapters.py`, `alharazin_security/sarif.py` (Semgrep, CodeQL, Bandit, Trivy, Hadolint, gitleaks, osv-scanner, pip-audit) | `tests/test_scan.py`, `tests/test_sarif_html.py`; CC C5 (semgrep and gitleaks ran); CI-A, CI-B. Implemented, own tests and AI-operated runs; not independently verified | Alharazin-specific | none beyond NO-GO |
| 35 | Secret detection engine | guidance in `sa/SUPPLY-CHAIN-AND-RELEASE.md`, `sa/CLOUD-AND-DEPLOYMENT.md`; never quote target secrets (`sa/prompt-parts.md`) | `alharazin_security/secretscan.py`, `cli.py` `secrets`, gitleaks through `scan.py`, redaction in `reportrender.py` | `tests/test_nextgen_secrets.py`, `tests/test_nextgen_ver2.py::H07_SecretRedactionAcrossRecords`; CC C17 PASS (strict redaction) | Implemented-unverified | no provider validation, by design |
| 36 | Infra / IaC / container / CI | `sa/CLOUD-AND-DEPLOYMENT.md`, `sa/SUPPLY-CHAIN-AND-RELEASE.md` (guidance) | scanners through `alharazin_security/scan.py` (Trivy, Hadolint, Semgrep IaC) | `tests/test_scan.py`; CI `live-iac` job (`.github/workflows/ci.yml`; CI-A, CI-B) | Partial | gap: scanner rules only; no IaC-specific review units or guidance injection |
| 37 | AI / agent security | `sa/AI-AND-LLM.md` | catalog domains `llm-app` and `agent-tools` in `alharazin_security/data/attack_class_catalog.json` | `tests/test_attack_class_catalog.py` | Partial | gap: no unit derivation from LLM sinks |
| 38 | Business logic | `sa/DATA-ISOLATION-AND-LIFECYCLE.md`; lifecycle, entry and cross-unit passes | `alharazin_security/invariants.py` (Python AST business-logic facts), `passes.py` (lifecycle, entry), business-logic hunting playbooks | `tests/test_invariants.py`, `tests/test_nextgen_orchestrator.py::Passes`; CC C6 (IDOR PA-2 found) | Implemented-unverified | deterministic facts are Python-only; heuristics |
| 39 | Native conversational remediation | none (upstream describes the fix; it does not apply it) | `alharazin_security/fixplan.py`, `cli.py` `fix-plan` / `fix-start` / `fix-commit` / `fix-check`, `skills/alharazin-security-workflows/SKILL.md` | `tests/test_fix_plan.py`, `tests/test_fix_check.py`; CC C7–C9 PASS (C7 approval operator-scripted; the owner must repeat it); CX blocked at C5; FD `fix-plan/`, `fix-check/`. Implemented, own tests and AI-operated runs; not independently verified | Alharazin-specific | **H-05**; **Codex provider-blocked** |
| 40 | Scoped repair verification: gates, mutation, fresh checkout | none | `alharazin_security/repair.py`, `alharazin_security/repairverify.py`, `alharazin_security/attest.py` | `tests/test_fix.py`, `tests/test_fix_check.py::VerifyRepair`, `tests/test_verify_binding.py`, `tests/test_release_restrictions.py`; CC C9 PASS (scoped verdict); FD `verify-repair.txt`; the H-05 prototype shows a same-user agent can forge acceptance. Not independently verified | Alharazin-specific | **H-05**: trusted verification restricted; the same-user check is not tamper-proof |
| 41 | Security Drift Index | none (baseline dedup only) | `alharazin_security/core.py`, `alharazin_security/weights.py`, SDI section in `reportmodel.py` | `tests/test_sdi_drift.py`, `tests/test_report_formats.py::test_sdi_null_and_not_comparable`; CC C15 PASS (15.5 to 11); FD. Implemented, own tests; not independently verified | Alharazin-specific | weights not shown in the report |
| 42 | Evidence hash-chain ledger | none | `alharazin_security/repair.py` (ledger with `prev_hash`; MAC when a key is set), `alharazin_security/evidence.py` | `tests/test_fix.py::test_ledger_tamper_detected`, `tests/test_evidence.py::test_tampered_blob_detected`; H-05 prototype (A14): a same-user agent can re-key the chain. Not independently verified | Alharazin-specific | **H-05** |
| 43 | Trusted external verification runner | none | `alharazin_security/runner.py` (V2), `cli.py` `runner serve/verify` | `tests/test_runner.py` (29), `tests/test_nextgen_run_f1.py`, `tests/test_release_restrictions.py`; the signing key is readable by the same user. Not independently verified | Alharazin-specific | **H-05** |
| 44 | Install simplicity | `README.md` Install (copy one folder; Node 18 + git) | `skills/install.py` (11 hosts; `--profile lite`, `--update`, `--check`, `--uninstall`), `alharazin_security/doctor.py` | `tests/test_nextgen_install_simple.py`, `tests/test_platform_install.py`; CC C1 PASS with deviations (engine through a PATH wrapper, no packaged install); CX C1 PASS | Partial | gap: recorded workflows need the Python engine; packaged install not exercised in acceptance |
| 45 | Harness coverage verified | `README.md` harness table (OpenCode, Claude Code, Codex, omp measured; Antigravity `agy` added, not tested by the maintainers), `sa/delegate/run-agents.cjs --harness agy` | `skills/install.py` (11 hosts), `unitreview.preset_adapter()`, `docs/product/PLATFORM_MATRIX.md` | CC (Claude Code C1–C17 PASS); CX (Codex C5–C15 BLOCKED by the provider); `tests/test_gemini_adapter.py` (install checks only) | Partial | **Codex provider-blocked**; **Antigravity not run** (no claim); OpenCode not run |
| 46 | Shipped reproducible benchmark | `bench/` (451 cases under `bench/cases/` + harness) | `bench/` (internal bench2–bench6), `docs/assurance/nextgen/BENCH7_PROTOCOL.md` | bench6 aggregate below the 0.95 targets; Bench7 frozen, not run | Partial | gap: no shipped public benchmark; Bench7 needs separate authorization |
| 47 | Cost / time estimation | `README.md` measured cost and time tables | `alharazin_security/budget.py` (estimate); measured-by-stage section in `unitreview.report()` | `tests/test_nextgen_verification.py::Estimator`; `docs/assurance/nextgen/ESTIMATOR_INVESTIGATION.md` (+75% measured on lang-target) | Partial | **Estimator experimental**; gap: no validated estimate and no published measured per-host table |
| 48 | Safety: read-only reviewers, approvals, no execution by default | `sa/SKILL.md`, `sa/DELEGATION.md` (isolation self-test), `sa/safe-git.cjs`, `sa/target-files.cjs`, `sa/safe-open.cjs` | `alharazin_security/reviewiso.py`, `alharazin_security/auditio.py` (O_NOFOLLOW, fixed names), `alharazin_security/agentiso.py`, approval rule in `skills/alharazin-security/SKILL.md` | `tests/test_nextgen_isolation.py`, `tests/test_audit_native_io.py`, `tests/test_nextgen_ver2.py::H01_SeatbeltReadAllowlist`, `M01_IsolationIsNotSelfDescribed`; CC C7 (no edit before approval), C16 PASS; HRP I1, I8, H1 unsigned | Implemented-unverified | **H-05**; **os-sandbox RESTRICTED**; **R17 open** |

## Counts per class

| Class | Rows | Count |
|---|---|---:|
| Missing | none | 0 |
| Partial | 3, 4, 10, 11, 17, 19, 20, 24, 28, 33, 36, 37, 44, 45, 46, 47 | 16 |
| Implemented-unverified | 1, 5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 18, 21, 22, 23, 25, 26, 27, 29, 30, 31, 32, 35, 38, 48 | 25 |
| Independently verified | none | 0 |
| Alharazin-specific | 2, 34, 39, 40, 41, 42, 43 | 7 |
| Total | | 48 |

## 0.5.0rc2 delta (nextgen/rc2, base d226f0e): no class changes

Every rc2 correction is covered by our own tests and CI only, so no row moves to Independently verified; counts above are unchanged.
- 29: `audit-submit --kind coverage` records reviewed units with evidence references (E1, `tests/test_rc2_coverage.py`); the engine
  stores the references, it does not check them. `audit-report` records whether a critic review exists (G10).
- 31 / 32 / 34: report repair status is re-checked with `repairverify.verify` before "Corrected (scoped)"; otherwise "Unverified repair claim"
  (G3, H-05 same-user check); `report --model` downgrades `confirmed`/`corrected` (G4); report SARIF carries `suppressions` (D-Q7);
  full 64-hex plan fingerprint shown (G8). `tests/test_rc2_report.py`.
- 39 / 40 / 42 (remediation, scoped verification, evidence ledger): fix-check attempts are kept in an append-only ledger with numbered reports (D-Q5);
  notices for an abbreviated fingerprint and ignored local changes (D-Q10, D-Q13). `tests/test_rc2_evidence.py`. H-05 unchanged.
- 44: offline local package install passed on Python 3.10 (bundled setuptools) and failed on Python 3.15 without setuptools (no
  download made); still Partial. `~/sdi-drift-src-r6/acceptance/verification/rc2/doc/install-local.log`.
- 45: `antigravity` accepted as `--host-platform` label only; still not run, no claim.
- 48: git >= 2.31 enforced and 600 s timeout on every safegit call; non-blocking regular-file opens in recon/coverage/IaC inventory;
  `scan` exits 3 when no scanner completed (D-Q8); `sarif-export` refuses unreadable input (D-Q9). Docker-boxed scanners do not receive
  the git overrides (documented residual). Candidate row "invisible character rejection in CI" now has our own stdlib check
  (`scripts/check_hidden_chars.py`, no upstream code used).

## Gaps (every Missing or Partial row)

- 3 Guidance mode: no general guidance mode for security questions without an audit; `advise` covers planning only.
- 4 Threat model: consumed, never drafted.
- 10 Per-unit attack-class selection: companion guidance mapped for a subset of the 23 catalog domains.
- 11 Framework defaults: 12 application frameworks; no proxy (nginx, Caddy, Envoy), edge-platform or IaC defaults.
- 17 Entry-point peer-outlier pass: Python route decorators only.
- 19 History lens: no mining of past security-fix commits for variants.
- 20 Stated invariants: no extraction from repository documents; two invariant kinds from a JSON spec.
- 24 Parser-library misuse: lexical patterns in repository code; dependency parser source not reviewed; not in default profiles.
- 28 Diff/PR review: no diff-review packet builder or diff verify step; gate and differential selection only.
- 33 Attack-class breadth: catalog not expanded; class-level gaps in `docs/remediation/parity/CLASS_LEVEL_APPENDIX.md`.
- 36 Infra / IaC / container / CI: scanner rules only.
- 37 AI / agent security: catalog domains only; no unit derivation from LLM sinks.
- 44 Install simplicity: recorded workflows need the Python engine; packaged install not exercised.
- 45 Harness coverage: only Claude Code end to end; Codex provider-blocked; Antigravity and OpenCode not run.
- 46 Shipped benchmark: none shipped; Bench7 frozen and not run.
- 47 Cost / time estimation: estimator experimental and unvalidated (+75% measured); no measured per-host table.

## Candidate rows (not added)

Upstream changes between b76cf16 and 15939b9 that are not one of the 48 capabilities. They are listed only; no 49th row was added.

- Container kit for running the whole audit session: `containers/Dockerfile`, `containers/run.sh`, `containers/README.md` (read-only target
  mount, one writable output directory).
- Symbolic links in the target stop the audit until the user accepts them: `sa/target-files.cjs` (`--skip-symlinks`).
- Git on the target without the target's own config programs: `sa/safe-git.cjs`.
- Checkout completeness as coverage gaps (sparse checkout, LFS pointers, shallow clone): `sa/validate-coverage-ledger.cjs`,
  `examples/sparse-checkout/`.
- Delegation isolation self-test that never passes without behavioural proof: `sa/delegate/run-agents.cjs`, `sa/DELEGATION.md`.
- Invisible and bidirectional character rejection in CI: `.github/check-chars.cjs`.

Upstream changes that fall inside existing rows are noted in the cells: Antigravity harness (row 45), validator hardening such as
duplicate-key rejection and the 1,000-field limit (row 31), safe-open and safe-git (row 48), never quoting target secrets (row 35).

## Honesty notes

- No superiority or parity claim is made, and no comparative evidence supports one. Alharazin-specific rows say what exists, not that it
  is better.
- Upstream claims (harness timings, costs, benchmark results) are upstream-measured and were not reproduced. No upstream code was executed.
- Bench7 is frozen. It needs a separate authorization and has not been run. Bench6 aggregate results are below the 0.95 targets.
- No row is Independently verified. AI reviews (Codex, Claude), our own CI and our own acceptance runs count as Implemented-unverified.
- The restriction labels stay in force: H-05, R17 open, os-sandbox RESTRICTED, estimator experimental, Codex provider-blocked, Antigravity
  not run. Release stays NO-GO and 0.5.0rc1 is preserved.
