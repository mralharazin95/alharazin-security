# Complete Capability Parity Matrix — Cloudflare b76cf16 vs Alharazin Security

Date: 2026-12-13. Upstream: cloudflare/security-audit-skill @ b76cf16 (text review only, no code executed).
Alharazin sources: closure report 2026-12-13 (bench6, RC 41a2a84, CI ce20338), review docs 2026-12-12, governance summary 2026-12-13.
Unevidenced Alharazin state = unknown (U), never assumed. Guidance (G) is never counted as implemented.
Legend: F full/equivalent, P partial, G guidance only, D different, N none, T tested evidence, U unknown.

| # | Capability | Cloudflare (exact ref) | Alharazin | Status |
|---|---|---|---|---|
| 1 | Conversational entry EN | SKILL.md trigger | routing tested | F/T |
| 2 | Conversational entry AR | not stated | Arabic routing 5/5, report 3/3 | F/T advantage |
| 3 | Guidance mode, no files | SKILL.md Choose a workflow | routes to workflows | P |
| 4 | Threat-model file draft+use | THREAT-MODEL.md, all workflows | recon only | P |
| 5 | Org-context file | ORG-CONTEXT-TEMPLATE.md, org-context.cjs | none evidenced | N/U |
| 6 | Advise before spend: passes/agents/time/cost/questions | advise.cjs | profile slice, no agent budget | P mandatory |
| 7 | Deterministic unit planner + packets | unit-review/plan-units.cjs (12 files/96KB) | orchestration stub-tested | P mandatory |
| 8 | Parallel read-only unit reviewers | UNIT-REVIEW.md, delegate/run-agents.cjs | guidance, unmeasured | G mandatory |
| 9 | Two-pass reviewer: present code / absent control | unit-review/instructions.md, candidate-rules.md | candidate-criticism-validation design | P |
| 10 | Per-unit attack-class selection (<=6KB companion) | attack-classes.cjs | CWE/OWASP/ASVS mapping, smaller library | P |
| 11 | Framework-defaults injection | FRAMEWORK-DEFAULTS.md (19 sections), framework-defaults.cjs | hardening kind MC-1, defaults check partial; bench6 hardening precision 0.579 | P |
| 12 | Merge + output-contract validation, missing != clean | unit-review/merge-units.cjs | audit-submit text, schema validation | P |
| 13 | Second check, unclear verdict, primitives split | unit-review/verify.md | independent validation, 0 unsupported confirmed bench6 | F/T |
| 14 | Primitives vs exploitable vs hardening states | merge-units.cjs, final report | kind=vulnerability/hardening only | P |
| 15 | Cross-unit pass + round-2 context repos | unit-review/cross-unit.cjs/.md | guidance+candidates, unmeasured | G mandatory |
| 16 | Lifecycle pass | lifecycle-inventory.md, lifecycle-flow.md | not a pass | N |
| 17 | Entry-point peer-outlier pass | entry-inventory.md, entry-group.md | not a pass | N |
| 18 | Variant search | unit-review/variant.md | not a pass | N |
| 19 | History lens: past fixes to variants | cross-unit.cjs --history | drift comparison, different | D/P |
| 20 | Stated-invariants check | UNIT-REVIEW.md | not evidenced | N/U |
| 21 | Chain step: primitives to chain finding | unit-review/chain.md | not evidenced | N |
| 22 | Dependency OSV + reachability | deps/scan-deps.cjs, deps/parsers.cjs | osv-scanner; bench6 dep precision 0.121 recall 1.0, transitive unlabelled | P |
| 23 | Approved sized dependency-source fetch (<=5) | cross-unit.cjs --dep-sources | none evidenced | N/U |
| 24 | Parser-library misuse pass | unit-review/dep-parser.md | scanner rules only | P |
| 25 | Baseline + incremental audit | baseline.json, --stale-only | SDI drift, stronger semantics, different | D/F |
| 26 | Repeated-run merge + agreement stats | final-report.cjs --also | not evidenced | N/U |
| 27 | Second unit pass, ranked third | advise.cjs --second-pass | none | N |
| 28 | Diff/PR review + CI gate + SARIF | diff-review/build-packet.cjs, gate.cjs, examples | GitHub Action, fix-check gates | P |
| 29 | Six-phase deep audit + coverage ledger | SKILL.md, validate-coverage-ledger.cjs | coverage ledger implemented/tested | F/T |
| 30 | Sandboxed reproduction | six-phase OS sandbox required | Docker confirm, real Semgrep; R17 open | F/T |
| 31 | Report schema + validators | report-schema.json, validate-findings.cjs | schema+CWE+SARIF | F/T |
| 32 | Final ranked report, gaps header, owner facts | unit-review/final-report.cjs | REPORT.md/findings.json/SARIF | P |
| 33 | Attack-class breadth | 12 class files, ~500 claimed, fewer countable | smaller, versioned standards mapping | P |
| 34 | Scanner integration SARIF | none | Semgrep/CodeQL/Bandit/Trivy/Hadolint pinned | F/T advantage |
| 35 | Secret detection engine | guidance only | scanner-based; bench6 precision 1.0 recall 0.667 | P |
| 36 | Infra/IaC/container/CI | CLOUD-AND-DEPLOYMENT.md, SUPPLY-CHAIN-AND-RELEASE.md guidance | scanners; bench6 config 1.0/1.0 small n | P/T |
| 37 | AI/agent security | AI-AND-LLM.md guidance | bench6 AI 1.0/1.0 small n | P/T |
| 38 | Business logic | lifecycle/entry/cross-unit guidance | bench6 0.885/0.885 | P |
| 39 | Native conversational remediation | none, describes fix | genuine Claude criteria 1-7, Codex GX pass | F/T advantage |
| 40 | Repair verification gates/mutation/fresh checkout | none | implemented/tested, trusted git R8-R13 | F/T advantage |
| 41 | Security Drift Index | baseline dedup only | SDI methodology | F/T advantage |
| 42 | Evidence hash-chain ledger | none | ledger+tamper detection; MAC unproven | F/T advantage |
| 43 | Trusted external verification runner | none | V2 adversarially reviewed, RUN-F1 open | P/T |
| 44 | Install simplicity | copy 1 folder, Node+git | plugin/installer+engine, Python | P |
| 45 | Harness coverage verified | OpenCode/Claude/Codex/omp small-repo table | Claude+Codex verified, OpenCode/Antigravity blocked | P |
| 46 | Shipped benchmark | bench/ 451 CVE cases + harness | bench2-6 internal; bench6 aggregate 0.330/0.907/0.484 | P |
| 47 | Cost/time estimation | measured README tables | bench cost recorded ($23.94 bench6) | P |
| 48 | Safety: read-only reviewers, approvals, no-exec default | SKILL.md, DELEGATION.md | host permissions, narrow approvals tested | F/T |

## Top 10 gaps
1. Deterministic planner/packets/merge + parallel unit reviewers (guidance/stub, unmeasured).
2. Advise-before-spend estimator.
3. Cross-unit, lifecycle, entry-point, variant, chain passes.
4. Structured dependency analysis: direct/transitive, paths, applicability, reachability.
5. Framework-defaults verification for hardening (precision 0.579).
6. Threat-model file consumption; baseline+incremental cost path.
7. Repeated-run merge/agreement + ranked second pass.
8. Diff-review packet/gate parity.
9. Install simplicity / skill-only mode; platform verification breadth.
10. Shipped reproducible benchmark (bench7 protocol separate, not run).

## Honesty notes
Cloudflare quality claims are upstream-measured, not independently verified; no upstream code executed.
Alharazin bench6 aggregate targets >=0.95 unmet; release NO-GO. No parity/superiority claim.
U rows must be verified against the repo before claiming either way.
