# Category-specific improvement plan (next-generation cycle, 2026-12-13)

**Owner thresholds (binding).**
- Aggregate AND source-code precision, recall and F1 must each be ≥ 0.95. The same target applies to every sufficiently represented category.
- Zero unsupported confirmed findings.
- Raw TP/FP/FN, sample sizes and uncertainty are reported every time. A weak category is never hidden behind the aggregate.

**Where the numbers come from.** The last measured numbers are bench6. Its fixtures are now exposed, so they serve diagnosis only and never acceptance. Nothing below is measured on unseen data. Bench7 follows `nextgen/BENCH7_PROTOCOL.md` and runs only after these changes are verified, with no repeated tuning against it.

| Category | Last measured (bench6 P / R, n) | Root cause found | Done this cycle (status) | Next step | Acceptance evidence required |
|---|---|---|---|---|---|
| Source code | 0.935 / 0.967 | FP = duplicates on other lines, false reads, real-unlabelled | variant leads (implemented+tested+e2e); correlation across runs (implemented+tested) | agent variant pass; chain step | Bench7 code track ≥ 0.95/0.95/0.95 with CI |
| Business logic | 0.885 / 0.885 | ownership/tenant checks miss non-Python code | none new | port BL-OWNERSHIP/TENANT/STATE to JS/TS on the syntax layer; cross-unit pass | Bench7 business-logic track |
| Direct dependencies | (bench6 did not separate tracks) | — | direct relationship from the owning manifest (implemented+tested) | Gradle/Poetry/Cargo declaration edge cases | Bench7 direct-deps track (unit = ecosystem, package, resolved version, advisory, path) |
| Transitive dependencies | dependency 0.121 / 1.0: 204 of 217 FP transitive, truth labelled direct only | one record per advisory; no relationship or path | grouping with every advisory kept; transitive relationship; npm/pip paths; upgrade target from range data (implemented+tested+e2e) | Maven/Gradle/Go paths from a resolver graph; reachability (call-graph to vulnerable symbol) where supported | Bench7 transitive track with independently reviewed transitive truth |
| Infra / config | 1.0 / 1.0 (n small) | — | none | more IaC/CI fixtures | Bench7 infra-config track |
| Secrets | 1.0 / 0.667 (n small) | scanner recall | none | contextual format and config validation, authorized git-history scan; synthetic credentials only; nothing transmitted | Bench7 secrets track |
| AI / agent | 1.0 / 1.0 (n small) | — | none | prompt-injection and agent trust-boundary fixtures | Bench7 AI-agent track |
| Hardening | 0.579 / 0.688 | missing recommended controls filed although the framework or middleware provides them | control existence and framework defaults; redundant notes listed apart, never removed; exemptions kept as leads (implemented+tested+e2e) | defaults for Next.js, FastAPI, ASP.NET, Gin/Echo, Symfony; config-file resolution | Bench7 hardening track (unit = control, location) |

**Risks of the plan.**
- Lexical control detection can call a control present when it is misconfigured. Notes are therefore separated, not removed.
- Grouping dependency records changes the scoring unit. Bench7 defines the unit before execution, and every advisory stays individually scorable through `evidence.observations`.
