# Benchmark validity review package (bench2–bench5)

For an independent reviewer of the detection comparisons. Raw outputs, protocols, seals and scorers are in the local acceptance evidence
(`gates/bench2`, `hardening/09-benchmark`, `generalization/05-bench4`, `maturity/06-bench5`); the evidence manifest hashes every file.

## 1. What each set is
| Set | Fixtures | Author | Ground truth sha256 | Status |
|---|---|---|---|---|
| bench2 | LedgerLite + B4B composites (py, js) | project maintainers (development) | 6e9a5c80… (+ LedgerLite frozen) | development |
| bench3 | 4 apps (Go, TS/Express, Django, Java/Spring) | independent subagent | 9ce1cfcc… | exposed (diagnostic) |
| bench4 | 5 apps (FastAPI, NestJS, Gin, Rails, Laravel), 6 tracks | independent subagent | ab0f3227… | exposed (diagnostic) |
| bench5 | 5 apps (Ktor, ASP.NET Core, Flask, Express+GraphQL, Axum), 6 tracks | independent subagent; dependency truth from osv-scanner | 1674b9d9… | held-out for the maturity round |

## 2. Matching, deduplication, scoring
`BENCHMARK_METHODOLOGY.md`: location ±3 lines (line or alt_lines); dependency by normalised package name; one TP per positive; duplicates
neither TP nor FP; unmatched records attributed to their reported track; FP only where the track has ground truth; Wilson 95% intervals.
bench3's pre-registered scorer had a path defect (S1) — corrected post-hoc, original kept.

## 3. Execution settings (identical for both tools in every set)
Claude Code headless, model claude-opus-5-5, permission mode default, `--max-budget-usd 4`, 45-minute wall clock, allowed tools
`Read Glob Grep Write Edit Task Bash(alharazin-security:*) Bash(node:*)`, output directory outside the fixture, fresh copy + git per run,
same prompt template naming the skill. Cloudflare pinned at c1c8a8c (verified identical to upstream).

## 4. Asymmetries a reviewer must weigh
- **Tools:** Alharazin's skill runs local deterministic scanners (semgrep, bandit, gitleaks, osv-scanner, hadolint, trivy, pip-audit) through
  `Bash(alharazin-security:*)`; Cloudflare's skill uses only the model's reading. Same allow-list, different use of it — the comparison is of
  the products as shipped, not of the model's reasoning alone.
- **Output schema:** Cloudflare records have no category and no CWE, so their false positives are attributed to the code track and CWE
  accuracy is not applicable to them.
- **Dependency track:** Cloudflare does no dependency scanning (recall 0 there). In bench5 the dependency truth comes from the same OSV
  database Alharazin queries, so that track measures coverage and plumbing; aggregates are also reported without it.
- **Ground-truth authorship:** the authors are model agents of the same family as the evaluated agent; no human adjudication; "flagged by
  both tools" records suggest omissions (bench3: 6 Alharazin records; bench4: 6 Alharazin and 5 Cloudflare records).
- **Usage limits:** bench4 lost 4 sessions (2 per tool) before they started and 2 Cloudflare sessions mid-run to the Claude usage limit;
  bench5 pre-registers re-running never-started sessions.
- **Sample sizes:** 2–3 runs per tool per fixture; intervals are wide (see each summary).

## 5. Actual cost and runtime (from session results, not estimates)
| Set | Alharazin total / mean time | Cloudflare total / mean time |
|---|---|---|
| bench2 (9+9 sessions) | $8.45 / 86 s | $19.77 / 244 s |
| bench3 (12+12) | $14.89 / 169 s | $26.52 / 264 s |
| bench4 (15+15) | $24.20 / 197 s | $29.20 / 237 s |
| bench5 (10+10) | $21.84 / 282 s | $24.14 / 258 s |
All paid from the owner's existing Claude subscription; no API keys.

## 6. What may and may not be concluded
May: per-track measurements on these synthetic sets, with their intervals and the asymmetries above. May not: general performance, or any
superiority claim, before an independent review of this package and larger, human-adjudicated samples.
