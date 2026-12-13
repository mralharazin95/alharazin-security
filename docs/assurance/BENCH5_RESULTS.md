# bench5 — results and diagnosis (scored 2026-12-13 with the frozen scorer; bench5 is EXPOSED from now on)

Candidate: Alharazin Security 7ffbb89 (frozen) vs Cloudflare security-audit c1c8a8c. 20 sessions, all ran (no usage-limit effects), all
fixture trees matched the seal, no repository changes, frozen files verified (BENCH5_PROTOCOL.sha256 OK).

## Pre-registered result (stands)
| | Alharazin P / R / F1 | Cloudflare P / R / F1 |
|---|---|---|
| All tracks | 0.836 / 0.933 / 0.882 (P CI 0.764–0.889, R CI 0.874–0.966) | 0.710 / 0.408 / 0.519 |
| Without the dependency track | 0.792 / 0.977 / 0.875 (P CI 0.706–0.859, R CI 0.919–0.994) | 0.706 / 0.558 / 0.623 |
| code | 0.652 / 1.000 | 0.512 / 0.700 |
| business_logic | 0.833 / 0.938 | 1.000 / 0.500 |
| dependency | 1.000 / 0.824 | 1.000 / 0.029 |
| config, secrets, ai_agent | 1.000 / 1.000 each | config 1.0/0.6, secrets –/0.0, ai_agent 1.0/0.833 |
| Unsupported confirmed | 0 | 54 self-labelled confirmed (no verification in its schema) |
| Cost / mean time | $21.84 / 282 s | $24.14 / 258 s |

**Owner targets (≥ 0.95) are NOT met:** precision 0.836 and recall 0.933 on all tracks; code-track precision 0.652.

## Post-hoc view S2 (disclosed scorer defect; does not replace the result above)
In 2 Cloudflare runs the report was written to `out/run-1/findings.json` (the skill's own layout); the frozen scorer only read
`out/findings.json`, scoring them as "no report". `posthoc_extraction.py` also reads `out/run-*/findings.json`: Cloudflare
0.709 / 0.508 / 0.592 on all tracks, about 0.70 / 0.69 / 0.69 without dependency. Alharazin unchanged.

## Alharazin false negatives (8) — root causes
| # | Cause | Count | Evidence | Action |
|---|---|---|---|---|
| 1 | The agent narrowed `scan` to `--tools gitleaks` (rust-a1), so osv-scanner never ran | 5 | rust-axum-wallet-a1 stream | skill now requires every installed scanner (2f7f00a); not re-scored |
| 2 | Business-logic flaw in GraphQL resolver not found (node, both runs) | 2 | bookings.js | detection gap; not tuned to the fixture |
| 3 | Criticism stage rejected express 4.17.1 with an applicability reason ("res.redirect/res.location not used") | 1 | node-a2 review | allowed by the guard (reason given); the ground truth counts any advisory: convention disagreement, for human adjudication |

## Alharazin false positives (22 location groups, all on code/business_logic) — root causes
- 15 Alharazin-only agent or scanner claims (brute-force/rate limit CWE-307 ×4, cookie flags CWE-614 ×3, CSRF, session expiry CWE-613,
  replay CWE-294, broad authz CWE-285 ×2, input validation CWE-20, tmp file CWE-377 from bandit, CWE-840): mostly hardening-level
  observations that the ground truth does not list as vulnerabilities.
- 6 flagged by both tools (session expiry, replay, IDOR candidates in bookingService.js, CSV injection CWE-1236): possible ground-truth
  omissions, for human adjudication.
- 1 control hit (KTL-N06, a TOCTOU claim on a safe construct).
No suppression, threshold change or fixture-specific rule was introduced.

## Limits
Synthetic fixtures by a model author; 2 runs per tool per fixture; dependency truth from the same OSV database as the tool; no human
adjudication. No superiority claim.
