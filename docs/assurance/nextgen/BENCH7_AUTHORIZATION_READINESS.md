# Bench7 authorization readiness (2026-12-13, Claude Code). Bench7 is NOT authorized and was NOT run.

This checks the items the owner requires before authorization can even be requested, against Muse's `BENCH7_PROTOCOL.md` (unchanged).
It requests nothing. Bench6 and its results are unchanged. No scoring rule here was tuned against any result.

| # | Required before requesting authorization | State | What exists | What is missing / who |
|---|---|---|---|---|
| 1 | Frozen protocol | DRAFT | BENCH7_PROTOCOL.md (Muse): tracks, units, thresholds, execution rules | owner freeze + hash; this cycle's code (orchestrator, passes, deps paths) must be named in it as the candidate |
| 2 | Independent ground-truth review | MISSING | nothing (fixture lists in this cycle are author-planted demonstrations, explicitly not ground truth) | independent human reviewer(s); not an AI |
| 3 | Direct + transitive dependency truth | MISSING | evaluator support: `deps.advisory_units` expands grouped records back to (ecosystem, package, version, file, advisory) units, so grouping cannot change a count (test: 136 observations -> 136 units) | labelled direct/transitive truth per fixture, reviewed independently |
| 4 | Advisory matching / de-duplication rule | DEFINED IN CODE, NOT FROZEN | unit = advisory id; aliases are kept in observations; groups never scored | owner decision on alias handling (GHSA vs CVE vs ecosystem id): one unit per alias set is proposed |
| 5 | Sample sizes by category | MISSING | protocol requires per-track n | fixture selection with n per track and a stated minimum for "sufficiently represented" |
| 6 | Real + synthetic composition | MISSING | protocol section 2 | fixture list with provenance per case |
| 7 | Exact candidate and Cloudflare commits | PARTIAL | Cloudflare b76cf16 (text-only baseline); candidate = the CI-verified commit of this cycle once reviewed | freeze both hashes in the protocol |
| 8 | Equivalent conditions | DEFINED | same model/effort/projects/timeouts (protocol section 1.4) | note: the Cloudflare skill would run under the same host; the orchestrator's Codex preset fixes `-s read-only` |
| 9 | Estimated resources | AVAILABLE AFTER 5 | `alharazin-security orchestrate plan` + `estimate` give per-fixture invocations and wall time; run1 showed the estimator UNDER-COUNTS (36 estimated vs 74 actual): the estimate must be raised (critic per pass unit) before it is quoted | fixture list |
| 10 | Unlabelled-finding adjudication | DEFINED | protocol section 4: blind adjudication after scoring | adjudicator(s) named |
| 11 | Failed-session handling | IMPLEMENTED | orchestrator states failed/timeout/malformed/budget_skipped/cancelled/not_run are never clean; coverage `incomplete` when any exists | protocol must say whether an incomplete run is scored as is (proposed: scored as is, all open units count as misses) |
| 12 | Thresholds | OWNER-DECIDED | 0.95 aggregate + source-code P/R/F1, per sufficiently represented category, zero unsupported confirmed | none |

Conclusion: items 2, 3, 5 and 6 are human/owner work and block a request for authorization. Nothing here may be used to tune detection
against future Bench7 fixtures; the orchestrator's fixtures (`tests/fixtures/orchestrator_app`, `tests/fixtures/languages`) must be
excluded from any Bench7 set because they were seen during development.
