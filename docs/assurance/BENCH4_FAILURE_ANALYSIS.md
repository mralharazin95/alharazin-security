# bench4 failure analysis (bench4 is EXPOSED after this analysis: diagnostic/regression only)

Inputs unchanged: 30 stored sessions, frozen scorer, ground truth (opened only after scoring). Deterministic classification:
`classify_bench4.py` → `bench4-fpfn.json`; post-hoc views: `posthoc-quota-voided.txt`; code reading for every remaining case.

## Cause ranking — Alharazin (pre-registered: 26 FN, 23 FP)
| Rank | Cause | FN | FP | Class | Correction |
|---|---|---|---|---|---|
| 1 | **Claude 5-hour usage limit**: 2 sessions never ran (1 turn, $0) | 17 | 0 | execution environment, not the tool | none in the product; both tools lost 2 sessions each; post-hoc view A excludes them symmetrically |
| 2 | **Engine bug: scan aborted on a duplicate finding id** (osv-scanner listed one advisory group twice) → no scanner output at all on the Python fixture (all runs) | indirect (dependency/code coverage) | 0 | scanner correlation / engine | dedup by id, realpath-relative paths (`osv` adapter) |
| 3 | **Dependency scanner blind to manifests without a lockfile** (Gemfile, composer.json, package.json) | 4 (rb-07 ×2, go-07, py-07) | 0 | dependency applicability / scanner limits | exact pins → CycloneDX SBOM → osv-scanner; reported at the manifest line with an explicit applicability statement |
| 4 | **Criticism stage rejected a true dependency advisory** (go-a2, "reachability unknown") | 1 | 0 | validation | engine guard: a dependency advisory is rejected only with an applicability reason |
| 5 | Agent claims outside the ground truth / arguable (session not invalidated CWE-613 ×5 — 4 flagged by both tools; insecure default key ×3; Dockerfile secret copy ×2 by both tools; throttling; temp-file cleanup) | 0 | 15 + 6 | GT scope / agent reasoning | not suppressed; listed; candidates for GT adjudication |
| 6 | Same file, different line (secrets php-09 ×2: key reported at its use, not its definition; go-04 business logic) | 3 | — | location granularity | location policy (report the sink, name the source) — unchanged |
| 7 | Business-logic misses (go-04, php-06 IDOR in one run) | 2 | — | agent reasoning | parallel units + cross-unit units + coverage critic (not measured on bench4) |
| 8 | Negative-control hits (node-n03 tickets.service:44, php-n03 AccountController:38) | — | 2 | agent reasoning (criticism kept them) | criticism stage instructions (one record per root cause, concrete reasons) |
| 9 | Agent dependency claim scored on the code track (requirements.txt:1 CWE-1395) | — | 1 | scoring attribution | dependency CWEs → dependency track (evidence.track) |

## Ground-truth validity finding
The dependency ground truth was written without access to an advisory database. Scanning the exposed fixtures with the corrected adapter
reports OSV advisories for packages the author believed clean (e.g. guzzlehttp/guzzle 7.4.0, bcrypt, @nestjs/core, mongodb, laravel/framework,
anyio, starlette, certifi, idna, python-multipart). None of the 5 dependency negative controls is reported. bench5's dependency ground truth
must be checked against the advisory database before sealing, or dependency precision is not measurable.

## Cloudflare (symmetric summary)
FN 87: 44 from 5 sessions without findings.json (2 never ran because of the usage limit, 2 cut by it mid-run, 1 normal run without the
file), 25 not detected, 12 dependency (no dependency scanning), 6 granularity. FP 36: 27 own, 5 shared with Alharazin, 4 control hits.
