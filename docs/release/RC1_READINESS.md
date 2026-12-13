# Release candidate 1 — readiness (2026-12-12)

**Decision: NO-GO.** Nothing is published, merged to `main`, released or deployed. This page indexes what a reviewer needs.

| Item | Where |
|---|---|
| Candidate code | branch `hardening/rc1` (local); the same tree is on the public CI branch `ci/linux-verify-20261212` |
| Security model | `SECURITY.md`, `THREAT_MODEL.md`, `docs/security/TRUSTED_RUNNER_THREAT_MODEL.md`, `docs/security/CI_SUPPLY_CHAIN.md` |
| Compatibility matrix | `docs/product/PLATFORM_MATRIX.md` (verified / documented / blocked per host), `docs/product/COMPATIBILITY_MATRIX.md` |
| Parity matrix | `docs/architecture/CLOUDFLARE-PARITY-MATRIX.md`, `docs/remediation/CLOUDFLARE_PARITY.md` |
| Benchmark report | acceptance evidence `hardening/09-benchmark/` (protocol, frozen scorer, raw runs, summary, post-hoc analysis) |
| Coverage matrix | ASVS coverage files produced per audit (`asvs-coverage.json`, `asvs-5.0.0-coverage.json`) |
| Install | `docs/release/INSTALL.md` |
| Reproducible artifact | wheel built twice from `git archive` with `SOURCE_DATE_EPOCH`: identical sha256 (acceptance `hardening/11-release/wheel-sha256.txt`) |
| Independent review package | the diff `2298b92..hardening/rc1`, the tests named in the hardening report, two AI reviews (Codex, Claude) with PoCs and the fixes; **a human security review has not happened yet** |
| Evidence manifest | acceptance `hardening/hardening-evidence.SHA256SUMS` |

## Why NO-GO
1. Held-out benchmark below the pre-registered targets (recall 0.753, precision 0.298 as run; 0.630 for code findings only).
2. No human security review of the runner, the proxy changes and the triage rules.
3. Only two hosts are verified end to end.
4. Transitive dependencies are not hash-locked.
5. The visual redesign is postponed by decision, not done.
