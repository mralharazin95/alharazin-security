# Benchmark methodology (generalization round)

## Tracks
`code`, `business_logic`, `dependency`, `config`, `secrets`, `ai_agent` are scored separately; `evidence_confirmed` (records labelled
confirmed, and whether verified evidence backs them) and `verified_remediation` (fix-check / runner end-to-end, GX) are reported
separately and never mixed into detection precision.

## Matching and scoring (`score_tracks.py`)
- Location tracks: same repository-relative file and line within ±3 of the ground-truth `line` or any `alt_lines`.
- Dependency: same normalised package name (or, for a record without a package, the manifest file and line).
- Each positive counts once (TP); further matches are duplicates (neither TP nor FP).
- An unmatched record is attributed to the track it was **reported as** (category/tool; for code records a business-logic CWE group means
  business_logic). It is an FP of that track only if the benchmark has ground truth for that track; otherwise it is **unscored** — counted
  and listed, never dropped, never called a false positive. A record on a negative control is an FP and a control hit.
- Metrics per track and aggregated over scored tracks: TP/FP/FN, precision = TP/(TP+FP), recall, F1, Wilson 95% intervals, sample sizes.
- Paths: only absolute trial prefixes are stripped (bench3's pre-registered scorer also cut repository paths containing a `repo/` folder —
  defect S1; corrected post-hoc, original preserved).

## Sets
| Set | Status | Use |
|---|---|---|
| bench2 (LedgerLite, B4B composites) | development | tuning allowed |
| bench3 (4 apps, independent author) | **exposed** after the hardening round | diagnosis and regression only; never again called held-out |
| bench4 (5 apps, 6 tracks, independent author, sealed before any change of this round was evaluated) | held-out for this round | one measurement; any later tuning makes it exposed |

## Rules
Protocol, scorer and fixtures are frozen (hashes recorded) before any run; the implementer does not open a sealed ground truth before
scoring; targets are the owner's (P/R/F1 >= 0.95, zero unsupported confirmed, no high-risk degradation) and are never lowered without the
owner; misses are reported as misses; post-hoc views are labelled and never replace the pre-registered numbers; no superiority claim without
an independent review and larger samples.
