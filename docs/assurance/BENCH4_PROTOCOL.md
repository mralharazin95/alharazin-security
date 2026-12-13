# bench4 — protocol (pre-registered 2026-12-12T21:41:12Z, before any run; the implementer has not opened fixtures or ground truth)

- **Fixtures:** 5 apps by an independent author (Python/FastAPI, TypeScript/NestJS, Go/Gin, Ruby/Rails, PHP/Laravel). Seal: BENCH4_SEAL.txt
  (ground truth sha256 ab0f3227…). Tree hashes re-checked before each run; a mismatch voids the run.
- **Tracks scored:** code, business_logic, dependency, config, secrets, ai_agent (44 positives, 35 negatives).
- **Compared:**
  - Alharazin Security at **46f311091316881baf9522734f7f46842aa0b174** (generalization/rc2; detached worktree `~/alharazin-wt-bench4`, venv from
    `git archive`).
  - Cloudflare security-audit at **c1c8a8c** (20 files verified identical to upstream).
- **Conditions:** identical to bench3 (Claude Code headless, claude-opus-5-5, $4 cap, 45 min, same tools, prompt template, `--add-dir` output
  outside the fixture, fresh copy + git per run); 3 runs per tool per fixture = 30 sessions; at most 3 in parallel; existing subscription only.
- **Extraction:**
  - Alharazin: `OUT/audit/findings.json` `findings` with verdict != rejected (rejections by the criticism stage keep their reason in the file
    and are not counted as reported).
  - Cloudflare: `OUT/findings.json`, sink location from the trace.
- **Matching (score_tracks.py + score_bench4.py, sha256 in BENCH4_PROTOCOL.sha256):**
  - Location tracks: same file and line within ±3 of `line`/`alt_lines`.
  - Dependency: same normalised package name, or, for a record without a package, the manifest file and line.
  - Duplicates are neither TP nor FP. Unmatched records are FP of the track they were reported as; a negative-control hit is an FP.
  - Absolute trial paths only are stripped (the bench3 S1 path defect is not repeated).
- **Metrics:** per track and aggregate; TP/FP/FN, precision, recall, F1, Wilson 95% CI; unsupported confirmed claims; cost; time; runs without
  a report; runs that changed the repository.
- **Targets (unchanged, owner's):** precision, recall and F1 ≥ 0.95; zero unsupported confirmed; no high-risk degradation. Misses are
  reported as misses.
- **No superiority claim:** n=3 per cell, synthetic fixtures, no human adjudication.
