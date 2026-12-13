# bench6 protocol (DRAFT, not frozen, not run)

Status: **not run.** bench5 is now exposed and is used only as a diagnostic and regression set. bench6 is the next unseen measurement and
may start only when every precondition below holds. Nothing here may be changed after the seal except by a dated, logged amendment that
is made before any bench6 session starts.

## Preconditions (all required)

1. The architectural change being measured (MC-1, native `kind: vulnerability | hardening`) has passed an independent review by a
   non-implementer, with fail-before / pass-after evidence.
2. The owner has approved the source-code thresholds in `SOURCE_CODE_PRECISION.md` (or replaced them). Thresholds are never lowered
   without the owner.
3. Fixtures and ground truth are written by an author who did not implement or tune the engine, in a separate session with no access to
   the engine source, to bench1-5 results, or to this repository's tests. The ground truth labels a **hardening** track explicitly,
   in addition to code, business_logic, dependency, config, secrets and ai_agent, and lists negative controls for each track.
4. The ground truth, fixture tree hashes, this protocol and the scorer are sealed (sha256 recorded) before the first session.
   The implementer does not read fixtures or ground truth before scoring.

## Comparability (pinned)

- Upstream: Cloudflare security-audit-skill pinned at c1c8a8c1471069fb0e188eeaff69b8e8db6564a8 (MIT), installed unmodified.
- Same host, model, per-session budget, time limit, permission mode, prompt template, repository scope and toolchain for both tools.
  Differences that cannot be removed (Alharazin runs deterministic scanners; upstream does not) are stated, not hidden.
- Five fixtures, different languages/frameworks from bench1-5. Two sessions per tool per fixture (n=2 per cell), one pass.
  A session is re-run only if it is void for an infrastructure reason recorded before scoring (usage limit, crash before start);
  void sessions and re-runs are listed. No re-runs to improve a result.

## Scoring (pre-registered)

- Per-track TP / FP / FN, duplicates, control hits and unscored records, per session and per fixture, with Wilson 95% intervals.
  Aggregate = sum over scored tracks. Raw per-record listings are published with the results.
- Location match: same file, line within +-3 of the positive or an alt line. Dependency match: normalised package name.
- `kind: hardening` records are scored against the hardening track. A `hardening` record that matches a vulnerability positive is a
  **false negative** for that vulnerability track and is listed as a misclassification.
- `confirmed` without a verified trusted evidence record = unsupported confirmed (target 0).
- Unmatched records are adjudicated blind by an independent adjudicator (not the implementer) as "false" or "real but unlabelled"
  **after** pre-registered scoring; both the pre-registered and the adjudicated numbers are published, the first one is the result.

## Claims

- No superiority claim from bench6 alone: it is small, synthetic and not human-adjudicated. Any comparison is stated with its
  intervals and limits.
- Priors (bench1-5 results, protocols, raw outputs) are kept unchanged.
