# Pre-registered acceptance criteria for the 21 "IN" rows (verification cycle, 2026-12-13 22:51 directive)

Written and committed BEFORE any verification test or acceptance run of this cycle (the commit that adds this file is the proof of order).
Baseline: local 7f3246f, CI 39d8742 (run 49152262579), main 8a51c7f. Cloudflare reference: b76cf16 (text only).

## Promotion rule (applies to every row)
A row moves from IN (implemented, not independently verified) to **FV** only when ALL of these hold, each with an evidence path:
- **P** positive test(s) named below pass on the candidate commit;
- **N** negative test(s) named below pass (the capability refuses, flags or stays open where it must);
- **G** genuine integrated execution: the capability ran inside the conversational acceptance run of this cycle (Claude Code and/or
  Codex as named), on the candidate commit, and its output is in the evidence tree with the criterion below met;
- **R** independent review: the final Codex verification round on the candidate commit reports no open High or Medium defect in the code
  of this row (Low findings are listed, not blocking), and states the row's claim was checked.
Unit tests alone never promote. A row that meets P, N and G but not R stays IN with "functionally verified, review open". Human review
(REV-2, I1–I10) is separate and stays OPEN for every row: FV means functionally verified by tests, genuine execution and an AI review,
never human-certified. A row whose criterion fails is reported as failed, with the evidence, and keeps or lowers its status.

| Row | Capability | Cloudflare b76cf16 | P (positive) | N (negative) | G (genuine integrated) |
|---|---|---|---|---|---|
| 4 | threat-model consumption | THREAT-MODEL.md | a provided THREAT_MODEL.md reaches every packet (hash + excerpt) | hard-linked/symlinked/secret file is not read; absent file recorded "not provided" | acceptance fixture ships a threat model; packets in the run carry its sha256 |
| 6 | advise before spend | advise.cjs | `orchestrate estimate` reports min/expected/max invocations by stage, tokens and wall ranges, and a budget | estimate never omits a profile stage; execution refuses to exceed the authorized cap | the conversational run shows the estimate to the user BEFORE any reviewer starts, and the measured table after; expected within ±25% of actual on the validation configurations |
| 7 | deterministic planner + packets | plan-units.cjs | same input -> same units and packet hashes; packets hold only context files | secret/linked/hard-linked/oversized own files -> context_incomplete, never in a packet | acceptance run plans with no error; every reviewed unit has a packet hash echoed by its reply |
| 8 | parallel read-only reviewers | run-agents.cjs | real child processes overlap (timing) | failure/timeout/malformed/budget/cancel never clean; workspace modification rejected | Codex reviewers launched in parallel by the orchestrator in the acceptance run; Claude reviewers through host-dispatch |
| 9 | two-pass reviewer / critic | candidate-rules.md | critic can dispute and add missed findings | contradictory or same-model critic not counted as independent agreement | every reviewed unit of the acceptance run has a critic verdict from the other model family |
| 11 | framework-defaults injection | FRAMEWORK-DEFAULTS.md | each of 12 frameworks: inherited/present/overridden/disabled/ineffective/installed | framework presence alone never "present"; declared or imported package never "present" | acceptance fixture's framework matrix appears in packets with file/line evidence only |
| 12 | merge + contract validation | merge-units.cjs | valid reply -> reviewed state | every contract violation -> malformed; missing reply -> not_run | acceptance run's coverage accounting lists every unit's state; no invalid reply counted clean |
| 15 | cross-unit pass | cross-unit.md | interacting units with a candidate produce a cross-unit unit | no unit when no candidate or same class/boundary | cross-unit units built and reviewed in the acceptance run (comprehensive profile) |
| 16 | lifecycle pass | lifecycle-*.md | reset-token reuse fixture is flagged and reviewed | resource with complete lifecycle produces no flag | lifecycle units reviewed in the acceptance run find the fixture's lifecycle weakness |
| 17 | entry-point peer-outlier | entry-*.md | unprotected peer route flagged | all-protected group produces nothing | entry unit reviewed in the acceptance run finds the unauthenticated route |
| 18 | variant search | variant.md | one unit per weakness group with other call sites | literal-only calls never leads; similar syntax not reported without context | variant units reviewed; reviewer decisions recorded per location |
| 19 | history / differential | cross-unit --history | base..head selects only affected units through trusted git; drift lists introduced/not seen | git option injection refused; non-UTF-8/CR names exact | acceptance run includes a differential plan on a two-commit fixture |
| 20 | stated invariants | UNIT-REVIEW.md | `.sdi-invariants.json` must_check_before_call and tenant_column violations reported | compliant code produces none | acceptance fixture ships an invariant spec; its violation is a lead unit reviewed in the run |
| 21 | chain step | chain.md | link evidence for every link -> supported-links (never confirmed) | missing/whitespace evidence -> speculative; capped pairs recorded | chain units reviewed; statuses recorded |
| 22 | dependency OSV + paths + reachability | scan-deps.cjs | direct/transitive, paths (npm, pip-compile, Poetry, Cargo, Go graph file, Maven/Gradle tree), reachability levels | no path without graph evidence; ambiguous edges dropped; unknown/not_analysed explicit | acceptance fixture with a lockfile: dependency records with relationship and paths in the report (scanner run where installed) |
| 26 | repeated-run merge / agreement | final-report --also | correlate keeps every reporter; audit-correlate "k of N" | rejected records not counted | acceptance run correlates both models' reports |
| 32 | final report with gaps header | final-report.cjs | REPORT.md lists states, open units, groups, chains, estimate vs measured, limits | open units never hidden; coverage complete only when nothing open | acceptance REPORT.md produced and read back to the user in plain words |
| 35 | secret detection with context | guidance | formats + context + redaction; history on request | near misses not reported; values never stored or printed; paths redacted | acceptance fixture with synthetic secrets scanned; output contains no value |
| 38 | business logic | lifecycle/entry guidance | invariants + lifecycle + entry passes on fixture | compliant fixture silent | as 16, 17, 20 |
| 44 | install simplicity | copy one folder | lite profile installs one skill; update replaces only shipped versions; check reports readiness | edited/foreign/linked folders kept; nothing outside skill folders | the acceptance run starts from `install.py --profile lite` into a fresh HOME |
| 47 | cost/time estimation | measured tables | as 6 | as 6 | as 6 (estimated vs measured vs quota reported separately) |
