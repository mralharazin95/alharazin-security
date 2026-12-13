# Round 2 corrections: validation and repair test protocol (PROPOSED, nothing implemented)

Scope: NAT-R2-01 to NAT-R2-08. No push, token, merge, release or paid run. Every fix follows the same rule used for OWNER-R0xx: a regression test that FAILS on commit 4e71c90 (recorded in a `*_fail_before.txt`) and PASSES after the fix. A fix is "IMPLEMENTED - FIXTURE-TESTED" at most. Nothing becomes VERIFIED from these tests. Host behavior (Claude Code) is only established by an owner run.

## A. Test layers (kept separate)
1. Unit and CLI tests (Linux CI-safe, stdlib): path canonicalization, provenance, scope accounting, severity and review records, text-format parser, offline rule handling with a fake semgrep binary.
2. Scripted rehearsal on the frozen fixture (simulated, no Claude Code): the round-2 step list plus the new checks below.
3. Owner-run native round 3 (the only host evidence): same procedure as round 2 with the changes listed in section D.

## B. Per-item tests

NAT-R2-01 provenance
- T1.1 merged REPORT.md shows target, source ref (git SHA plus "(dirty)" when the tree is dirty), tree hash and scan scope for the audit run AND for each input tool run. Fail before: header shows "merged / not a git repo / n/a".
- T1.2 fixture is a git repo: SHA equals `git rev-parse HEAD`. Non-git directory: the field says `unknown (not a git repository)`, never an invented value.
- T1.3 a manual submission whose claimed `source_ref` differs from the real HEAD is reported as a mismatch in REPORT.md, not silently overwritten.
- T1.4 input document without run provenance is listed as "provenance missing".

NAT-R2-02 canonical paths
- T2.1 scan of a subdirectory (`scan ledgerlite` inside a repo) yields repo-relative paths (`ledgerlite/tools.py`). Fail before: `tools.py`.
- T2.2 manual and scanner findings for the same file and nearby line corroborate after canonicalization (dedup). Fail before: two separate findings.
- T2.3 a finding whose canonical path does not exist is flagged `file_missing` and kept (not dropped).
- T2.4 `..`, absolute, and symlink-escaping paths are refused or flagged; nested scan roots (repo/a/b scanned from repo/a) are tested.
- T2.5 Windows-style separators normalize.

NAT-R2-03 evidence completeness
- T3.1 scanner findings stay byte-identical in a `scanner_raw` block and are never suppressed.
- T3.2 a review submission (`audit-submit --kind review`) attaches the full structured evidence record to a scanner finding by finding id; unknown id is rejected; empty review fields are rejected like manual candidates.
- T3.3 a review can never set `confirmed`; evidence_status stays `unverified` without trusted evidence.

NAT-R2-04 scope enforcement
- T4.1 recon excludes SDI-Drift's own installed skills (`.claude/skills/sdi-drift*`, `.agents/skills/sdi-drift*`) and `sdi-drift-out/`; second recon run gives the same file_count as the first. Fail before: file_count rises 4 to 6 and a taint lead points at `emit_findings.py`.
- T4.2 architecture.json carries an `excluded` list with path, rule and file count; REPORT.md prints it.
- T4.3 a real target file under a similarly named directory (`skills/sdi-drift-audit-demo/`, or user code in `.claude/commands`) is NOT excluded (no silent discard).
- T4.4 `--include` / `--exclude` user options are recorded in the report.

NAT-R2-05 offline execution
- T5.1 with a fake `semgrep` on PATH that records argv and environment: registry configs (`p/...`) mark the run `network: possible (registry rules)`; local config paths mark `network: not required by configuration`.
- T5.2 `--semgrep-config PATH` pinned local ruleset: hash recorded in ruleset_hash; missing path fails closed.
- T5.3 `--disable-version-check` passed; `--metrics=off` still passed.
- T5.4 default behavior and user authorization for network scans unchanged (same default registry configs, explicit notice).
- T5.5 real semgrep offline proof (owner machine only): run with the network disabled and record success or failure. This is the only way to establish "offline"; configuration alone does not.
- Open question for the owner: whether network access occurred in round 2 cannot be shown from the report; registry configs normally download rules.

NAT-R2-06 standards and severity
- T6.1 manual findings carry `owasp_top10_2025` the same way scanner findings do. Fail before: empty for manual.
- T6.2 `severity_original` (scanner or agent estimate), `severity_reviewed`, `severity_reason` stored separately; effective `severity` rules documented; changing without a reason is rejected.
- T6.3 the CWE-to-2025 mapping table is checked against `data/owasp2025.json` for every CWE in the four round-2 findings.

NAT-R2-07 input transport
- T7.1 round-trip: the text format and JSON produce identical candidates.json bytes.
- T7.2 the text format contains no braces or quote-wrapping and is accepted by the strict parser; malformed blocks are rejected; same limits as JSON.
- T7.3 the existing JSON-on-stdin route keeps working.
- T7.4 no new broad permission is needed: still two exact command patterns.
- Needs the exact warning text and command from the owner; the cause is a hypothesis.

NAT-R2-08 hygiene
- T8.1 grep shows no SDI-Drift code writes `.DS_Store`; post-run verifier lists unexpected untracked files under "environmental noise (not created by SDI-Drift)" separately, never hiding them.
- T8.2 post-run independent hash check of fixture manifest and installed skills runs from the pristine source checkout.

## C. Regression
Full suite must stay 753+ OK with skipped=12 locally; CI gates unchanged; no gate, scanner or policy weakened.

## D. Round 3 (owner-run) changes to record
Same machine and mode as round 2 if possible; record Claude Code version and permission mode (they changed between rounds 1 and 2, so success cannot be credited to the workflow correction alone). Include a control: run the same prompt on the round-1 commit b145419 with round-2 settings if the owner wants to isolate the cause.

## E. Not covered
Detection accuracy, strict offline execution, verified remediation, Codex.
