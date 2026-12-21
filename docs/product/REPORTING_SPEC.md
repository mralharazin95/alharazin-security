# Alharazin Security — Professional Reporting Specification

Status: implementation specification, not evidence of implementation.
Release: NO-GO until mandatory gates pass. Bench7 unauthorized.
Candidate referenced by inputs: `a3f997594f7891fd7c6c3f83b9ef4434815c8fb0`.
Product: Alharazin Security — Audit. Fix. Verify. Protect.
Founder: Mahmoud J. M. Alharazin.

## 1. Principles

1. One canonical, versioned report data model feeds HTML, PDF, Markdown, JSON,
   and SARIF. Renderers never invent, recompute, upgrade, or omit findings.
2. Every format carries the same assessment identity, scope, counts, statuses,
   limitations, and certainty language. Presentation may differ; meaning may not.
3. Severity, confidence, evidence status, remediation status, and verification
   scope are separate fields and separate visual concepts.
4. No finding is `confirmed` without a documented evidence record (existing
   evidence-gate capability, matrix row 13).
5. A passed scanner, repair gate, or verification scope never means the project
   is secure. Reports state what was checked, what was not checked, and what
   remains unresolved.
6. Demonstration data is visibly and structurally separate from actual results.
7. Secrets, credentials, and unnecessary local identifiers are redacted before
   rendering, in every format, including filenames, paths, logs, metadata,
   chart labels, alt text, PDF metadata, and SARIF properties.
8. Arabic and English reports are first-class. Arabic output uses RTL layout;
   code, paths, identifiers, CWE IDs, and hashes remain LTR where appropriate.
9. Ordinary users need not understand CLI commands, SARIF, scanner config, or
   evidence schemas. Technical detail is available without blocking the summary.

## 2. Canonical report data model

Schema identifier: `alharazin-report/1`. JSON Schema is the source of truth;
HTML/PDF/Markdown/SARIF are projections. Unknown fields are preserved in JSON
under `extensions` and ignored safely by visual renderers.

```json
{
  "schema": "alharazin-report/1",
  "report_id": "uuid",
  "generated_at": "RFC3339 timestamp with timezone",
  "language": "en | ar",
  "data_class": "actual | demonstration",
  "product": {
    "name": "Alharazin Security",
    "slogan": "Audit. Fix. Verify. Protect.",
    "version": "string or null",
    "candidate_commit": "full hash or null"
  },
  "assessment": {
    "title": "Security assessment and remediation report",
    "date": "ISO date",
    "project_name": "display name, redacted if needed",
    "project_version": "string or null",
    "repository_ref": "redacted ref or null",
    "baseline_ref": "redacted ref or null",
    "authorized_scope": ["relative path or component"],
    "excluded_scope": ["relative path or component"],
    "assessment_mode": "focused | quick | standard | comprehensive | not_recorded",
    "host_platform": "claude-code | codex | gemini-cli | other | unknown",
    "completion_status": "complete | partial | failed | refused | budget_exhausted",
    "completion_detail": "plain-language explanation"
  },
  "summary": {
    "headline": "scoped, non-absolute headline",
    "executive_summary": "plain-language summary",
    "counts": {
      "total": 0,
      "by_severity": {"critical":0,"high":0,"medium":0,"low":0,"informational":0},
      "by_confidence": {"confirmed":0,"probable":0,"needs_validation":0,"informational":0},
      "by_remediation": {"open":0,"approved":0,"unverified_repair":0,"corrected":0,"accepted_risk":0,"false_positive":0,"duplicate":0,"not_applicable":0},
      "unresolved": 0
    },
    "top_priorities": ["finding_id"]
  },
  "findings": [{
    "id": "stable finding id",
    "title": "short defensive title",
    "title_label": "Arabic CWE/category label when an Arabic report's title is not Arabic, else null",
    "category": "string",
    "cwe": ["CWE-79"],
    "severity": "critical | high | medium | low | informational",
    "confidence": "confirmed | probable | needs_validation | informational",
    "evidence_status": "documented | partial | missing | not_applicable",
    "evidence_refs": ["evidence id or redacted reference"],
    "description": "what was observed and why it matters",
    "locations": [{
      "path": "relative path only",
      "start_line": 1,
      "end_line": 1,
      "component": "optional component"
    }],
    "impact": "defensive impact statement",
    "recommended_correction": "defensive correction guidance",
    "remediation": {
      "status": "open | approved | unverified_repair | corrected | accepted_risk | false_positive | duplicate | not_applicable",
      "approval_scope": "exact approved scope or null",
      "changed_locations": ["relative path"],
      "notes": "string or null"
    },
    "verification": {
      "status": "not_run | passed_scoped | failed | inconclusive | not_applicable",
      "scope": "exact checks run",
      "scanners": [{"name":"Semgrep","version":"pinned version","result":"scoped result"}],
      "tests": [{"name":"test suite","result":"pass | fail | skipped | not_run"}],
      "human_review_required": true
    },
    "first_seen": "date or null",
    "last_seen": "date or null",
    "drift_state": "new | persistent | absent_under_scanner | reopened | unknown"
  }],
  "coverage": {
    "units_total": "integer, or null when no coverage ledger was provided",
    "units_completed": "integer | null",
    "units_failed": "integer | null",
    "units_skipped": "integer | null",
    "scanners": [{"name":"string","version":"string","scope":"string","status":"complete|partial|failed|not_run"}],
    "checked_areas": ["string"],
    "unchecked_areas": ["string"],
    "limitations": ["explicit limitation"],
    "isolation": {
      "mode": "container | os-sandbox | host | unknown",
      "classification": "verified | restricted | unverified | not_applicable",
      "limitations": ["named limitation"]
    }
  },
  "security_drift": {
    "method": "SDI",
    "baseline": {"label":"before","value":null,"finding_count":null},
    "current": {"label":"after","value":null,"finding_count":null},
    "delta": null,
    "new": 0,
    "persistent": 0,
    "absent_under_scanner": 0,
    "comparability": "comparable | not_comparable | unknown",
    "comparability_notes": ["scanner, scope, rules, or evidence changes"],
    "method_inputs": {"formula": "one line", "severity_multipliers": {"high": 1.5}, "cwe_weights": {"CWE-89": 3.0},
                      "unknown_cwe_weight": 1.0, "loc_unit": 1000,
                      "components": {"before": {"finding_count": 0, "by_severity": {}, "loc_normalized": false}, "after": {}}}
  },
  "recommendations": [{
    "priority": 1,
    "title": "string",
    "rationale": "string",
    "finding_ids": ["finding_id"],
    "effort": "small | medium | large | unknown"
  }],
  "appendix": {
    "methodology": "string",
    "evidence_index": [{"id":"string","kind":"string","redacted_ref":"string"}],
    "glossary": [{"term":"string","definition":"string"}]
  },
  "redaction": {
    "applied": true,
    "rules_version": "string",
    "redacted_field_count": 0
  }
}
```

### Model rules

- `data_class` is mandatory. Missing or invalid means the report is invalid.
- Counts are derived from `findings` by one shared function and cross-checked
  before rendering; a mismatch fails generation rather than silently correcting.
- `confidence=confirmed` requires `evidence_status=documented` and at least
  one evidence reference.
- `verification.status=passed_scoped` requires non-empty `verification.scope`.
- SDI values may be null. Null renders as “not measured”, never as zero.
- If scanner, scope, rules, model, or evidence basis changed, SDI comparison is
  `not_comparable` unless a documented equivalence rule applies.
- Locations use repository-relative paths. Absolute home paths, usernames,
  hostnames, tokens, and credential values never enter the canonical model.
- Finding IDs are stable within a report and, where the engine supports it,
  across baseline/current comparisons. IDs contain no secret or local path data.

## 3. Required sections, all formats

Order is fixed so users can compare reports:

1. Cover / header: branding, title, project, date, data class, report ID.
2. Executive summary: scoped headline, counts, top priorities, completion state.
3. Assessment scope: authorized scope, exclusions, mode, host platform,
   project/version, baseline/current references.
4. Findings overview: severity and confidence tables/charts, remediation state.
5. Findings detail: one entry per finding with severity, confidence, evidence
   status, locations, impact, recommended correction, remediation, verification.
6. Remediation summary: approved scope, corrected, open, accepted risk,
   false positive, not applicable.
7. Verification: exact scope, scanners with pinned versions, tests run/skipped,
   scoped result, human-review requirement.
8. Unresolved findings: explicit list; empty state says “none in this scoped
   assessment”, never “no vulnerabilities exist”.
9. Coverage and limitations: units, scanners, checked/unchecked areas,
   isolation classification and named limitations.
10. Analysis lenses (0.6.0; written by the builder, absent only in an older
    re-rendered model): change review, AI and agent security, infrastructure,
    history lens, threat model, stated invariants, security domains,
    dependency checks. Each lens says whether its input was supplied.
11. Security Drift Index: before, after, delta, new/persistent/absent-under-
    scanner, comparability statement; the SDI evolution when three or more
    scans are given.
12. Prioritized recommendations.
13. Appendix: methodology, evidence index, glossary, redaction statement.

Partial, failed, refused, or budget-exhausted assessments still produce a
report when safe, with completion status prominent on the cover and summary.
Missing or failed units are never presented as clean.

## 4. Branding and visual design

Palette (owner identity): navy `#0A0E1A`, blue `#0050FF`, white `#FFFFFF`.
Derived tints must preserve contrast. No gold.

- Header: navy band, white wordmark “Alharazin Security”, slogan beneath or
  beside it, blue accent rule.
- Body: white background, near-navy text, blue links/headings accents.
- Severity colors are functional, not brand colors, and always paired with a
  text label and icon/shape so color is never the only signal:
  critical dark red, high red/orange, medium amber, low blue/grey,
  informational grey. Each swatch must meet contrast requirements on its
  background.
- Confidence uses text badges (Confirmed / Probable / Needs validation /
  Not rated), visually distinct from severity chips. The stored value of the last
  one stays `informational`; it is never displayed with the severity word.
- Typography: clean sans-serif with Arabic-capable fallback; monospace only for
  paths, code identifiers, hashes, and IDs. Minimum body size 11pt PDF / 16px
  HTML equivalent; line height at least 1.5 for body text.
- Tables: sticky/repeated headers, zebra rows subtle, numeric alignment,
  captions, no clipped cells. Long paths wrap or truncate with full value in
  title/appendix where safe.
- Charts: severity distribution, remediation state, SDI before/after. Every
  chart has a data table or text equivalent with identical numbers. No 3D,
  no truncated axes without explicit labels, no chart for all-zero data —
  use an explicit empty-state sentence instead.
- Accessibility: WCAG 2.2 AA target; semantic headings in order; alt text;
  keyboard-focus visible in HTML; sufficient contrast; no information by
  color alone; PDF tagged structure and reading order where the generator
  supports it, otherwise PDF is labelled as visual export and HTML/Markdown
  remain the accessible canonical reading formats.
- RTL: Arabic reports set `dir=rtl`, mirrored layout, Arabic labels; embedded
  paths/IDs/hashes wrapped LTR. Numbers and dates use unambiguous ISO forms
  in technical fields.

## 5. Format projections

### HTML
Single self-contained file by default: inline CSS, inline SVG charts, no
external requests, no JavaScript required for reading. Optional JS only for
collapsible finding detail, with all content present without JS. Print
stylesheet produces a clean A4/Letter layout. All user/project strings are
HTML-escaped. Links only to safe schemes; no `javascript:` or data-URL links
from report content.

### PDF
Generated from the same model, preferably via the HTML print layout to avoid
divergent logic. A4 default, page numbers, running header with project/date/
data class, footer with report ID. Cover, summary, tables, and charts match
HTML numbers exactly. PDF metadata contains only product, title, date, and
report ID — no username, local path, or secret. Fonts embedded or standard.

### Markdown
GitHub-flavored Markdown, same section order, tables for counts/findings,
severity/confidence as text, SDI table, limitations verbatim. No raw HTML
except where needed for RTL direction. Safe for issue trackers and pull
requests after redaction. Finding detail uses headings, not only tables, so
long text remains readable.

### JSON
Canonical model serialized with schema version, stable key order where
practical, UTF-8. This is the machine-readable source for integrations.
Validation against `alharazin-report/1` JSON Schema is mandatory in tests.

### SARIF
SARIF 2.1.0 projection for code-scanning consumers:
- `tool.driver.name = "Alharazin Security"`, version from model, rules derived
  from finding categories/CWE with help text from recommended correction.
- One result per finding location; `level` mapped from severity
  (critical/high → error, medium → warning, low/informational → note) while
  original severity/confidence/evidence/remediation/verification/SDI context
  are preserved in `properties`.
- `partialFingerprints` from stable finding ID hash; no secret material.
- Locations use relative URIs only. No absolute paths, usernames, or host data.
- SARIF is a findings interchange format, not the full report: exec summary,
  coverage, limitations, and SDI are included in run `properties` where valid,
  and the SARIF file references the companion report ID. It must not imply
  broader assurance than the canonical report.

## 6. Redaction rules

Redact before model creation where possible, and verify again before rendering:

- Credential values: passwords, tokens, API keys, private keys, session
  cookies, authorization headers, connection strings with passwords.
- Secret-bearing filenames/paths when the name itself contains a secret value.
- Absolute local paths, home directory, username, hostname, machine identifiers.
- Personal data not needed for the assessment: emails, phone numbers, IDs.
- Raw scanner output snippets containing secrets; keep only redacted evidence
  references and hashes where needed.
- Replacement marker: `[REDACTED]` plus kind where safe, e.g.
  `[REDACTED:credential]`. Never include length, prefix, suffix, or hash of a
  short secret that could aid guessing.
- Redaction applies to every field, chart label, alt text, table cell,
  filename, PDF metadata, SARIF property, and error message.
- A redaction failure blocks report generation. Partially redacted output is
  never emitted as final.
- Tests use synthetic secrets only and assert absence across all five formats.

## 7. Demonstration vs actual data

- `data_class=demonstration`: cover banner “DEMONSTRATION DATA — not an
  assessment result” on every page/section header in visual formats, watermark
  or repeated footer in PDF, filename suffix `-demo`, JSON/SARIF property set.
- Demo findings use obviously fictional project names and locations.
- Demo and actual findings never mix in one report. Aggregation tools refuse
  to combine different `data_class` values.
- Screenshots/marketing use demo reports only, labelled as demonstration.

## 8. Honest wording rules

Forbidden claims in any format, headline, chart, badge, or summary:
- “secure”, “fully secure”, “no vulnerabilities”, “guaranteed”, “certified”,
  “compliant” (unless a named external certification actually applies),
  unqualified “VERIFIED”, unqualified “ACCEPTED”, ✅ without scope.
- Parity/superiority over Cloudflare or any competitor without gated,
  independently reviewed evidence. Bench7 remains unauthorized.

Required scoped language:
- Repair gate: `REPAIR GATE ACCEPTED (scope: <exact scope>; not a security
  verdict on the project; code outside the scanner's rules is not checked;
  human review required)`.
- Scanner absence: “absent under scanner X, tests passing, human review
  required” — never “fixed” or “secure” as a project claim.
- Empty findings: “No findings were reported within the stated scope and
  coverage. Unchecked areas are listed under Coverage and limitations.”
- Isolation: macOS `os-sandbox` is `RESTRICTED` with its six named limitations
  (metadata visibility; port-not-host network; CODEX_HOME/credential exposure;
  instruction-injection only mitigated; no memory limit; setsid not contained)
  until independently verified otherwise. Container workflow is the isolated
  alternative where required.
- Trusted verification: H-05 prototype is not an integrated production
  solution. No “trusted verification” claim without enforced trust separation
  and appropriate review; affected functionality is restricted/excluded and
  the limitation is stated.
- Estimator output, if shown at all, is labelled experimental and never used
  for budget authorization.
- Headline, summary, tables, charts, and detail must communicate the same
  certainty. Criterion 8 remains open with BORDERLINE preserved; improved
  wording is tested on fresh examples and does not rewrite historical reports.

## 9. Acceptance criteria

Shared, all formats:
- [ ] Same fixture model renders all five formats; counts, IDs, statuses,
      limitations, SDI, and data class match exactly across formats.
- [ ] Schema validation passes; invalid model (missing data_class, confirmed
      without evidence, passed_scoped without scope) fails generation.
- [ ] Synthetic secret, absolute path, username, and hostname appear in no
      output, including metadata, alt text, filenames, and SARIF properties.
- [ ] Demo fixture is banner-labelled in every format; actual fixture has no
      demo banner; mixing classes is refused.
- [ ] Forbidden-claims lint passes on rendered text; scoped repair-gate and
      absent-under-scanner wording present where applicable.
- [ ] Partial/failed/budget-exhausted fixture shows completion status
      prominently and never presents missing units as clean.
- [ ] Arabic fixture renders RTL with LTR paths/IDs; English fixture LTR.
- [ ] SDI null renders “not measured”; non-comparable SDI is labelled and
      delta is not presented as improvement.

HTML:
- [ ] Self-contained, zero external requests, readable with JS disabled.
- [ ] Semantic headings, table captions, chart text equivalents, AA contrast,
      visible focus, print stylesheet paginates without clipped tables.
- [ ] Injection fixture (`<script>`, `javascript:` link) renders escaped/inert.

PDF:
- [ ] Numbers/sections match HTML; cover/summary/charts/tables present;
      page numbers and report ID footer; metadata redacted.
- [ ] Long finding text and paths do not clip or overlap; Arabic text shapes
      and orders correctly or PDF generation fails loudly for that fixture.

Markdown:
- [ ] Renders on GitHub; tables valid; long detail readable; limitations and
      unresolved sections verbatim; no raw secret/path leakage.

JSON:
- [ ] Validates against `alharazin-report/1`; round-trip preserves findings,
      counts, SDI, coverage, redaction metadata.

SARIF:
- [ ] Validates as SARIF 2.1.0; relative URIs only; severity mapping correct;
      original severity/confidence/evidence/remediation preserved in
      properties; fingerprints stable across reruns of same fixture.

Product acceptance (finite, three primary platforms):
- [ ] On Claude Code, Codex, and Gemini CLI, a controlled owned fixture goes
      Detect → Present → Approve → Fix → Verify → Report → Track SDI, and the
      generated report satisfies the shared criteria above. Platform claims
      require this evidence per platform; no compatibility claim without it.
- [ ] Failure/unsupported paths produce honest partial reports, not silence
      or false success.

## 10. Non-goals for this spec

- No new detection engine, language expansion, or architecture redesign.
- No Bench7 execution, benchmark claim, or methodology change.
- No publication, package, marketplace, main merge, or protection change.
- No signing I1–I10, no Criterion 8 approval on the owner's behalf.
- Reporting implementation must reuse existing schemas/report data; if a field
  above does not exist yet, add it to the canonical model once, not per format.

## Implementation notes

Implemented in `alharazin_security/reportmodel.py` (model builder, redaction, validation, forbidden-claims lint),
`alharazin_security/reportrender.py` (HTML, PDF, Markdown, JSON, SARIF and the `report` command) and
`alharazin_security/data/report_schema.json`. Tests: `tests/test_report_formats.py`. A fictional demonstration set
lives in `docs/product/report-demo/` (regenerate with
`python3 -B -m tests.test_report_formats --write-demo docs/product/report-demo`). Where the implementation is narrower
than or differs from the text above:

- Inputs: `sdi-findings/1` findings.json (required), an optional baseline findings.json, an optional
  `fix-check-report.json`, an optional `sdi-coverage-ledger/1`. `report --model` re-renders an existing
  `alharazin-report/1` JSON after re-validation and re-redaction. Finding `data_class` is read from the input's
  top-level (or `run.`) `data_class`, default `actual`; `--demo` requires every input to be `demonstration`.
- `confirmed`: a findings document read from a file is passed through `findings.trusted_view`, the same boundary as
  `sarif-export`, so a file's `confirmed` is shown as `needs_validation` with a note. `confirmed` reaches a report only
  from a `VerifiedDoc` (in-process `enforce_evidence`). The builder never assigns `probable`; rejected findings and
  hardening notes are `informational` confidence; rejected findings are `false_positive` with the triage reason.
  D-Q6: the triage/review record holds only free-text reasons (no structured category), so a rejection is `duplicate`
  ("Duplicate (merged)" / «مكرَّرة (مدمجة)») only when its reason reads "duplicate of [the|audit|scanner] [finding] <id>"
  and <id> is a non-rejected finding of the same findings document; any other rejection, including a duplicate of an
  unlisted or rejected finding, stays `false_positive`. `duplicate` is neither unresolved nor counted under false
  positives. A model written before this status existed gets `duplicate: 0` when re-rendered with `report --model`.
- `unresolved` counts remediation `open`, `approved` and `unverified_repair`.
- G3 repair claims: `report --fix-report` runs `repairverify.verify` (the `verify-repair` checks: ledger chain, report
  equals ledger, recomputed patch digest, branch not moved, plan fingerprint) on the fix-check report in the same
  process, with `--repo` and `--plan-sha256`. Only an accepting result maps an accepted target to `corrected` /
  `passed_scoped` (notes: "Re-checked with verify-repair in this run ... not tamper-proof (H-05); human review
  required."). Without `--repo`, without the fingerprint, or when any check fails, the finding is `unverified_repair`
  in both remediation and verification ("Unverified repair claim" / «ادعاء إصلاح غير متحقَّق منه», unresolved,
  not suppressed in SARIF), the gate entry has `result: unverified_repair`, and the note names the failed checks.
  `build_model` callers pass `fix_verification` (the verify result); without it a claim is unverified. The approval
  scope reads "Repair plan <full 64-hex fingerprint>; authorization recorded outside the tool" («خطة الإصلاح ...؛
  التفويض مسجَّل خارج الأداة») in every format (G8): the tool records the fingerprint, not who authorized it (H-05).
- G4 `report --model`: a model file was not verified in this process, so `reportmodel.distrust` shows `confirmed` as
  `needs_validation` (evidence refs dropped) and `corrected` / `passed_scoped` as `unverified_repair`, then recomputes
  counts, headline, executive summary, recommendations and the evidence index. A model written before
  `unverified_repair` existed gets `unverified_repair: 0`.
- Fix-check targets (their ids are scanner fingerprints, usually not the audit finding ids) are matched to non-rejected
  findings in tiers: same id; else same file, line within 3 and same CWE or rule; else same file and CWE. Only the best
  tier is used; a current finding wins a tie with a baseline one. Candidates are the current findings plus baseline
  findings absent from the current document: a matched absent baseline finding is added to `findings` with
  `drift_state=absent_under_scanner`, so the corrected finding is listed and counted (by `derive_counts`). Accepted:
  `corrected` / `passed_scoped`, scope = the repair-gate verdict line plus "Absent under scanner X, tests passing, human
  review required." Rejected: `approved` / `failed` with the gate failures.
- D-Q1 binding: a fix-check result applies only to the findings of the commit it graded. The findings' commits are
  `run.source_ref`, `run.report_provenance.git_head` and every `run.input_runs[].source_ref` (non-hash values are
  ignored; an abbreviated hash matches as a prefix). An accepted report applies only when every recorded commit is
  its `tip`; a rejected one when each is its `base` or `tip`. It does not apply when the report has no such commit,
  the findings record none, record another commit (for example the pre-repair base, or another copy of the
  repository) or a dirty tree, and, for an accepted target, when the best match is a finding still listed (open) in
  `--findings`. Then no finding is changed, the gate entry has `result: not_applicable`, `match: none` and the
  statement "Repair result not applicable to these findings: <reason>. ..." («نتيجة الإصلاح لا تنطبق على هذه
  النتائج: ...»). The report is still written (exit 0; the inputs are valid, only the repair claim is withheld) and
  `report` prints each such statement on stderr.
- `repair_gates` (optional top-level array, always written by the builder): one entry per fix-check target with the
  verdict, the match basis (`id | location | file_cwe | none`), the finding ids it was applied to and a statement. An
  unmatched target still appears ("Repair gate result for target <id> in <file>: <verdict>, not matched to a listed
  finding."); Verification says "no check was run" only when no finding was verified and no gate entry exists. SARIF
  carries the array under run `properties.repair_gates`.
- `drift_state` follows the SDI snapshots: non-rejected findings are compared with non-rejected baseline ids; rejected
  findings (outside SDI) with every baseline id. When rejected findings exist, the SDI notes say how many SDI excludes.
- SDI uses `core.score`/`core.analyze` on `findings.to_snapshot`: `value` is the heuristic weighted score, `delta` the
  SDI step, `new` includes reintroduced findings, and a scan-scope change adds a non-comparable note to the core
  comparability reasons. The core reasons include the engine version (`run.sdi_drift`, D-Q4): a different (or
  one-sided) engine version is "engine version changed (a -> b)", not comparable, like scanner version and ruleset.
  Without a baseline the current score is shown, the rest is null ("not measured") and
  comparability is `unknown`.
- Completion: `failed` when no scanner completed; `partial` when any scanner did not complete, a required scanner is
  missing, a category had no successful scanner, or ledger units remain planned/in progress/blocked/deferred.
  `refused` and `budget_exhausted` are set only by the Python API (`completion=`). Ledger mapping: completed =
  covered + candidate, failed = blocked, skipped = deferred + out_of_scope.
- `assessment_mode` is never defaulted (acceptance C10): `report --mode`, else the `--coverage` ledger profile (`deep`
  maps to `comprehensive`), else the findings `run.assessment_mode` / `run.profile`, else (CLI, no `--coverage`) the
  `profile` of a `coverage-ledger.json` beside `--findings` (that key only, read as data), else `not_recorded`.
  `report --host-platform claude-code|codex|gemini-cli|other` (default `unknown`) and `--project-version` set those
  fields. With `--repo` and no `--project-name`, the project name is the checkout directory's basename (never a path);
  with `--repo` and no `--project-version`, a plain version string is read as data from its `pyproject.toml`
  (`[project]` / `[tool.poetry]` `version = "..."`), `package.json` (`version`) or `setup.cfg` (`[metadata] version`):
  no code is executed, `attr:` / `file:` / dynamic versions are not resolved, each file is capped at 256 KiB and a
  symlink or non-regular file is not read; otherwise "not recorded"; `candidate_commit` stays null. `repository_ref` / `baseline_ref` come from each document's `run.source_ref`,
  else `run.report_provenance.git_head`, else `run.input_runs[].source_ref` (a full hash is shortened to 12).
  `report --repo <dir>` reads only `git rev-parse --short HEAD` and `--abbrev-ref HEAD` (hardened `provenance._git`: no
  repository hooks or fsmonitor, no global/system config, 20 s timeout) and records `<branch>@<short>`; if the document
  records a different commit, that commit is kept and the HEAD is shown beside it. No path is recorded.
- Isolation: `--isolation` sets the mode. With a fix-check report and no flag the mode is `host` (`unverified`), or
  `container` when the report shows the agent boxed (`sandbox.scope.agent` with `effective=docker`).
  `container` is recorded as `unverified` because the report does not verify it. `os-sandbox` is `restricted` and
  lists `reviewiso.RESTRICTIONS` verbatim, in `coverage.isolation` and in `coverage.limitations`. With a fix-check
  report whose agent was not boxed, `coverage.limitations` states that the coding agent ran with the host's own
  permissions, not isolated by Alharazin Security, whatever `--isolation` says. The H-05 restriction statement is
  always included. The macOS reviewer isolation is always stated (acceptance C10): with `os-sandbox`, the RESTRICTED
  line and `reviewiso.RESTRICTIONS`; otherwise the fixed line "No reviewer ran in the macOS os-sandbox in this
  assessment; where it is used it is RESTRICTED (not complete isolation)." (Arabic in an Arabic report).
- Arabic (D13): every fixed label, heading, table header, status word and product sentence is Arabic, including the
  six `reviewiso.RESTRICTIONS`, category names and coverage-gap sentences. Engine text that must stay verbatim (the
  repair-gate verdict, tool notes, gate failures, the fix-check agent-isolation line, engine comparability reasons,
  triage reasons, identifiers) is quoted inside an Arabic sentence as a `code span`: the model string carries it
  between backticks (`reportmodel.verbatim`) and HTML/Markdown show it as left-to-right code. English reports are
  unchanged. Finding titles and descriptions are the audit's own text; when an Arabic report's title has no Arabic
  script, `title_label` holds an Arabic label from the CWE (`reportmodel.CWE_AR`) or the category, shown before the
  title. The brand wordmark and slogan stay as the brand. The "Demonstration data" banner stays bilingual.
- Coverage units: `report` reads `coverage-ledger.json` beside `--findings` (written there by `audit-report`) when
  `--coverage` is not given: regular file only, no symlink, 16 MiB cap, schema `sdi-coverage-ledger/1`; it gives the
  unit counts and the assessment mode. Without a ledger the four `units_*` fields are null and the report says
  "Coverage ledger not provided" (Arabic equivalent) instead of a table or chart; zeros mean a ledger with zero units.
- SDI method inputs (`security_drift.method_inputs`): the one-line formula, the severity multipliers and the CWE
  weights of the counted findings read from `core.Weights()` (`weights.py`, never restated in the report code), the
  default weight for other CWEs, `loc_unit`, and per side the counted findings by severity and whether kLOC
  normalization applied. HTML and Markdown show them as two tables; JSON and SARIF carry the object as data.
- After a repair (D16), `audit-report --scan <findings.json>` merges a scan produced for the current tree (a stale one
  is refused with exit 2, nothing written). Without `--scan` it reads `sdi-drift-out/findings.json` (or the external
  run directory) first, then the out-dir's parent and the out-dir itself, taking a document there only when it is a
  `scan` output bound to this tree by `input_hash` (an earlier audit-report output is never taken).
- Redaction (`alharazin-redact/1`): `secretscan.FORMATS`, PEM private-key blocks, keyword=value credentials that
  contain a digit, URL credentials; the home directory and absolute paths under common local roots; the local
  username and hostname (whole word, at least 3 characters); e-mail addresses; phone numbers in `+` international
  form only. National-format phone numbers and other personal identifiers are not detected. Every rendered output
  (PDF raw bytes and Flate streams included) is checked again; any hit refuses the whole run and writes nothing. For
  HTML the check treats raw `<` and `>` (markup only, since user text is escaped) as separators, so a title ending in
  "token." next to `</h3>` is not read as a keyword=value credential.
- The forbidden-claims lint runs on a copy of the model in which user-sourced narrative (finding text, project name,
  recommendation titles) is replaced by placeholders, so quoted scanner text (for example "set the Secure flag")
  is not read as a report claim. Scanner text itself is not linted.
- HTML has no JavaScript at all (no collapsible detail) and a restrictive CSP meta tag. Markdown escapes user text
  with backslashes; Arabic Markdown is wrapped in `<div dir="rtl">`.
- PDF: printed from the same HTML by a headless Chromium-family browser (temporary profile, host resolution
  disabled, timeout). The Info dictionary keeps only Title (product, report title, date, report ID) and the dates;
  Creator/Producer are blanked in place. Chrome emits a structure tree, but reading order was not independently
  verified, so the PDF is labelled a visual export. Without a browser the result is `PDF toolchain unavailable`
  and the command exits 4; other formats are still written.
- SARIF: one run; rule id is `category/CWE`; `uriBaseId` `SRCROOT`; `executionSuccessful` is false for failed,
  refused and budget-exhausted assessments, true with a warning for partial ones; fingerprint is
  `sha256(finding id)[:32]`. `message.text` is the description alone when it already starts with the title (G7),
  else "title. description". D-Q7: `corrected`, `false_positive` and `duplicate` results carry
  `suppressions: [{kind: external, status: accepted, justification}]` (the `sarif-export` helper), and
  `baselineState` follows `drift_state` (`new`, `persistent` -> `unchanged`, `absent_under_scanner` -> `absent`).
- JSON Schema: `additionalProperties` is false everywhere except `extensions`, which the builder never writes.
  `report_id` is a random UUID unless one is given.
- Estimator output is not included in reports.
- Output file names are `alharazin-report[-demo].{html,pdf,md,json,sarif}`.

### Analysis lenses and SDI evolution (0.6.0, WP-R)

- `lenses` (top-level, schema-checked; `reportmodel.build_lenses`) presents existing outputs as recorded; nothing is re-analysed.
  Inputs (`report` flags): `--recon` (`sdi-architecture/1` architecture.json: `ai_analysis`, `threat_model`, `stated_invariants`,
  `infra_checks`), `--threat-model-review` (`threat-model review --json`: status valid/stale/refused, sha256, stale references,
  unlisted entry points), `--history` (`alharazin-history/1`), `--diff-review` (`alharazin-diff-review/1` review.json),
  `--orchestration` (`alharazin-orchestration/1`; domains via `unitreview.class_coverage`), and from `--findings` itself the
  infrastructure findings of `alharazin-infra` and the dependency coverage gaps (`dependency_*` kinds or category `dependencies`)
  with the dependency scanners' status. An input of the wrong schema, or of the other data class, is refused (exit 2, nothing written).
- Eight lenses, each `status: provided` or `not_supplied` (the threat model also `valid | stale | refused | not_provided | rejected |
  too_large`); a lens without input is listed as "Input not supplied (not checked in this report)", never as an empty clean section.
  Infrastructure lists vulnerability candidates and hardening notes (no severity column) in separate tables. Stated invariants use
  "No violation found (not a proof)", "Violated (candidate, needs validation)" and "Not checkable"; nothing is called proven. The change
  review is labelled a model review plus lexical lenses, not a human review. Items are capped at 50 per list.
- Engine and model text in a lens (rule titles, summaries, reasons, gaps) is quoted verbatim in an Arabic report (`verbatim`); the
  Arabic AI titles come from the engine's `title_ar`. The claims lint judges a copy with that input text replaced (`lint_copy`).
- Text is cut only at whitespace (`reportmodel._clip`, also used for finding titles) so redaction, which runs on the finished model,
  never sees half a credential, path or host name.
- `security_drift.evolution`: with `--series` (earlier findings documents, oldest first) the scans `series + baseline + current` (three
  or more) are scored with `core.analyze`: per point the weighted score, counted findings, delta from the previous scan, new (with
  reintroduced), reintroduced, absent under scanner and the reasons a step is not comparable (core reasons or a scan-scope change).
  A non-comparable step has `delta: null` (`finalize` nulls it, `validate_model` refuses otherwise); the last point equals the current
  score. HTML/PDF/Markdown show a table and a bar chart under the SDI section; JSON and SARIF carry the array in `security_drift`.
- SARIF carries the lenses under run `properties.lenses`. HTML: section id `s-lens` between `s9` and `s10`; Markdown numbers it 10
  and moves SDI, recommendations and appendix to 11-13 (an older model without lenses keeps 10-12).
- Semantic consistency is tested by extracting the same facts (counts per severity and remediation state, finding ids and severities,
  unchecked-area count, dependency gap kinds, SDI and evolution values, lens identifiers and statuses, threat-model sha256, uncovered
  domains) from HTML, Markdown, JSON and SARIF and, on macOS, identifiers and evolution values from the PDF text
  (`tests/test_v060_reports.py`); the English and Arabic models carry the same facts.

### Presentation and honesty invariants (owner review 2026-12-14, 0.5.0rc1)

- First-page executive figures: `summary.overview` (schema optional, always written; `finalize` recomputes it with
  `reportmodel.executive_overview` and `validate_model` refuses a model whose overview differs). Fields:
  `total_findings`, `corrected_scoped` (remediation `corrected`), `unresolved` (`open` + `approved` + `unverified_repair`),
  `false_positives`, `confirmed_with_evidence` (confidence `confirmed`), `assessment_completeness` {`status`,
  `reason` = first sentence of `completion_detail`} and `sdi_comparison` {`status`: `comparable` | `not_comparable` |
  `no_baseline`, `delta` (only when comparable, else null), `reason` (first comparability note, or the no-baseline
  sentence)}. HTML/PDF show it as the table "Executive summary: key figures" in section 1 (page 1), Markdown right
  after the section-1 table, SARIF under run `properties.executive_overview`.
- Labels: Severity, Confidence, Remediation status, Scoped verification are four separate labelled lines in every
  finding detail; the verification status word stands alone and the scope (repair-gate verdict, H-05 text) is on its
  own "Verification scope" line. Confidence `informational` displays as "Not rated" / «غير مُقدَّر».
- Completeness: `complete` requires every scanner complete, no category gap, no open ledger unit and a coverage
  ledger. Without a ledger the status is `partial` with the reason "Coverage ledger not provided ...". A
  `completion="complete"` override of an incomplete assessment raises `ReportError`; `validate_model` refuses
  `complete` with a scanner that did not complete or without coverage units (also for `report --model`).
- SDI: a non-comparable or baseline-less SDI carries `delta: null` in the model (and so in JSON and SARIF); `finalize`
  nulls it and `validate_model` refuses a non-null delta that is not comparable. The SDI table shows "Not comparable"
  in the delta cell and no before/after chart is drawn; the first page says "Not comparable: <reason>" or "No
  baseline". Before/after weighted scores remain in the table as method inputs.
- Forbidden-claims lint also has Arabic patterns, matched on text without diacritics, whole words only: آمن (secure),
  مضمون / نضمن / ضمان (guaranteed), خالٍ من الثغرات / لا توجد ثغرات (no vulnerabilities), ثغرة حقيقية (unvalidated
  finding called real), معتمد (certified), متوافق (compliant). أمني, اعتماد, مضمَّن and يتضمن are not matched.
- Arabic typography: Modern Standard Arabic terms used consistently: الشدة (severity), الثقة (confidence), حالة المعالجة
  (remediation status), التحقق المحدود النطاق (scoped verification), "محدود النطاق" for scoped, إنذار كاذب (false
  positive), غير ظاهر تحت الماسح (absent under scanner, same wording as the skills). Arabic comma «،» and semicolon
  «؛» in product lists; Latin digits throughout (no Arabic-Indic digits); counts in sentences are given as
  "label: N" to avoid number-noun agreement errors; IDs, hashes, paths and engine text stay in LTR code spans; a signed
  number is isolated LTR (`<bdi dir="ltr">` in HTML, U+2066/U+2069 in Markdown).
