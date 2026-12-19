# Alharazin Security

*Audit. Fix. Verify. Protect.*

> **DEMONSTRATION DATA — not an assessment result**

## 1. Security assessment and remediation report

> **DEMONSTRATION DATA — not an assessment result**

| Metric | Value |
|---|---|
| Project | Orchard Lane Bakery (fictional) |
| Date | `2026-12-14` |
| Data class | Demonstration data |
| Report ID | `0f6c2a51-6a7e-4d0b-9a35-2f1d3c4b5a69` |
| Completion status | **Partial** |

**Executive summary: key figures**

| Metric | Value |
|---|---|
| Total findings | 6 |
| Absent under scanner after repair (scoped) | 1 |
| Unresolved (open, approved for repair or unverified repair claim) | 4 |
| False positives | 1 |
| Confirmed (documented evidence) | 1 |
| Assessment completeness | **Partial** — Areas with no successful scanner: dependencies. |
| Before/after comparison (SDI) | Comparable: SDI delta -0.75 |

> **Completion status: Partial.** Areas with no successful scanner: dependencies. 1 coverage unit(s) were planned, in progress, blocked or deferred and were not reviewed; they are not presented as clean.

## 2. Executive summary

> **DEMONSTRATION DATA — not an assessment result**

**6 finding(s) reported within the stated scope, 4 unresolved; assessment status: Partial.**

This report covers the authorized scope listed under Assessment scope. 6 finding(s) were reported: 1 critical, 2 high, 1 medium, 1 low, 1 informational. 1 confirmed with a documented evidence record (trusted verification restricted, H-05); 4 need validation. 4 remain unresolved. Absence of a finding is not evidence that none exists; see Coverage and limitations.

| Metric | Count |
|---|---|
| Findings | 6 |
| Unresolved findings | 4 |

**Top priorities**

1. Critical: Hard-coded credential in configuration. (`f2cred0002`)
2. High: Query built from request data. (`f1sqli0001`)
3. Medium: Order note rendered without escaping. (`f3xss00003`)
4. Low: Non-cryptographic random used for a reset code. (`f4rand0004`)

## 3. Assessment scope

> **DEMONSTRATION DATA — not an assessment result**

| Metric | Value |
|---|---|
| Authorized scope | `.` |
| Excluded scope | `vendor/legacy` |
| Assessment mode | standard |
| Host platform | Unknown |
| Project version | not recorded |
| Repository ref | `0123abcd4567` |
| Baseline ref | `fedcba987654` |

## 4. Findings overview

> **DEMONSTRATION DATA — not an assessment result**

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 2 |
| Medium | 1 |
| Low | 1 |
| Informational | 1 |

| Confidence | Count |
|---|---|
| Confirmed | 1 |
| Probable | 0 |
| Needs validation | 4 |
| Not rated | 1 |

| Remediation status | Count |
|---|---|
| Open | 4 |
| Approved for repair | 0 |
| Unverified repair claim | 0 |
| Absent under scanner after repair (scoped) | 1 |
| Accepted risk | 0 |
| False positive | 1 |
| Duplicate (merged) | 0 |
| Not applicable | 0 |

## 5. Findings detail

> **DEMONSTRATION DATA — not an assessment result**

### Hard-coded credential in configuration.

- **ID:** `f2cred0002`
- **Severity:** Critical
- **Confidence:** Confirmed
- **Evidence status:** Documented
- **Remediation status:** Open
- **Scoped verification:** Not run
- **Category:** secrets · **CWE:** `CWE-798`
- **Evidence references:** `EV-0001-fixture`
- **Locations:** `config/settings.py:4`
- **Human review required:** yes · **Drift state:** Persistent

**Description:** Hard-coded credential in configuration.

**Impact:** If exploitable, this weakness could affect confidentiality, integrity or availability within the affected component. Impact is unconfirmed until validated.

**Recommended correction:** Review the reported location, apply the correction recommended by the rule, and add a regression test.

### Query built from request data.

- **ID:** `f1sqli0001`
- **Severity:** High
- **Confidence:** Needs validation
- **Evidence status:** Missing
- **Remediation status:** Open
- **Scoped verification:** Not run
- **Category:** sast · **CWE:** `CWE-89`
- **Evidence references:** none
- **Locations:** `app/db.py:12`
- **Human review required:** yes · **Drift state:** Persistent

**Description:** Query built from request data.

**Impact:** If exploitable, this weakness could affect confidentiality, integrity or availability within the affected component. Impact is unconfirmed until validated.

**Recommended correction:** Review the reported location, apply the correction recommended by the rule, and add a regression test.

### File path built from request data.

- **ID:** `f6path0006`
- **Severity:** High
- **Confidence:** Needs validation
- **Evidence status:** Missing
- **Remediation status:** Absent under scanner after repair (scoped) — Repair plan abababababababababababababababababababababababababababababababab; authorization recorded outside the tool — Re-checked with verify-repair in this run: the branch matches the ledgered patch under the authorized plan. Same-user consistency check, not tamper-proof (H-05); human review required.
- **Scoped verification:** Passed (scoped)
- **Verification scope:** REPAIR GATE ACCEPTED (scope: the 1 targeted finding(s) of this plan are absent under the configured scanner rules and the tests pass for this patch; not a security verdict on the project; code outside the scanner's rules is not checked); the agent was not isolated by this tool; human review required. Absent under scanner semgrep 1.99.0 ruleset r1, tests passing, human review required.
- **Category:** sast · **CWE:** `CWE-22`
- **Evidence references:** none
- **Locations:** `app/files.py:40`
- **Human review required:** yes · **Drift state:** Absent under scanner

**Description:** File path built from request data.

**Impact:** If exploitable, this weakness could affect confidentiality, integrity or availability within the affected component. Impact is unconfirmed until validated.

**Recommended correction:** Review the reported location, apply the correction recommended by the rule, and add a regression test.

### Order note rendered without escaping.

- **ID:** `f3xss00003`
- **Severity:** Medium
- **Confidence:** Needs validation
- **Evidence status:** Missing
- **Remediation status:** Open
- **Scoped verification:** Not run
- **Category:** sast · **CWE:** `CWE-79`
- **Evidence references:** none
- **Locations:** `web/templates/order.html:31`
- **Human review required:** yes · **Drift state:** New

**Description:** Order note rendered without escaping.

**Impact:** If exploitable, this weakness could affect confidentiality, integrity or availability within the affected component. Impact is unconfirmed until validated.

**Recommended correction:** Review the reported location, apply the correction recommended by the rule, and add a regression test.

### Non-cryptographic random used for a reset code.

- **ID:** `f4rand0004`
- **Severity:** Low
- **Confidence:** Needs validation
- **Evidence status:** Missing
- **Remediation status:** Open
- **Scoped verification:** Not run
- **Category:** sast · **CWE:** `CWE-330`
- **Evidence references:** none
- **Locations:** `app/tokens.py:8`
- **Human review required:** yes · **Drift state:** New

**Description:** Non-cryptographic random used for a reset code.

**Impact:** If exploitable, this weakness could affect confidentiality, integrity or availability within the affected component. Impact is unconfirmed until validated.

**Recommended correction:** Review the reported location, apply the correction recommended by the rule, and add a regression test.

### Unpinned dependency.

- **ID:** `f5info0005`
- **Severity:** Informational
- **Confidence:** Not rated
- **Evidence status:** Missing
- **Remediation status:** False positive — Rejected by triage: pinned by the lock file
- **Scoped verification:** Not run
- **Category:** sast · **CWE:** `CWE-1104`
- **Evidence references:** none
- **Locations:** `requirements.txt`
- **Human review required:** yes · **Drift state:** New

**Description:** Unpinned dependency.

**Impact:** If exploitable, this weakness could affect confidentiality, integrity or availability within the affected component. Impact is unconfirmed until validated.

**Recommended correction:** Review the reported location, apply the correction recommended by the rule, and add a regression test.

## 6. Remediation summary

> **DEMONSTRATION DATA — not an assessment result**

| Remediation status | Count |
|---|---|
| Open | 4 |
| Approved for repair | 0 |
| Unverified repair claim | 0 |
| Absent under scanner after repair (scoped) | 1 |
| Accepted risk | 0 |
| False positive | 1 |
| Duplicate (merged) | 0 |
| Not applicable | 0 |

| ID | Status | Approval scope | Changed locations |
|---|---|---|---|
| `f6path0006` | Absent under scanner after repair (scoped) | Repair plan abababababababababababababababababababababababababababababababab; authorization recorded outside the tool | `app/files.py` |
| `f5info0005` | False positive | none | none |

## 7. Verification

> **DEMONSTRATION DATA — not an assessment result**

| ID | Status | Verification scope | Scanners | Tests | Human review required |
|---|---|---|---|---|---|
| `f6path0006` | Passed (scoped) | REPAIR GATE ACCEPTED (scope: the 1 targeted finding(s) of this plan are absent under the configured scanner rules and the tests pass for this patch; not a security verdict on the project; code outside the scanner's rules is not checked); the agent was not isolated by this tool; human review required. Absent under scanner semgrep 1.99.0 ruleset r1, tests passing, human review required. | `semgrep 1.99.0 ruleset r1` (`1.99.0`): absent under scanner | project test command: pass; security test(s): pass | yes |

**Repair-gate results**

| Target | Location | Result | Applied to |
|---|---|---|---|
| `f6path0006` | `app/files.py:40` | Passed (scoped) | `f6path0006` |

- Repair gate result for target f6path0006 in app/files.py: REPAIR GATE ACCEPTED (scope: the 1 targeted finding(s) of this plan are absent under the configured scanner rules and the tests pass for this patch; not a security verdict on the project; code outside the scanner's rules is not checked); the agent was not isolated by this tool; human review required; applied to finding(s) f6path0006 (same id).

> Trusted verification (H-05) is restricted: the H-05 prototype is not an integrated production solution. Repair-gate results are scoped checks, not tamper-proof verification against a hostile agent running as the same user. Human review is required.

## 8. Unresolved findings

> **DEMONSTRATION DATA — not an assessment result**

| ID | Title | Severity | Confidence | Location |
|---|---|---|---|---|
| `f2cred0002` | Hard-coded credential in configuration. | Critical | Confirmed | `config/settings.py` |
| `f1sqli0001` | Query built from request data. | High | Needs validation | `app/db.py` |
| `f3xss00003` | Order note rendered without escaping. | Medium | Needs validation | `web/templates/order.html` |
| `f4rand0004` | Non-cryptographic random used for a reset code. | Low | Needs validation | `app/tokens.py` |

## 9. Coverage and limitations

> **DEMONSTRATION DATA — not an assessment result**

| Total | Completed | Failed | Skipped or deferred |
|---|---|---|---|
| 5 | 3 | 0 | 1 |

| Scanner | Version | Scope | Status |
|---|---|---|---|
| `semgrep` | `1.99.0` | `.` | Complete |

**Checked areas**

- sast

**Unchecked areas**

- no dependencies scanner ran successfully

**Limitations**

- Authorization, business-logic and design flaws (for example IDOR, missing access checks) are not detected by these scanners; they need human review or a dedicated audit.
- Scanners report what their rules know. No finding means none that these rules report, not absence of vulnerabilities.
- 1 coverage unit(s) were planned, in progress, blocked or deferred and were not reviewed; they are not presented as clean.
- Trusted verification (H-05) is restricted: the H-05 prototype is not an integrated production solution. Repair-gate results are scoped checks, not tamper-proof verification against a hostile agent running as the same user. Human review is required.
- Host agent: the coding agent ran with the host's own permissions, not isolated by Alharazin Security.
- macOS os-sandbox isolation is RESTRICTED (not complete isolation) because of the named limitations below; use the container workflow where they matter.
- path metadata (existence, size, times) is visible everywhere; contents and listings are not
- network is limited by port (TCP 443, DNS), not by destination host
- the CLI's own config/credential directory (CODEX\_HOME) is readable and writable: its login token is exposed to the reviewer process
- repository content is given inline as untrusted data; prompt injection is mitigated by fencing and instruction-file exclusion only
- resource limits: CPU time, file size and open files only; no memory or process-count limit
- cancellation: a descendant that calls setsid() survives the timeout (no subreaper on macOS); the run is then failed and reported, but the process may keep running

**Isolation:** `os-sandbox` — **RESTRICTED**

- macOS os-sandbox isolation is RESTRICTED (not complete isolation) because of the named limitations below; use the container workflow where they matter.
- path metadata (existence, size, times) is visible everywhere; contents and listings are not
- network is limited by port (TCP 443, DNS), not by destination host
- the CLI's own config/credential directory (CODEX\_HOME) is readable and writable: its login token is exposed to the reviewer process
- repository content is given inline as untrusted data; prompt injection is mitigated by fencing and instruction-file exclusion only
- resource limits: CPU time, file size and open files only; no memory or process-count limit
- cancellation: a descendant that calls setsid() survives the timeout (no subreaper on macOS); the run is then failed and reported, but the process may keep running

## 10. Security Drift Index (SDI)

> **DEMONSTRATION DATA — not an assessment result**

| Metric | Value |
|---|---|
| Before (weighted score) | 16.25 |
| After (weighted score) | 15.5 |
| Delta (SDI) | -0.75 |
| Findings counted (before) | 3 |
| Findings counted (after) | 4 |
| New | 2 |
| Persistent | 2 |
| Absent under scanner | 1 |
| Comparability | Comparable |

- SDI counts exclude 1 finding(s) rejected by triage.
- SDI values are heuristic weighted scores, not a risk rating.

### SDI method inputs

**Formula:** SDI = S(after) - S(before); S = sum over counted findings of CWE weight x severity multiplier (divided by kLOC only when lines of code are known); findings rejected by triage are not counted.

| Severity | Severity multiplier | Findings counted (before) | Findings counted (after) |
|---|---|---|---|
| Critical | 2 | 1 | 1 |
| High | 1.5 | 2 | 1 |
| Medium | 1 | 0 | 1 |
| Low | 0.5 | 0 | 1 |
| Informational | 0.2 | 0 | 0 |

| CWE | CWE weight |
|---|---|
| `CWE-22` | 2.5 |
| `CWE-330` | 1 |
| `CWE-79` | 2.5 |
| `CWE-798` | 4 |
| `CWE-89` | 3 |
| Any other CWE (default weight) | 1 |

## 11. Prioritized recommendations

> **DEMONSTRATION DATA — not an assessment result**

1. **Address 1 secrets finding(s) (CWE-798)** — Highest severity Critical; confidence Confirmed. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f2cred0002`)
2. **Address 1 sast finding(s) (CWE-89)** — Highest severity High; confidence Needs validation. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f1sqli0001`)
3. **Address 1 sast finding(s) (CWE-79)** — Highest severity Medium; confidence Needs validation. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f3xss00003`)
4. **Address 1 sast finding(s) (CWE-330)** — Highest severity Low; confidence Needs validation. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f4rand0004`)

## 12. Appendix

> **DEMONSTRATION DATA — not an assessment result**

### Methodology

Findings come from the scanners and reviews listed under Coverage. Scanner output alone never makes a finding confirmed; confirmed requires a documented evidence record. Remediation results are scoped repair-gate checks. The Security Drift Index compares heuristic weighted scores of two scans and is only comparable when scanner, version, rules and scope match.

### Evidence index

| ID | Kind | Evidence references |
|---|---|---|
| `EV-0001-fixture` | Evidence record | `EV-0001-fixture` |

### Glossary

- **Severity:** How harmful the weakness could be if exploitable; separate from confidence.
- **Confidence:** How strongly the finding is supported. Confirmed requires a documented evidence record. Not rated: confidence was not assessed (hardening notes and findings rejected by triage).
- **Remediation status:** What has been done about the finding: open, approved for repair, unverified repair claim (not accepted by verify-repair), absent under scanner after repair (scoped), accepted risk, false positive or not applicable. Separate from severity and confidence.
- **Scoped verification:** The result of the scoped repair-gate check for a finding, shown with the exact scope it covers. Not a project-wide verdict.
- **Automated evaluation:** Checks the tool runs by itself (scanner re-run, tests, patch gates). They run as the same OS user as the coding agent (RESTRICTED, H-05) and are not tamper-proof. Not a model review and not a human review.
- **Model review:** A review by an AI model. It is an independent model review only when the reviewing model is from a different model family than the author and did not see the author's reasoning; otherwise it is a separate pass of the same family. Never a human review.
- **Independent human review:** A review by a named person who did not write the change. This report records none; it is still required.
- **Repair gate:** Scoped automated checks on a patch: targeted findings absent under the configured scanner rules and tests passing. Not a project-wide verdict.
- **Absent under scanner:** The scanner no longer reports the finding with the same rules; it is not proof the weakness is gone.
- **Security Drift Index (SDI):** Difference between heuristic weighted finding scores of two comparable scans.

### Redaction

Redaction was applied before rendering (rules `alharazin-redact/1`); 0 field(s) redacted. Credentials, absolute local paths, local user and host names, e-mail addresses and phone numbers are replaced by \[REDACTED:kind\].

---

Alharazin Security · Report ID `0f6c2a51-6a7e-4d0b-9a35-2f1d3c4b5a69` · Demonstration data
