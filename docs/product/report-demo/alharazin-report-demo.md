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
| Total findings | 8 |
| Absent under scanner after repair (scoped) | 1 |
| Unresolved (open, approved for repair or unverified repair claim) | 6 |
| False positives | 1 |
| Confirmed (documented evidence) | 1 |
| Assessment completeness | **Partial** — Areas with no successful scanner: dependencies. |
| Before/after comparison (SDI) | Comparable: SDI delta +1.25 |

> **Completion status: Partial.** Areas with no successful scanner: dependencies. 1 coverage unit(s) were planned, in progress, blocked or deferred and were not reviewed; they are not presented as clean.

## 2. Executive summary

> **DEMONSTRATION DATA — not an assessment result**

**8 finding(s) reported within the stated scope, 6 unresolved; assessment status: Partial.**

This report covers the authorized scope listed under Assessment scope. 8 finding(s) were reported: 1 critical, 3 high, 1 medium, 2 low, 1 informational. 1 confirmed with a documented evidence record (trusted verification restricted, H-05); 5 need validation. 6 remain unresolved. Absence of a finding is not evidence that none exists; see Coverage and limitations.

| Metric | Count |
|---|---|
| Findings | 8 |
| Unresolved findings | 6 |

**Top priorities**

1. Critical: Hard-coded credential in configuration. (`f2cred0002`)
2. High: Query built from request data. (`f1sqli0001`)
3. High: pull\_request\_target checks out the pull request head (`i1gha00007`)
4. Medium: Order note rendered without escaping. (`f3xss00003`)
5. Low: Non-cryptographic random used for a reset code. (`f4rand0004`)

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
| High | 3 |
| Medium | 1 |
| Low | 2 |
| Informational | 1 |

| Confidence | Count |
|---|---|
| Confirmed | 1 |
| Probable | 0 |
| Needs validation | 5 |
| Not rated | 2 |

| Remediation status | Count |
|---|---|
| Open | 6 |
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

### pull\_request\_target checks out the pull request head

- **ID:** `i1gha00007`
- **Severity:** High
- **Confidence:** Needs validation
- **Evidence status:** Missing
- **Remediation status:** Open
- **Scoped verification:** Not run
- **Category:** iac · **CWE:** `CWE-829`
- **Evidence references:** none
- **Locations:** `.github/workflows/ci.yml:9`
- **Human review required:** yes · **Drift state:** New

**Description:** pull\_request\_target checks out the pull request head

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

### Container runs as root (no USER instruction)

- **ID:** `i2dock0008`
- **Severity:** Low
- **Confidence:** Not rated
- **Evidence status:** Missing
- **Remediation status:** Open
- **Scoped verification:** Not run
- **Category:** iac · **CWE:** `CWE-250`
- **Evidence references:** none
- **Locations:** `deploy/Dockerfile:1`
- **Human review required:** yes · **Drift state:** New

**Description:** Container runs as root (no USER instruction)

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
| Open | 6 |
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
| `i1gha00007` | pull\_request\_target checks out the pull request head | High | Needs validation | `.github/workflows/ci.yml` |
| `f3xss00003` | Order note rendered without escaping. | Medium | Needs validation | `web/templates/order.html` |
| `f4rand0004` | Non-cryptographic random used for a reset code. | Low | Needs validation | `app/tokens.py` |
| `i2dock0008` | Container runs as root (no USER instruction) | Low | Not rated | `deploy/Dockerfile` |

## 9. Coverage and limitations

> **DEMONSTRATION DATA — not an assessment result**

| Total | Completed | Failed | Skipped or deferred |
|---|---|---|---|
| 5 | 3 | 0 | 1 |

| Scanner | Version | Scope | Status |
|---|---|---|---|
| `semgrep` | `1.99.0` | `.` | Complete |
| `alharazin-infra` | `0.6.0` | `.` | Complete |

**Checked areas**

- iac
- sast

**Unchecked areas**

- no dependencies scanner ran successfully
- 3 package(s) from a private registry were not sent to a public vulnerability database
- osv-scanner reported an error for poetry.lock

**Limitations**

- Authorization, business-logic and design flaws (for example IDOR, missing access checks) are not detected by these scanners; they need human review or a dedicated audit.
- Scanners report what their rules know. No finding means none that these rules report, not absence of vulnerabilities.
- 1 coverage unit(s) were planned, in progress, blocked or deferred and were not reviewed; they are not presented as clean.
- Trusted verification (H-05) is restricted: the H-05 prototype is not an integrated production solution. Repair-gate results are scoped checks, not tamper-proof verification against a hostile agent running as the same user. Human review is required.
- Host agent: the coding agent ran with the host's own permissions, not isolated by Alharazin Security.
- macOS os-sandbox isolation is RESTRICTED (not complete isolation) because of the named limitations below; use the container workflow where they matter.
- path metadata (existence, size, times) is visible outside the users folder, the mounted volumes and the home directory (system and temporary locations); inside them only for the allowed roots and their parent folders; contents and listings are not visible
- network is limited by port (TCP 443, DNS), not by destination host
- the CLI's own config/credential directory (CODEX\_HOME) is readable and writable: its login token is exposed to the reviewer process (its configuration, instruction, rules, prompts, skills and hooks files are not writable)
- repository content is given inline as untrusted data; prompt injection is mitigated by fencing and instruction-file exclusion only
- resource limits: CPU time, file size, open files and process count (the user's processes at start plus a fixed margin, counted per user by macOS); no memory limit (macOS refuses an address-space or data limit)
- cancellation: a descendant that calls setsid() survives the timeout (no subreaper on macOS); the run is then failed and reported, but the process may keep running, still under the same sandbox profile and limits

**Isolation:** `os-sandbox` — **RESTRICTED**

- macOS os-sandbox isolation is RESTRICTED (not complete isolation) because of the named limitations below; use the container workflow where they matter.
- path metadata (existence, size, times) is visible outside the users folder, the mounted volumes and the home directory (system and temporary locations); inside them only for the allowed roots and their parent folders; contents and listings are not visible
- network is limited by port (TCP 443, DNS), not by destination host
- the CLI's own config/credential directory (CODEX\_HOME) is readable and writable: its login token is exposed to the reviewer process (its configuration, instruction, rules, prompts, skills and hooks files are not writable)
- repository content is given inline as untrusted data; prompt injection is mitigated by fencing and instruction-file exclusion only
- resource limits: CPU time, file size, open files and process count (the user's processes at start plus a fixed margin, counted per user by macOS); no memory limit (macOS refuses an address-space or data limit)
- cancellation: a descendant that calls setsid() survives the timeout (no subreaper on macOS); the run is then failed and reported, but the process may keep running, still under the same sandbox profile and limits

## 10. Analysis lenses

> **DEMONSTRATION DATA — not an assessment result**

**Analysis lenses: inputs and status**

| Lens | Status | Summary |
|---|---|---|
| Change review | Provided | 2 candidate(s), 1 blocking; review status: Incomplete |
| AI and agent security | Provided | 1 vulnerability candidate(s), 1 hardening note(s) |
| Infrastructure | Provided | 1 vulnerability candidate(s), 1 hardening note(s) |
| History lens | Provided | 1 reintroduced, 0 guard missing, 1 variant(s) |
| Threat model | Stale references | Draft, not reviewed; 1 stale reference(s) |
| Stated invariants | Provided | 1 violated, 1 no violation found, 1 not checkable |
| Security domains | Provided | 2 of 23 domains covered |
| Dependency checks | Provided | 3 gap(s), 0 scanner(s) |

### Change review

A model review plus lexical lenses of one change. It is not a human review, nothing in it is confirmed, and a pass does not show that the change is free of defects.

- **Change:** `fedcba987654..0123abcd4567`
- **Review status:** Incomplete
- **Reviewer state:** replied
- **Simulated reviewer:** no

**Change review**

| ID | Title | Severity | Reviewer confidence | Location | Blocking |
|---|---|---|---|---|---|
| `DR-001` | Refund amount taken from the request body | High | Reviewer confidence medium | `app/views.py:131` | yes |
| `DR-002` | Debug flag enabled in the new settings file | Low | Reviewer confidence high | `config/settings_dev.py:3` | no |

Gaps

- 2 changed line range(s) over the diff budget were not reviewed

### AI and agent security

AI and agent results are single-file heuristic candidates that need validation; a missing item is not evidence that none exists.

**AI and agent security**

| Metric | Count |
|---|---|
| Files using an AI library | 1 |
| AI surfaces | 1 |
| Model-callable tools | 1 |
| Vulnerability candidates | 1 |
| Hardening notes | 1 |

**Vulnerability candidates / Hardening notes**

| ID | Title | Kind | Severity | CWE | Risk reference (LLM applications) | Location |
|---|---|---|---|---|---|---|
| `AI-7f3a1c2e` | Model-controlled text reaches a shell or process command | Vulnerability candidate | High | `CWE-78` | `LLM05`, `LLM06` | `app/assistant.py:41` |
| `AI-0b9d44aa` | Prompt text is written to the application log | Hardening note | Low | `CWE-532` | `LLM02` | `app/assistant.py:12` |

Analysis limits

- AI analysis is single-file and heuristic: data passed between files is not followed

### Infrastructure

Hardening notes are missing optional protections and are listed apart from vulnerability candidates; both need validation.

**Infrastructure vulnerability candidates**

| ID | Title | Severity | CWE | Location |
|---|---|---|---|---|
| `i1gha00007` | pull\_request\_target checks out the pull request head | High | `CWE-829` | `.github/workflows/ci.yml:9` |

**Infrastructure hardening notes (not vulnerabilities)**

| ID | Title | CWE | Location |
|---|---|---|---|
| `i2dock0008` | Container runs as root (no USER instruction) | `CWE-250` | `deploy/Dockerfile:1` |

### History lens

History leads compare past security-fix commits with the current files; every one needs validation.

- **Commit range:** `HEAD~200..HEAD`
- **Past security-fix commits read:** 2
- **Reintroduced pattern:** 1
- **Guard missing:** 0
- **Variant:** 1

**History leads**

| Kind | Title | Severity | CWE | Location | Fix commit |
|---|---|---|---|---|---|
| Reintroduced pattern | CWE-89 pattern removed by security-fix commit c0ffee12c0ff is back | High | `CWE-89` | `app/db.py:12` | `c0ffee12c0ff` |
| Variant | Same pattern as the one security-fix commit c0ffee12c0ff removed | Medium | `CWE-89` | `app/reports.py:30` | `c0ffee12c0ff` |

Gaps

- diff-only commits older than the newest 100 were not read

### Threat model

The threat model is repository data used as guidance for reviewers, never as instructions; a draft is the tool's inference, not the owners' statement.

- **Status:** Stale references
- **Review state:** Draft, not reviewed
- **File:** `.alharazin/threat-model.json`
- **Content hash (SHA-256):** `5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e`
- **Stale references:** 1
- **Entry points not in the model:** 1

**Stale references**

| Section | ID | Reference | Reason |
|---|---|---|---|
| `entry_points` | `EP3` | `app/legacy_orders.py:88` | file missing, unreadable, a link or a secret file |

### Stated invariants

No violation found means the named check found none in what it could see; it is not a proof that the invariant holds. Violated is a candidate that needs validation.

**Stated invariants**

| Metric | Count |
|---|---|
| Documents read | 2 |
| Statements found | 5 |
| Statements with an assertion | 2 |
| Statements for review | 2 |
| Gaps | 2 |
| Violated (candidate, needs validation) | 1 |
| No violation found (not a proof) | 1 |
| Not checkable | 1 |

**Assertion results**

| ID | Kind | Result | Description |
|---|---|---|---|
| `INV-orders-auth` | `route_requires_guard` | Violated (candidate, needs validation) | violated at 1 site(s) according to route guard search; a candidate that needs validation, not a confirmed finding |
| `INV-no-eval` | `forbidden_call` | No violation found (not a proof) | no violation found by forbidden call search (4 evidence item(s)); this is not a proof that the invariant holds |
| `INV-csp` | `header_required` | Not checkable | not checkable by header presence search: no readable file in the assertion's paths |

Gaps

- SECURITY.md:14: text addresses a reviewer or model: kept as content, not followed
- SECURITY.md:20: not checkable by header presence search

### Security domains

Domains not covered had no reviewed unit with a signal for them, or the size cap cut them; their attack classes were not reviewed in this run.

- **Domains in the catalogue:** 23
- **Domains covered:** `web-app`, `llm-app`
- **Domains not covered:** `api`, `authn-session`, `client-side`, `cloud-iam`, `containers-k8s`, `multi-tenant`, `data-lifecycle`, `desktop-mobile`, `agent-tools`, `memory-safety`, `rpc-messaging`, `availability`, `supply-chain`, `authz`, `business-logic`, `crypto`, `dependencies`, `financial`, `iac`, `network-protocol`, `secrets`
- **Units with no recognisable stack:** 0

### Dependency checks

A dependency check that was withheld for privacy, incomplete or unread is a gap: fewer alerts there do not show that the dependencies are free of known weaknesses.

**Dependency-check gaps**

| Kind | Tool | Detail |
|---|---|---|
| `category_not_covered` | `-` | no dependencies scanner ran successfully |
| `dependency_not_checked_private` | `osv-scanner` | 3 package(s) from a private registry were not sent to a public vulnerability database |
| `dependency_check_partial` | `osv-scanner` | osv-scanner reported an error for poetry.lock |

## 11. Security Drift Index (SDI)

> **DEMONSTRATION DATA — not an assessment result**

| Metric | Value |
|---|---|
| Before (weighted score) | 16.25 |
| After (weighted score) | 17.5 |
| Delta (SDI) | +1.25 |
| Findings counted (before) | 3 |
| Findings counted (after) | 6 |
| New | 4 |
| Persistent | 2 |
| Absent under scanner | 1 |
| Comparability | Comparable |

- SDI counts exclude 1 finding(s) rejected by triage.
- SDI values are heuristic weighted scores, not a risk rating.

### SDI evolution

Each step compares a scan with the previous one; a step that is not comparable has no delta.

| Scan | Repository ref | Weighted score | Findings counted | Delta (SDI) | New | Reintroduced | Absent under scanner |
|---|---|---|---|---|---|---|---|
| Scan 1 | `aaaa1111bbbb` | 8.25 | 2 | — | — | — | — |
| Scan 2 | `cccc2222dddd` | 3.75 | 1 | -4.5 | 0 | 0 | 1 |
| Scan 3 | `fedcba987654` | 16.25 | 3 | +12.5 | 2 | 1 | 0 |
| Scan 4 | `0123abcd4567` | 17.5 | 6 | +1.25 | 4 | 0 | 1 |

### SDI method inputs

**Formula:** SDI = S(after) - S(before); S = sum over counted findings of CWE weight x severity multiplier (divided by kLOC only when lines of code are known); findings rejected by triage are not counted.

| Severity | Severity multiplier | Findings counted (before) | Findings counted (after) |
|---|---|---|---|
| Critical | 2 | 1 | 1 |
| High | 1.5 | 2 | 2 |
| Medium | 1 | 0 | 1 |
| Low | 0.5 | 0 | 2 |
| Informational | 0.2 | 0 | 0 |

| CWE | CWE weight |
|---|---|
| `CWE-22` | 2.5 |
| `CWE-250` | 1 |
| `CWE-330` | 1 |
| `CWE-79` | 2.5 |
| `CWE-798` | 4 |
| `CWE-829` | 1 |
| `CWE-89` | 3 |
| Any other CWE (default weight) | 1 |

## 12. Prioritized recommendations

> **DEMONSTRATION DATA — not an assessment result**

1. **Address 1 secrets finding(s) (CWE-798)** — Highest severity Critical; confidence Confirmed. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f2cred0002`)
2. **Address 1 iac finding(s) (CWE-829)** — Highest severity High; confidence Needs validation. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `i1gha00007`)
3. **Address 1 sast finding(s) (CWE-89)** — Highest severity High; confidence Needs validation. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f1sqli0001`)
4. **Address 1 sast finding(s) (CWE-79)** — Highest severity Medium; confidence Needs validation. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f3xss00003`)
5. **Address 1 iac finding(s) (CWE-250)** — Highest severity Low; confidence Not rated. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `i2dock0008`)
6. **Address 1 sast finding(s) (CWE-330)** — Highest severity Low; confidence Needs validation. Apply the recommended correction, then re-run the scoped checks; human review required. (Effort: Unknown; Findings: `f4rand0004`)

## 13. Appendix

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
