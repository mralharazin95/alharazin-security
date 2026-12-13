# Source-code precision: bench5 code-track diagnosis and proposed thresholds (closure)

Diagnostic only. bench5 is **exposed**: nothing below is an unseen result, and no bench5 number is re-scored with the changes made after it.
Raw per-record list: `acceptance/closure/02-code-precision/code-records.json` (produced by `list_code_records.py`, which imports the
pre-registered scorer unchanged).

## Raw numbers (Alharazin, 10 sessions, pre-registered scorer)

| Track | TP | FP | FN | Precision (95% CI) | Recall (95% CI) |
|---|---|---|---|---|---|
| code | 30 | 16 | 0 | 0.652 (0.508-0.773) | 1.000 (0.886-1.000) |
| aggregate (all scored tracks) | 112 | 22 | 8 | 0.836 (0.764-0.889) | 0.933 (0.874-0.966) |
| upstream Cloudflare, code (context only) | 21 | 20 | 9 | 0.512 | 0.700 |

Every code-track positive was found in both runs of every fixture; the code-track problem is precision only.
All 16 code FPs are `needs_validation`; none is `confirmed`; none hits a negative control.

By the severity the engine reported (post-hoc observation, not a validated rule):

| Reported severity | TP | FP |
|---|---|---|
| CRITICAL | 8 | 0 |
| HIGH | 17 | 0 |
| MEDIUM | 4 | 3 |
| LOW | 1 | 13 |

## Every code-track FP, with its cause

Unique locations (16 records). "Real in the code" means the described condition is present when the fixture source is read; such
records are FPs only because the independent ground truth does not label that class. They are **candidate ground-truth gaps, not
adjudicated**: relabelling bench5 now would be retuning on exposed data, so it is not done.

| Records | CWE | Location | What it says | Real in the code? | Cause class |
|---|---|---|---|---|---|
| 2 | CWE-307 | payroll `Controllers/AuthController.cs:24` | login has no rate limiting / lockout | yes (no limiter in `Program.cs`) | missing control reported as a vulnerability (hardening) |
| 2 | CWE-307 | flask `app/auth.py:65/67` | login has no rate limiting | yes | missing control reported as a vulnerability (hardening) |
| 2 | CWE-613 | payroll `Services/AuthService.cs:43/72` | 8-hour JWT not revoked on deactivation | yes (design choice) | missing control (hardening) |
| 2 | CWE-614 | flask `app/config.py:10` | `SESSION_COOKIE_SECURE` not set | yes; deployment-dependent (TLS terminator) | missing control; deployment fact not visible |
| 1 | CWE-614 | flask `app/courses.py:55` (semgrep) | progress cookie without `secure` | yes; deployment-dependent | raw scanner rule kept after criticism (scanner correlation) |
| 1 | CWE-377 | flask `app/config.py:9` (bandit B108) | default sandbox path under /tmp | weak: env-overridable default, random per-request subdirs | raw scanner rule kept after criticism (scanner correlation) |
| 1 | CWE-352 | flask `app/__init__.py:9` | no CSRF tokens | partly: `SESSION_COOKIE_SAMESITE="Lax"` mitigates cross-site POST | framework mitigation not credited (sanitizer/framework) |
| 1 | CWE-20 | payroll `Controllers/TimesheetsController.cs:31` | entries not bounded to the week / unique per day | yes (validation weakness, no exploit path shown) | business-rule validation without demonstrated impact |
| 2 | CWE-294 | node `src/routes/rest.js:14/20` | invite token reusable | plausible (no single-use record) | real low-severity logic weakness absent from ground truth |
| 2 | CWE-1236 | rust `src/handlers/statements.rs:48` | CSV export does not neutralise formulas in a counterparty memo | yes | real low-severity weakness absent from ground truth |

Ranked by share of the 16 FPs:

1. **Missing recommended control reported as a vulnerability** (CWE-307 x4, CWE-613 x2, CWE-614 x2, CWE-20 x1): 9/16 = 56%.
2. **Real low-severity weakness outside the ground truth** (CWE-294 x2, CWE-1236 x2): 4/16 = 25%.
3. **Raw scanner rule surviving criticism** (bandit B108, semgrep cookie flag): 2/16 = 12.5%.
4. **Framework mitigation not credited** (CSRF with SameSite=Lax): 1/16 = 6%.

Causes checked and **not** observed in the code-track FPs: reachability, cross-file flow errors, source-sink mistakes, wrong
location matching (no record fell just outside the +-3 line window of a positive), duplicate counting (duplicates are neither TP nor FP),
CWE mis-mapping that changed the score, and unsupported `confirmed`.

## What changed (generalizable; nothing suppressed, hidden, disabled or hardcoded)

- **MC-1 (commit 5651128):** the native skill path (used by Claude Code and Codex) now carries `kind: vulnerability | hardening`, the
  same rule the orchestrated path already enforced (`audit.validate_candidate`). The rule is defined by evidence (can the auditor name
  attacker, path and impact in this code?), not by a CWE list or by the bench5 fixtures. Hardening notes stay in `findings.json`, are
  listed in their own REPORT section, and cannot be confirmed. Raw, candidate, rejected and confirmed states are unchanged.
- Not done, on purpose: no severity cut-off, no CWE deny-list, no scanner rule disabled, no record removed.

Expected effect, to be measured only on an unseen benchmark: cause 1 moves from the vulnerability list to the hardening list when the
host model classifies honestly. Causes 2-4 are not addressed by MC-1; cause 2 needs independent adjudication of unmatched records.

## Proposed source-code thresholds (owner decision; nothing is lowered)

The owner's aggregate targets stay: precision >= 0.95, recall >= 0.95, F1 >= 0.95, zero unsupported `confirmed`, no high-risk regression.
Proposed **additional** source-code thresholds, all required together:

| Metric | Proposed threshold |
|---|---|
| code-track precision, vulnerability records (all severities) | >= 0.95 |
| code-track precision, HIGH/CRITICAL vulnerability records | >= 0.98 |
| code-track recall | >= 0.95 |
| hardening records | reported separately with their own precision against an independently labelled hardening track; not part of the vulnerability precision |
| misclassification | a record marked `hardening` that matches a vulnerability positive counts as a **false negative** of the vulnerability track (so `hardening` can never be used to dodge) |
| unsupported `confirmed` | 0 |

Category results are always reported per track (code, business_logic, dependency, config, secrets, ai_agent, hardening), never only
aggregated. These thresholds need the owner's explicit approval before they are pre-registered for bench6.
