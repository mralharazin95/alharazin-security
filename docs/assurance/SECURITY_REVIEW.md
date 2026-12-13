# Security review summary (all rounds to 2026-12-13)

| Round | Scope | Reviewer(s) | Result | Record |
|---|---|---|---|---|
| Hardening R1 | 2298b92..f868c9c (runner v1, triage v1, proxy cap, CI gate, supply chain, action, installer, hook) | Codex read-only + fresh Claude subagent with PoCs | many high findings (runner, triage, action) | acceptance/hardening/10-qa/ |
| Hardening R2 | f868c9c..c3bd3f4 (v2 fixes) | Codex | most R1 defects closed; 13 items RR-1..RR-13 + others fixed in edf58ef | acceptance/hardening/10-qa/codex-rereview.md |
| Generalization | edf58ef..7e94533 (RR items) | implementer fail-before/pass-after (16 tests, 14 failing before) | 10 corrected, RR-4 and RR-12 open, RR-13 partly | `RISK_REGISTER.md` |
| Runner adversarial | 7e94533 | fresh Claude subagent, PoCs | core guarantees held; RUN-F1 open, F2/F3 fixed | `EXTERNAL_RUNNER_SECURITY_REVIEW.md` |
| Human review | — | **none yet** | required before release (R17 package ready) | `R17_HUMAN_REVIEW_PACKAGE.md` |

AI review supplements, never replaces, human review. Wording in reports: "absent under <scanner>, tests passing, human review required".
