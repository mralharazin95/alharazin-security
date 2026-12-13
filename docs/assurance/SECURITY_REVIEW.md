# Security review summary (all rounds to 2026-12-13)

| Round | Scope | Reviewer(s) | Result | Record |
|---|---|---|---|---|
| Hardening R1 | 2298b92..f868c9c (runner v1, triage v1, proxy cap, CI gate, supply chain, action, installer, hook) | Codex read-only + fresh Claude subagent with PoCs | many high findings (runner, triage, action) | acceptance/hardening/10-qa/ |
| Hardening R2 | f868c9c..c3bd3f4 (v2 fixes) | Codex | most R1 defects closed; 13 items RR-1..RR-13 + others fixed in edf58ef | acceptance/hardening/10-qa/codex-rereview.md |
| Generalization | edf58ef..7e94533 (RR items) | implementer fail-before/pass-after (16 tests, 14 failing before) | 10 corrected, RR-4 and RR-12 open, RR-13 partly | `RISK_REGISTER.md` |
| Runner adversarial | 7e94533 | fresh Claude subagent, PoCs | core guarantees held; RUN-F1 open, F2/F3 fixed | `EXTERNAL_RUNNER_SECURITY_REVIEW.md` |
| Maturity R1 | a86843c..ff2c022 (RR-4, RR-12, RR-13) | implementer fail-before/pass-after (5 of 6 failing before) + Codex read-only review | 1 high (MR-1 verify binding) and several medium/low; all but the documented `tree_hash` race fixed in c9cf482 | `RISK_REGISTER.md` (MR-1..MR-4) |
| Maturity R2 | ff2c022..2f7f00a (follow-up fixes, manifest pins, dependency guard) | Codex read-only review | 3 high (incl. an RR-4 regression), 7 medium, 1 low; fixed in 58fabaf with fail-before/pass-after (`RISK_REGISTER.md` MR2-1..10) | acceptance/maturity/02-review-items/codex-review-2.md |
| Maturity R3–R6 | 58fabaf, bb940c5, 8b5c548, d4877f9 | Codex read-only review, one round per fix commit | each round closed the previous items and found deeper ones (R3: 1 high; R4: 2 high; R5: 2 high; R6: 2 high), all corrected with fail-before/pass-after (`RISK_REGISTER.md` MR3–MR6) | acceptance/maturity/02-review-items/codex-review-{3..6}.md |
| Maturity R7 | a3b48af | Codex read-only review (high-only confirmation) | 1 high (diff.external / textconv), corrected with fail-before/pass-after; the correction itself was not re-reviewed (loop stopped) | acceptance/maturity/02-review-items/codex-review-7.md |
| Human review | — | **none yet** | required before release (R17 package ready) | `R17_HUMAN_REVIEW_PACKAGE.md` |

Observation for the human reviewer: the repair-verification path (fix / fix-check / verify-repair over git) kept yielding new high
findings in successive AI rounds, mostly git edge cases (ignore rules, submodules, replacement refs, ancestry). Treat it as the area most
in need of human review; a design that verifies from git objects in a fresh, configuration-free clone may be preferable to patching cases.

AI review supplements, never replaces, human review. Wording in reports: "absent under <scanner>, tests passing, human review required".
