# Cloudflare security-audit parity matrix (pinned upstream c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT)

The upstream skill (cloudflare/security-audit-skill, MIT licence, attribution kept in `bench/compat/cloudflare-c1c8a8c/NOTICE.md`) was read
at the pinned commit; its 20 files were verified byte-identical to the installed copy. No upstream text is copied into Alharazin's skills.

| Capability | Cloudflare @c1c8a8c | Alharazin Security (generalization/rc2) | Status |
|---|---|---|---|
| Parallel hunting units | isolated hunters per ledger unit, waves | isolated hunters per unit when the host has subagents, sequential otherwise (9cecdf3) | added this round; not measured by bench4 (frozen earlier) |
| Cross-unit analysis | units by surface × boundary × class | cross-unit flows as their own unit (9cecdf3) | added; unmeasured |
| Contextual hunting | attack-class and domain companions | ASVS-chapter hunting + deterministic scanners + context triage | different design |
| Adversarial criticism | coverage-critic waves | coverage critic (9cecdf3) + criticism review of EVERY finding incl. scanner findings (f104622) | added; criticism measured by bench4 |
| Independent validation | fresh verifier per candidate, independent record verification | fresh verifier pass; `confirmed` only with verified trusted evidence (engine-enforced) | stronger evidence rule; weaker breadth |
| Business logic | dedicated guidance | dedicated hunting list; separate track in scoring | comparable; see bench4 business_logic track |
| Lifecycle / prior runs | prior ledger and findings reused with rules | revalidate command for ledgers; no automatic prior-run planning | **gap** |
| Profiles / budget | quick/standard/deep, agent-invocation budget | none in the audit skill (R17 proxy budgets exist for agent isolation) | **gap** |
| Audit completeness | coverage ledger + validators, explicit incomplete states | coverage ledger + audit-report required + criticism stage | comparable |
| Reporting | REPORT, FINDINGS-DETAIL, NEEDS-VALIDATION, schema validators | findings.json, REPORT.md, NEEDS-VALIDATION.md, coverage ledger, ASVS coverage, SARIF, raw_signals with reasons | comparable; Alharazin has CWE, Cloudflare has none |
| Install simplicity | copy one skill folder | plugin or `skills/install.py --agent <host>`, plus a Python engine | Cloudflare simpler |
| Beyond the shared audit (Alharazin only) | — | evidence-gated remediation (fix-plan/fix-check/verify-repair), trusted runner, deterministic scanners, ASVS/OWASP/CWE standards, SDI drift tracking, R17 isolation | separate capabilities; not part of audit parity |

No superiority is claimed: on bench3 (exposed, corrected scoring) the tools are within each other's confidence intervals; bench4 results are
in the generalization report.
