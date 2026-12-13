# Cloudflare security-audit parity matrix (pinned upstream c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT)

The upstream skill (cloudflare/security-audit-skill, MIT; attribution in `bench/compat/cloudflare-c1c8a8c/NOTICE.md`) was read at the pinned
commit and its 20 files verified byte-identical to the installed copy. No upstream text is copied into Alharazin's skills; the methods
below are described in our own words.

Status vocabulary: **implemented** (engine code enforces it), **guidance** (skill instructions only; depends on the host model following them),
**equivalent** (different mechanism, same purpose), **partial**, **not implemented**; **measured** = covered by a pre-registered benchmark run.

| Upstream capability | Alharazin (maturity/rc3) | Status | Measured |
|---|---|---|---|
| Parallel isolated hunters per coverage unit | Phase 2 parallel units when the host has subagents (9cecdf3) | guidance | no (added after the bench4 freeze) |
| Cross-unit / multi-file analysis | cross-unit flows as their own unit; source-to-sink with source named in `evidence.source_trace` | guidance | partly (bench4 code track: 10 cross-file positives) |
| Coverage-critic waves | one coverage critic before submission (two in `deep`) | guidance | no |
| Adversarial criticism of candidates | criticism review of EVERY finding incl. scanner findings, submitted as reviews; rejections keep reasons | guidance + engine records | yes (bench4: 0 scanner FPs survived) |
| Independent validation / record verification | fresh verifier; `confirmed` only with verified trusted evidence (engine-enforced downgrade) | implemented (stronger evidence rule) | yes (0 unsupported confirmed in bench3/bench4) |
| Business-logic hunting | dedicated hunting list; separate scoring track | guidance | yes (bench4 business_logic P 0.816 / R 0.795) |
| Lifecycle: prior ledgers and findings reused | prior-run section + `revalidate` command | guidance + implemented command | no |
| Run profiles quick/standard/deep | profile section (this round) | guidance | no |
| Agent-invocation budget | none for the audit skill (R17 proxy budgets exist for isolated agents) | **not implemented** | — |
| Coverage ledger + validators + explicit incomplete states | coverage ledger from recon; `audit-report` mandatory; incomplete inputs listed | equivalent | yes (report completion) |
| Report artifacts and schema validation | findings.json (sdi-findings/1, validated), REPORT.md, NEEDS-VALIDATION.md, ASVS coverage, SARIF export, raw_signals | equivalent (+CWE, +SARIF) | yes |
| Dependency / config / secrets coverage | deterministic scanners (osv incl. manifest pins, pip-audit, gitleaks, hadolint, trivy, semgrep, bandit) | implemented (no upstream equivalent) | yes (bench4 tracks) |
| Install simplicity | plugin or `skills/install.py --agent <host>` + Python engine | partial (upstream: copy one folder) | — |
| Beyond audit (Alharazin only) | evidence-gated remediation, trusted runner, standards mapping, SDI drift tracking, R17 isolation | separate | separately (GX, runner E2E) |

No superiority is claimed from bench4: n=3 per cell, synthetic fixtures, an incomplete dependency ground truth, 4 sessions lost to the usage
limit, and no independent human adjudication.
