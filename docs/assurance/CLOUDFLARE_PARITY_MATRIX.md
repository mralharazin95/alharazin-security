# Cloudflare security-audit parity matrix (pinned upstream c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT)

Consolidated at closure (branch closure/rc4). The upstream skill (cloudflare/security-audit-skill, MIT License, Copyright 2025-2026
Cloudflare; attribution in `bench/compat/cloudflare-c1c8a8c/NOTICE.md` and in the header of `alharazin_security/interop/cloudflare.py`)
was read at the pinned commit from the installed copy. No upstream text is copied into Alharazin's skills; methods are described in our
own words. The vendored upstream schema and validators under `bench/compat/cloudflare-c1c8a8c/` (interop checks only) keep the upstream
MIT licence file beside them.

**No parity claim is made from metrics.** Parity below is a capability comparison read from both codebases. Benchmark numbers appear only
as context: bench4 and bench5 are small, synthetic, author-labelled and now exposed; neither has independent human adjudication.

Status: **implemented** (engine code enforces it), **guidance** (skill text only; depends on the host model following it),
**equivalent** (different mechanism, same purpose), **partial**, **not implemented**. First release: **mandatory** = must be closed or
explicitly accepted by the owner before any release; **optional** = may ship as a documented gap.

| # | Upstream capability | Alharazin (closure/rc4) | Status | Evidence | Remaining gap | Security / usability impact | First release |
|---|---|---|---|---|---|---|---|
| 1 | Operating modes: guidance by default, full audit only on an explicit request; ask when ambiguous | the audit skill runs the full three-phase workflow when invoked; the entry skill routes requests | partial | `skills/alharazin-security-audit/SKILL.md` (no guidance mode) | no lightweight guidance mode | usability (artifacts for a question); no security impact (fixed names, declared up front) | optional |
| 2 | Write isolation; never modify the target | artifacts only via `audit-submit` / `audit-report` (fixed names, O_NOFOLLOW, external OUT supported); target read-only | implemented (engine-enforced) | `alharazin_security/auditio.py`; `tests/test_audit_native_io.py` | none known | protects the audited tree | met |
| 3 | Reconnaissance baseline | `recon` command (`audit.recon`) writes `architecture.json/md` and coverage units | equivalent | `alharazin_security/audit.py` | depth not compared line by line | — | met |
| 4 | Coverage ledger, validators, explicit incomplete states | coverage ledger from recon; `audit-report` mandatory; missing inputs listed, never invented | equivalent | `test_audit_native_io.Report` | — | honest incompleteness | met |
| 5 | Parallel isolated hunters per unit | Phase 2 parallel units when the host has subagents | guidance | SKILL.md | not engine-enforced | coverage depends on the host model | optional |
| 6 | Cross-unit / multi-file analysis | cross-unit flows as their own unit; `evidence.source_trace` | guidance | bench5 code-track recall 30/30 (exposed, synthetic) | not engine-enforced | — | optional |
| 7 | Coverage critic waves (post-wave + distinct final-clean critic) | one coverage critic (two in `deep`) | partial | SKILL.md "Run profile" | no per-wave critic, no budget-linked reserve | coverage gaps can go unnoticed | optional |
| 8 | Domain reference library (web/auth, client-side, cloud, data isolation, desktop/mobile/IPC, memory safety, protocols/RPC, resource exhaustion, supply chain, AI/LLM) | 23 hunting playbooks, 16 security domains, attack-class catalogue (data files) | equivalent in breadth; depth unmeasured | `alharazin_security/data/hunting_playbooks.json`, `security_domains.json`, `attack_class_catalog.json` | no per-domain depth comparison | — | optional |
| 9 | "Require a boundary and result": a missing best practice is not elevated to a finding | `kind: vulnerability \| hardening` in the native path (closure commit 5651128; the orchestrated path already enforced it); hardening is kept, listed in its own report section, never confirmed | equivalent (kept and separated instead of excluded) | `tests/test_finding_kind.py`: fail-before 5/5, pass-after 5/5 | not measured on an unseen benchmark; depends on the host model classifying honestly | precision of the vulnerability list; nothing hidden | **mandatory to measure before any precision claim** |
| 10 | "Separate priority from certainty": `needs_validation` carries no severity | `needs_validation` records carry a severity (original and reviewed, with reason) | not equivalent (design difference) | `auditemit.build_document` | severity can be read as certainty | over-trust of an unvalidated severity; reports state every finding is `needs_validation` unless evidenced | optional (owner decision) |
| 11 | Bounded local evidence (sandboxed minimal checks) | `confirmed` only with a trusted, verified evidence record from the isolated runner; downgrade enforced by the engine | implemented (stronger) | `alharazin_security/evidence.py`; 0 unsupported confirmed in bench3/4/5 | runner isolation still needs human review (R17) | prevents fabricated confirmation | met, pending R17 human review |
| 12 | Respect source visibility (deployment facts not assumed) | `evidence.validation_limitations` mandatory on every candidate and review | equivalent | `auditio._validate_evidence` | — | — | met |
| 13 | Independent validation of every candidate | fresh verifier; criticism review of every finding including scanner findings | guidance + engine records | bench5: 2 scanner-origin LOW FPs survived criticism (bandit B108, semgrep cookie flag) | not engine-enforced | — | optional |
| 14 | Business-logic hunting | dedicated hunting list; separate scoring track | guidance | bench5 BL: ours P 0.833 / R 0.938, upstream P 1.0 / R 0.5 (exposed, synthetic, n=2 per cell) | 2 GraphQL resolver misses (bench5) | authz and business flaws are the highest-impact class | optional |
| 15 | Lifecycle: prior runs and ledgers reused | prior-run section + `revalidate` command | guidance + implemented command | `cli.py` | — | — | optional |
| 16 | Run profiles quick / standard / deep | profile section | guidance | SKILL.md | — | — | optional |
| 17 | Agent-invocation cost budget with a strict gate and `budget_*` incomplete reasons | none for the audit skill (R17 proxy budgets exist for isolated agents only) | **not implemented** | — | no countable spend, no budget-based incomplete state | cost control and usability; no direct security impact | optional (recommended) |
| 18 | Report schema + validators | `sdi-findings/1` validated; REPORT.md, NEEDS-VALIDATION.md, ASVS status, SARIF; import/export of the upstream format | equivalent (+CWE, +SARIF, +interop) | `alharazin_security/findings.py`, `interop/cloudflare.py` | — | — | met |
| 19 | Smallest effective source fix (described, not applied) | evidence-gated remediation (`fix-plan` / `fix` / `fix-check` / `verify-repair`) | separate (Alharazin only) | repair tests; independent review rounds 1-8 | the repair-verify path needs human review and likely a redesign | the remediation path is the main remaining attack surface | **mandatory: human review** |
| 20 | Dependency / config / secrets coverage | deterministic scanners (osv incl. manifest pins, pip-audit, gitleaks, hadolint, trivy, semgrep, bandit) | implemented (no upstream equivalent) | bench5 dependency recall 0.824, secrets 1.0 (ours) vs 0.029 / 0.0 (upstream) | 5 Cargo pins missed in one run (agent narrowed `--tools`; skill fixed after the run) | supply-chain visibility | met |
| 21 | Install simplicity | plugin or `skills/install.py --agent <host>` + Python engine | partial (upstream: copy one folder) | PLATFORM_COMPATIBILITY_MATRIX.md | needs Python and the engine | usability | optional |

## What this means

- Mandatory before any release: (9) measure the hardening/vulnerability separation on an unseen benchmark whose independent ground truth
  labels hardening explicitly; (11, 19) human review of the runner isolation (R17) and of the repair-verify path.
- Everything else is met, a documented design difference (10), or an optional usability gap (1, 5-8, 13-17, 21).
- Licences: upstream MIT, attribution kept in `NOTICE.md` and the interop module header; Alharazin's own licence is `LICENSE` at the
  repository root.
