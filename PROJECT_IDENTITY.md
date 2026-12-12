# Project identity

Owner decision, 2026-12-12. Permanent. Do not revert to SDI-Drift as the product brand.

| Item | Value |
|---|---|
| Product | **Alharazin Security** |
| Arabic name | **الحرازين للأمن السيبراني** |
| Founder | Mahmoud J. M. Alharazin |
| Tagline | AI-Native Security for Modern Software |
| Slogan | Audit. Fix. Verify. Protect. |
| Repository | `alharazin-security` — https://github.com/mralharazin95/alharazin-security (the GitHub rename is done separately by the owner; the old URL redirects) |
| Python package (distribution) | `alharazin-security` |
| Python module | `alharazin_security` |
| CLI | `alharazin-security` |
| Canonical entry skill | `alharazin-security` |
| Other skills | `alharazin-security-audit`, `alharazin-security-workflows`, `alharazin-security-engine` |
| Claude Code plugin / local marketplace | `alharazin-security` / `alharazin-security-local` (local only, not published) |
| Future site | https://security.alharazin.com (not live) |
| Former name | SDI-Drift. Write "Alharazin Security, formerly SDI-Drift" where history needs context |
| Methodology | The **Security Drift Index (SDI)** is the scientific methodology, not the product brand |
| Release status | **NO-GO** |

## Name mapping

| Former (SDI-Drift) | Current | Status of the former name |
|---|---|---|
| `sdi-drift` (CLI) | `alharazin-security` | Deprecated alias: same program, prints one note on stderr |
| `sdi_drift` (module) | `alharazin_security` | Deprecated import shim: `sdi_drift.X` is the same module object as `alharazin_security.X`; `python -m sdi_drift` works; emits a `DeprecationWarning` |
| `sdi-drift` (distribution) | `alharazin-security` | Not published under either name |
| skill `sdi-security` | `alharazin-security` (entry) | Old installed folders are reported by `doctor` as `legacy` |
| skill `sdi-drift` | `alharazin-security-engine` | same; still excluded from audit scope |
| skill `sdi-drift-audit` | `alharazin-security-audit` | same; still excluded from audit scope |
| skill `sdi-drift-workflows` | `alharazin-security-workflows` | same; still excluded from audit scope |
| plugin `sdi-drift` | `alharazin-security` | Skills are now namespaced `alharazin-security:<skill>` |

## Identifiers kept on purpose (compatibility and evidence)

These still carry the former name. Changing them would invalidate historical evidence, fingerprints, ledgers or attestations, or
move files that installed skills and existing runs rely on. A future change needs an owner decision and a versioned migration.

| Identifier | Where | Why it is kept |
|---|---|---|
| Schema ids `sdi-findings/1`, `sdi-evidence/1`, `sdi-lifecycle/2`, `sdi-profile/1`, `sdi-doctor/1`, `sdi-*-catalog/1`, ... | every JSON artifact | "SDI" is the methodology prefix; schema ids are versioned contracts |
| `run.sdi_drift` (version field) | findings documents, merged `input_runs`, eval-benchmark results | field name of an existing schema; readers of old documents depend on it |
| `"tool": "sdi-drift-audit"` | manual-audit findings | part of finding ids (fingerprints) and of corroboration between tools |
| `verification_component: "sdi-drift-evidence/1"` | evidence records | evidence verification contract |
| `sdi-drift-trusted-executor` | lifecycle attestations | attestation identity checked on verify |
| `sdi-drift-own-output`, `sdi-drift-own-installed-skill` | `architecture.json` `scope.excluded[].rule` | recorded rule names in existing architecture files |
| `sdi-drift-out/` | default output directory, audit I/O confinement, provenance dirty check | on-disk contract with installed skills, the audit-submit write boundary and every earlier run |
| `sdi-drift.sarif` | default `sarif-export --out` | same on-disk rule as the output directory |
| `sdi-drift/fix-<time>` branches, `sdi-drift@localhost` commit identity | `fix` repair loop | the lifecycle verifier checks the branch prefix; existing ledgers record these branches |
| `.sdi-drift/*` | repair protected paths | protects files that may already exist in users' repos |
| SARIF `partialFingerprints.sdiFindingId/v1`, `sdi_*` properties | SARIF export | fingerprint stability in code-scanning tools |
| `SDI_*` environment variables, `sdi-*` temp prefixes, `SDI-EVIDENCE-OUTCOME`, `SDI-ASSERT` markers | runtime | methodology prefix; part of the evidence outcome protocol |

## History

Historical evidence, old commits, acceptance records, review records, smoke-test reports and academic references keep the name
SDI-Drift and are not rewritten. Paths such as `sdi_drift/<file>.py` in those records refer to what is now `alharazin_security/<file>.py`.
