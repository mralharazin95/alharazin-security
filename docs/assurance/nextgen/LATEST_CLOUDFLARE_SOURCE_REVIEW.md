# Latest Cloudflare Security Audit Skill — Source-Level Review

Date: 2026-12-13. Reviewer: Muse (text review only; **no upstream code was executed**).
Upstream: `cloudflare/security-audit-skill` @ `b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6`
(2026-12-09 20:49 UTC, verified upstream HEAD 2026-12-13). License: MIT (`LICENSE`).
Blog: "Open-sourcing the new security-audit skill" (2026-12-09), fetched 2026-12-13.

## 1. What changed on 9 December 2026

This is a rebuild, not an update of the June six-phase skill. The June workflow survives
as one of five modes ("six-phase audit"); the default is now a deterministic
**unit-review pipeline**: scripts plan, split, merge and report; models only review and
check. The blog's own framing — "a harness pretending to be a skill" — matches the source.

Repository shape at b76cf16: one skill directory `skills/security-audit/` (21 guidance
files, ~15 zero-dependency Node `.cjs` scripts each with a `.test.cjs`, 2 JSON schemas),
plus `bench/` (451 case files, ~25 Python harness modules, audit variants) and CI
(`.github/workflows/tests.yml`). Requirements: Node 18+, git, a sub-agent-capable harness
(OpenCode, Claude Code, Codex, Pi/oh-my-pi). Install = copy one folder (`README.md` Install).

## 2. Workflows (all in `skills/security-audit/SKILL.md` "Choose a workflow")

| Mode | Entry | Agents | Output |
|---|---|---|---|
| Guidance | security question | 1 | no files |
| Threat-model draft | `THREAT-MODEL.md` | 1 | one draft file, owners correct it |
| **Unit review (default full audit)** | `UNIT-REVIEW.md` | 1 read-only reviewer/unit + later passes | `FINAL-REPORT.md`, `final.json`, `findings.json`, SARIF, `baseline.json` |
| Diff review (CI) | `DIFF-REVIEW.md` | 1 | MR comment, SARIF/Code Quality, pipeline gate |
| Six-phase audit | `SKILL.md`, `RECONNAISSANCE.md`, `HUNTING.md`, `VALIDATION-AND-REPORTING.md` | 120–150, sandboxed reproduction | `REPORT.md`, `FINDINGS-DETAIL.md`, `NEEDS-VALIDATION.md`, `coverage-ledger.json` |

## 3. Unit-review pipeline (the core architecture)

1. **Advise** — `advise.cjs` reads the repo (lexical signals: state/trust/route words,
   router configs, locked packages, parser/security deps) and prints which passes to run,
   agent count, time/cost estimate, and questions for the user **before** spending.
   `--second-pass` ranks the third of units left most open.
2. **Plan** — `unit-review/plan-units.cjs` divides tracked files into directory units
   (default ≤12 files, ≤96,000 bytes; vendored/generated/minified/binary/tests/docs
   excluded, pipeline/agent-steering text included), writes one packet per unit:
   `unit-review/instructions.md` (two-pass method: inputs→operations, then
   required-controls→absent control) + ordinary attack classes + ≤6 KB of companion
   class sections selected by code-word scoring (`attack-classes.cjs`) + framework-default
   section if config detected (`framework-defaults.cjs`, ≤3 KB) + org-context topics
   (`org-context.cjs`) + threat model. Warns on symlinked/uncommitted skill dir (version pinning).
3. **Review** — one read-only agent per packet, parallel, JSON-only reply, no shell/write/
   network. `delegate/run-agents.cjs` + `DELEGATION.md` cover harnesses without subagents,
   with per-agent limits and a self-test.
4. **Merge** — `unit-review/merge-units.cjs` validates every reply against the output
   contract (missing/malformed = `Not reviewed`, never "no findings"), deduplicates
   (`sameDefect`: same file + near lines / title overlap / category), writes findings,
   report, SARIF and `baseline.json` (content id per reviewed file + findings).
5. **Second check** — `unit-review/verify.md`: a fresh agent re-derives each finding from
   source (who controls input, effect, prerequisites); verdicts confirmed / unclear /
   refuted / not-security; primitives separated from exploitable findings. Not a vote.
6. **Cross-unit pass** — `unit-review/cross-unit.cjs` + `cross-unit.md`: few whole-repo
   agents resolve leads/open conditions/inferred steps, group root causes, follow state
   across units; round 2 with approved context repos or fetched dependency sources
   (selection is deterministic, ≤5 packages, size-checked, user-approved, no install scripts).
7. **Conditional passes** (listed by `advise.cjs`): lifecycle (`lifecycle-inventory.md`,
   `lifecycle-flow.md` — ended/expired/rebound state still accepted), entry-point
   (`entry-inventory.md`, `entry-group.md` — route missing peers' check), variant search
   (`variant.md` — same root cause as each confirmed ≥medium finding, ≤10), history lens
   (past security fixes in git history → same root cause elsewhere), stated invariants,
   dependency check (below), chain step (`chain.md` — join primitives into one finding
   rated by what the chain reaches, name the cheapest link to break).
8. **Final report** — `unit-review/final-report.cjs` joins all passes, ranks by
   second-check severity, four sections (findings / primitives / facts for owners /
   refuted), header names steps run, gaps, model, skill version; `--also` merges repeated
   runs and counts findings found by all vs only one run. Exit 3 = gaps named.

**Incremental audit**: `--baseline --stale-only` re-reads only changed units (~13% of
units, 16–20% of tokens in their runs); finding ids persist. Diff review consumes the
same baseline to avoid re-reporting known defects and never blocks a merge on one.

## 4. Diff review

`diff-review/build-packet.cjs` builds one prompt (rules + selected attack classes +
framework defaults + threat model + diff + baseline findings in changed files);
one read-only agent; `diff-review/gate.cjs` validates output (`diff-review/review-schema.json`),
writes MR comment + SARIF/Code Quality, sets pipeline status under a gate policy with a
diff budget; optional second check of blocking findings (`diff-review/verify.md`);
GitHub Actions + GitLab CI examples; `instructions.host.md` variant for embedding in an
existing reviewer (kept in sync by `host-contract.test.cjs`).

## 5. Knowledge base (guidance, not code)

- `ATTACK-CLASSES.md` core/absent-control/wildcard classes + 11 companion files
  (AI-AND-LLM, CLIENT-SIDE, CLOUD-AND-DEPLOYMENT, DATA-ISOLATION-AND-LIFECYCLE,
  DESKTOP-MOBILE-AND-LOCAL-IPC, MEMORY-SAFETY-AND-BINARY, PROTOCOLS-RPC-AND-MESSAGING,
  RESOURCE-EXHAUSTION-AND-AVAILABILITY, SUPPLY-CHAIN-AND-RELEASE, WEB-PROTOCOL-AND-AUTH,
  FRAMEWORK-DEFAULTS). Blog claims ~500 classes from 2 years of disclosures/CVEs/HackerOne;
  source shows ~25–40 bold class blocks per companion file — the 500 figure is a catalogue
  claim, not countable in the shipped text. **Guidance quality is model-consumed; it is not
  an implemented detector.**
- `FRAMEWORK-DEFAULTS.md`: 19 sections (Django, Flask, Rails, Spring Boot, Express,
  Superset, Vite, nginx, Caddy, Envoy, Cloudflare Workers/Pages/Durable Objects/Workers AI,
  serverless, cloudflared, Terraform-cloudflare, Cloudflare API in CI). Notably
  Cloudflare-platform-heavy; no Laravel/Next.js/NestJS/ASP.NET/Laravel-class coverage.
- `prompt-parts.md`: single source for shared prompt fragments (role, read-only/data rules,
  severity/confidence scales, finding fields), injected by scripts; a test fails on duplication.
- `THREAT-MODEL.md` + `ORG-CONTEXT-TEMPLATE.md`: repo-owned threat model and org context
  steer every workflow; guidance, not a hard filter.

## 6. Dependency check

`deps/scan-deps.cjs` (846 lines) + `deps/parsers.cjs`: parses lockfiles across ecosystems
(npm/yarn/pnpm/bun, Go modules incl. stdlib, PyPI, Maven/Gradle, RubyGems, Composer,
Cargo, NuGet, SwiftPM, Mix — per exported parser functions), asks OSV (`api.osv.dev`)
for advisories on locked versions and registries for newer direct releases, **only after
user approval** (public package names/versions leave the machine), unpacks affected
sources (no install scripts) for an agent reachability decision. Direct/indirect is
recorded where the lockfile states it (e.g. Go `// indirect`); there is no full dependency
graph, no path-to-root, no advisory-applicability proof beyond reachability judgement.
`unit-review/dep-parser.md` adds a pass for parser-library misuse.

## 7. Schemas, validators, safety

- `report-schema.json` (461 lines): confirmed / needs_validation / rejected records;
  needs_validation carries the exact unresolved fact and **no severity**.
- `validate-findings.cjs`, `validate-coverage-ledger.cjs`: zero-dependency validators run
  after each six-phase ledger/findings update.
- Safety rules in `SKILL.md`: write isolation + promotion procedure, bounded local
  evidence, source-visibility respect, priority ≠ certainty, defense-in-depth gap ≠
  vulnerability, adversarial validation (checker ≠ finder), smallest effective fix.
  Default audit executes no code; six-phase reproduction requires an OS sandbox
  (no network, allowlisted env, resource limits, scratch-only writes) or the lead stays
  needs_validation.
- Every script ships a test file; CI runs them. Scripts are deterministic and
  zero-dependency — this is the real engineering differentiator vs prompt-only skills.

## 8. Benchmark (`bench/`)

451 case JSONs from 90 advisories / 90 projects (verified count in clone). Case kinds:
regress / fix / benign / intro / added / added-fixed, each pinning base/head commits,
overlay paths, GHSA/CVE/CWE/severity and a written truth (summary, detail, attacker,
impact). Languages in cases: Go 74, PHP 68, Rust 55, JS 44, TS 42, Python 38, Java 50,
Ruby 53, C 11, Scala 9, Kotlin 5, C++ 2. Harness modules (`run.py`, `audit.py`,
`graders.py`, `judge.py`, `baseline.py`, `variants/`, `audit-variants/`) support A/B
variant arms; blog example: "lenses" file removed after no measurable bench difference.
This is a regression-detection bench on known CVEs, **not** a precision/recall benchmark
with negative controls at scale, and not independently reviewed ground truth.

## 9. Blog claims vs source reality

| Claim (blog, 2026-12-09) | Source reality |
|---|---|
| "Harness pretending to be a skill"; scripts plan/split/merge/report | **True** — deterministic `.cjs` pipeline, models review/check only |
| Two passes per reviewer (present code / missing checks) | **True** — `unit-review/instructions.md` |
| Cross-unit pass follows unsettled leads | **True** — `cross-unit.cjs/.md`, round 2 with context repos |
| Separate checker, "unclear" instead of guessing | **True** — second check, verdicts incl. unclear/refuted |
| Primitives chained, rated by chain reach | **True** — `chain.md`, primitives section |
| Threat-model file; CI diff mode on every MR | **True** — `THREAT-MODEL.md`, `diff-review/` + CI examples |
| ~500 attack classes | **Unverifiable in shipped text** — companion files hold far fewer countable blocks; catalogue itself not shipped |
| 451 bench cases / 90 advisories | **True** — 451 JSONs in `bench/cases/` |
| 7/10 known bugs blind, ~$19/repo, ~90% run-to-run agreement vs ~50% next tool | **Upstream-measured, not independently verified**; README's own numbers are more sober ($17–51, 1–2.5 h medium repo; single run ≈ half of repeated runs; ~half of medium/low findings noise or overstated) |
| Works in OpenCode/Claude Code/Codex/oh-my-pi, same bugs each harness | README tested table: one small repo (5 units), 2 models; Codex needs `--sandbox danger-full-access` driver; omp run used OpenCode reviewers. **Partially evidenced** |
| Incremental ≈ 1/5 cost of full | README: 13% units, 16–20% tokens in their runs — plausible, upstream-measured |
| No special cyber model needed; $15–100 typical audit | Consistent with README measured audits; model-dependent |

## 10. What Cloudflare does **not** have

- No remediation: describes smallest fix, never patches. No repair verification,
  mutation checks, fresh-checkout verification.
- No Security Drift / regression index (baseline dedup + incremental only).
- No scanner integration (no Semgrep/CodeQL/Bandit/Trivy SARIF ingestion); detection is
  model reading + OSV. No secret-scanning engine (guidance classes only).
- No evidence-integrity ledger (hash chain); reports are plain files.
- No standards mapping claim (CWE appears in bench cases, not as versioned OWASP/ASVS mapping).
- Confirmation is a second model's judgement, not executed proof (except six-phase sandbox).
- Install is copy-folder for 4 harnesses; no plugin/marketplace, no other platforms verified.

## 11. Implications for Alharazin Security

Adopt the *architecture pattern* (deterministic planner/packets/merge, advise-before-spend,
second check, cross-unit/lifecycle/entry/variant/chain passes, baseline+incremental,
diff gate) with original implementation; keep Alharazin differentiators (verified native
remediation, SDI, scanner SARIF, evidence ledger, Arabic routing). Do not copy text;
MIT attribution required if any text/code is reused — prefer none. Full gap list:
`COMPLETE_CAPABILITY_PARITY_MATRIX.md`.
