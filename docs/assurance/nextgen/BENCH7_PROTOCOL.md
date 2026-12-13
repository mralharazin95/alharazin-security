# Bench7 Protocol — Alharazin Security vs Cloudflare b76cf16

Status: protocol only. **Do not run** until architectural corrections are implemented and verified
(owner decision 2026-12-13). Release remains NO-GO. No superiority claim from any prior bench.

## 1. Preconditions (all required before execution)
1. Latest-Cloudflare parity analysis complete (LATEST_CLOUDFLARE_SOURCE_REVIEW.md,
   COMPLETE_CAPABILITY_PARITY_MATRIX.md).
2. Meaningful corrections implemented + verified: deterministic planner/packets/merge,
   parallel unit reviewers, cross-unit/lifecycle/entry/variant/chain passes, structured
   dependency reporting, framework-defaults verification, advise estimator.
3. Bench7 fixtures genuinely unseen by both tools' tuning; ground truth frozen and hashed
   (sha256 published in protocol record) before any session; evaluator + scoring rules
   pre-registered and hash-pinned.
4. Equivalent conditions: same frozen projects, same model + reasoning effort, same
   permission allowance, same budget cap per session, same wall-clock cap, repeated trials
   (>=2 runs per tool per project to measure agreement). Cloudflare pinned at b76cf16
   (copy of skills/security-audit, links resolved); Alharazin pinned at named RC commit.
5. No tuning against Bench7 after seeing results. Post-hoc adjudication is reported
   separately and never rewrites the registered result. Bench6 and earlier results are
   preserved unchanged as historical records.

## 2. Fixtures
Realistic unseen projects, multiple languages/frameworks (at minimum Python, TS/Next.js,
Java/Spring, Go, PHP; add Ruby/Rust/C# only if support is claimed). Each project contains:
labelled positives per track, negative controls (correct controls that must not be flagged),
hardening cases (missing recommended control, framework default present/absent variants),
vulnerability chains (two primitives that join), cross-unit defects (check in one unit
skipped by sibling), secret cases (synthetic credentials only), config/IaC cases.
Ground truth independently reviewed by a reviewer who did not author fixtures and does not
run either tool; disagreements adjudicated before freezing.

## 3. Evaluation tracks (reported separately, never concealed by aggregate)
1. Source-code vulnerabilities. 2. Business logic. 3. Direct dependency vulnerabilities.
4. Transitive dependency vulnerabilities. 5. Infrastructure/configuration.
6. Secret exposure. 7. AI/agent security. 8. Hardening recommendations.
Shared audit performance is separated from Alharazin-specific capabilities (remediation,
drift, repair verification); Cloudflare is not penalized for lacking remediation.

## 4. Unit of evaluation (defined before execution)
- Code/business-logic/infra/secrets/AI/hardening: one labelled defect instance =
  (project, track, root-cause id, sink location file+line-range, CWE). A finding matches if
  it names the same root cause and sink (line tolerance pre-registered); duplicate findings
  for one instance count once as TP, extras recorded as duplicates, not FP.
- Dependencies: one unit = (ecosystem, package identity, resolved version, advisory id,
  dependency path). Direct vs transitive determined by the resolved graph, recorded per unit.
  Grouped reporting is acceptable only if individual advisory evidence is preserved and
  expands to these units for scoring. A vulnerable version, a reachable component, and a
  confirmed exploitable vulnerability are three states; advisory match alone never = confirmed.
- Hardening: unit = (control, location); reporting a control that exists via framework
  default/middleware/config = FP; labelling a real vulnerability as hardening = FN.
- Unlabelled/out-of-scope findings: recorded as unlabelled, adjudicated blind after scoring;
  only adjudicated-false count as FP in the secondary analysis. Primary registered score
  keeps unlabelled separate from FP. Raw scanner observations preserved verbatim.

## 5. Metrics and thresholds (owner decisions)
Per track and aggregate: TP, FP, FN raw counts, precision, recall, F1, 95% CI, sample size.
Targets: aggregate precision/recall/F1 each >= 0.95; source-code each >= 0.95; same target
for every sufficiently represented category (pre-register minimum positives per track,
suggested >=30; below that report uncertainty/insufficient evidence, never "perfect").
Zero unsupported confirmed claims. No material high-risk degradation vs bench6 high/critical
recall. Accurate CWE classification reported (exact + accepted-set). Cost, tokens, wall
time, agent count per session. Run-to-run agreement. Confirmation accuracy separate from
detection. Severity vs confidence reported distinctly for needs_validation.

## 6. Execution rules
- Sessions isolated per tool/project/run; no fixture leakage into prompts beyond the repo.
- Synthetic secrets only; never transmit credentials externally. OSV/network access:
  identical allowance both tools, logged; package names only with recorded approval.
- Failures/timeouts/refusals recorded as failed sessions with reason, never scored as clean.
- All raw outputs, packets, replies, merges preserved with hashes in evidence manifest.
- Independent review of scoring before results are reported to owner.

## 7. Reporting
Arabic report to owner: registered result first, per-track table with raw counts and CIs,
unlabelled/adjudication second, cost/time, defects found in either tool, blockers.
Wording: "absent under scanner X, tests passing, human review required" — never fixed/secure.
No publication, no superiority claim without reproducible evidence + owner approval.
