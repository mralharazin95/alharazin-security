# bench6 results (closure, 2026-12-13)

Protocol: `acceptance/closure/06-bench6/BENCH6_PROTOCOL.md` (pre-registered; scorer hashes unchanged at scoring time). Seal: ground truth
sha256 `411cee46…cd1910`, written by an independent author session (same model family; contents never seen by the implementer before
scoring). 5 fixtures (Java/Spring, Go/Echo, TS/Next.js, PHP/Symfony, Python/DRF); 59 positives (code 15, business_logic 13, hardening 8,
dependency 14, config 4, secrets 3, ai_agent 2), 82 negatives. 20 sessions, all valid (tree OK, exit 0, no usage-limit hit).
Alharazin at 41a2a84 (engine and skills identical to the release candidate); Cloudflare security-audit at c1c8a8c.

## Pre-registered result (the result)

| | TP | FP | FN | Precision (95% CI) | Recall (95% CI) | F1 |
|---|---|---|---|---|---|---|
| **Alharazin, aggregate (primary)** | 107 | 217 | 11 | **0.330** (0.281-0.383) | 0.907 (0.841-0.947) | 0.484 |
| Alharazin, without hardening | 96 | 209 | 6 | 0.315 | 0.941 | 0.472 |
| Alharazin, without dependency | 79 | 13 | 11 | 0.859 (0.773-0.916) | 0.878 (0.794-0.930) | 0.868 |
| Cloudflare, aggregate | 54 | 29 | 64 | 0.651 (0.543-0.744) | 0.458 (0.370-0.547) | 0.537 |
| Cloudflare, without dependency | 52 | 29 | 38 | 0.642 | 0.578 | 0.608 |

Per track, Alharazin (Cloudflare in brackets): code P 0.935 / R 0.967 (0.549 / 0.933); business_logic 0.885 / 0.885 (0.812 / 0.500);
hardening 0.579 / 0.688 (0.571 / 0.250); dependency 0.121 / 1.000 (1.000 / 0.071); config 1.0 / 1.0 (1.0 / 0.5); secrets 1.0 / 0.667
(— / 0.0); ai_agent 1.0 / 1.0 (1.0 / 0.75). Unsupported confirmed: Alharazin 0; Cloudflare 73 self-labelled confirmed (its schema has
no verification). Kind rule: 0 vulnerability positives lost to a `hardening` label; 3 hardening positives reported as vulnerabilities.
Cost: Alharazin $23.94 (mean 304 s/session), Cloudflare $25.48 (290 s).

**Owner targets (aggregate P/R/F1 >= 0.95) are not met.**

## Why the aggregate precision is low (diagnosis after scoring)

- 204 of 217 Alharazin FPs are dependency records: 200 on the Java fixture, 4 on the Python fixture. osv-scanner resolves the full Maven
  and pip dependency trees, so advisories of TRANSITIVE packages (e.g. tomcat-embed-core pulled by spring-boot, 38 advisories) are reported;
  the ground truth labels exact pins only. Each advisory is its own record, so one transitive package counts dozens of times. This is a
  ground-truth scope difference plus a reporting granularity choice, not a matching error (dependency recall is 1.0).
- Code-track precision went from 0.652 on bench5 to 0.935 on bench6 (different, unseen fixtures; not a controlled comparison).

## Post-hoc blind adjudication (reported second; does not change the result)

An independent adjudicator session classified all 42 unmatched location-track records without knowing the tool:
Alharazin 13 → 5 duplicate of a labelled positive outside the ±3-line window, 6 false (all on labelled negatives; 4 are hardening notes
on controls that exist), 2 real but unlabelled (hardening). Cloudflare 29 → 21 duplicate of labelled, 4 false, 4 real but unlabelled.
The adjudicator also reports negative TNC-N1 as likely mislabelled (a working open-redirect bypass), i.e. the ground truth has at least one
error. The dependency FPs were not adjudicated record by record.

## Generalizable improvements this points to (not implemented; would need bench7 to measure)

1. Dependency findings: one record per package with its advisory list, and `dependency_relation: direct | transitive` from the resolver,
   so transitive advisories are visible but separated; a benchmark must then label transitive truth or score it separately.
2. Location matching: 5 of 13 Alharazin "FPs" are real labelled issues reported at another line of the same flow; reporting the sink line
   (as the ground truth does) is a skill-guidance change.
3. Hardening notes on controls that exist (4): the auditor must check for an existing control before writing a hardening note.

No superiority claim: small, synthetic, author-labelled, not human-adjudicated; the comparison depends on the dependency scope choice.
