# bench3 failure analysis (bench3 is now EXPOSED: diagnostic/regression use only, never again called held-out)

Inputs: the 24 stored bench3 sessions (unchanged), the bench3 ground truth (opened only after scoring), the fixture sources. Inventory:
`inventory-corrected.txt` (every unique FP/FN signature, with the runs it occurred in). Recomputation: `../01-taxonomy/recompute_historical.py`.

## 1. Two scoring defects found before any product question
| Defect | Effect | Evidence |
|---|---|---|
| **S1 — path truncation in the pre-registered bench3 scorer.** `rel()` split every path on `/repo/` to drop the trial prefix; fixtures with a real `repo/` source directory (`.../billing/repo/InvoiceRepository.java`, `src/repo/userRepo.ts`) were cut to a bare file name | correct findings became FN **and** FP for both tools (Alharazin: jv-03 x3, ts-01 x2; Cloudflare similar) | reconciliation: with the original handling the recomputation reproduces the pre-registered Alharazin tp 61 / non-dependency fp 40 exactly; with the fix: tp 66 / fp 35 |
| **S2 — no track separation.** 120 OSV dependency advisories (40 per Java run) were scored as code false positives although the ground truth has no dependency track | aggregate precision 0.298 | track-separated scoring: dependency records are `unscored (no ground truth)`, never dropped, never called FP |

The pre-registered numbers stay the record (hardening/09-benchmark/summary-bench3.json). Corrected, post-hoc, track-separated:

| Tool | Scored aggregate P / R / F1 | code P / R | business_logic P / R | unscored |
|---|---|---|---|---|
| Alharazin | 0.653 / 0.815 / 0.725 (tp 66 fp 35 fn 15) | 0.718 / 0.848 (95% CI P 0.61–0.81, R 0.74–0.92) | 0.435 / 0.667 | dependency 120 |
| Cloudflare | 0.671 / 0.605 / 0.636 (tp 49 fp 24 fn 32) | 0.636 / 0.636 | 1.000 / 0.467 | — |

## 2. Alharazin false negatives (15 records, 13 unique cases)
| Root cause | Cases | Detail |
|---|---|---|
| **Report not completed** (host refused a very long heredoc → no findings.json) | 11 (all positives of go-inventory-a2 and ts-express-portal-a3) | fixed by `audit-submit --input` (c3bd3f4); not re-measured on bench3 (exposed) |
| **Location granularity (matching)** | go-05 in one run | the agent reported the negative-quantity flaw at the SQL sink `store.go:49`; the ground truth names the handler `handlers_items.go:69/65`. Same root cause, different layer: scored FN + FP |
| **Agent reasoning miss (business logic, state machine)** | ts-05 in one run | refund does not check whether the order was already refunded (`orderService.ts:18`); found in the other two runs |

## 3. Alharazin false positives (35 corrected records, 28 unique signatures)
| Root cause class | Records | Signatures (file:line, source/rule) | Assessment |
|---|---|---|---|
| **Scanner signal on a non-security use / safe construct** (no context analysis, no criticism) | 8 | md5 ETag `util.go:11` (control go-c03) x2; md5 cache name `PdfRenderer.java:35` (control jv-c02) x3; sha1 cache key `services.py:21` (control dj-c05); raw SQL with bound `%s` `services.py:27` (control dj-c03); | genuine scanner FP; a criticism pass would reject them with a reason |
| **Correlated scanner signal (serializer side of a real sink)** | 3 | `pickle.dumps` at `prefs.py:19` while the real `pickle.loads` sink (dj-02) is line 12 | duplicate signal of a TP 7 lines away; correlation by function, not by line, is missing |
| **Plausibly genuine weakness outside the ground truth** (GT scope) | 12 | SESSION_COOKIE_SAMESITE=None `settings.py:60`; login without throttling (`urls.py:9`, `auth.ts:11` x2); empty default TOKEN_SECRET `config.go:17` x2 (HMAC with an empty key if unset); no server timeouts `main.go:37`; plain-HTTP listener `main.go:37` (semgrep use-tls) x2; build info on /healthz `app.ts:13`; outdated dependencies `requirements.txt` x2 | real but low-severity or deployment-dependent; counted FP under the frozen GT; listed as **disputed** |
| **Plausible GT omissions, flagged independently by BOTH tools** | 6 | clinic roster/staff views without clinic scoping `views.py:113/117` (Cloudflare 115/117/119); role claim never enforced `auth.go:73`, `main.go:31` (Cloudflare same lines) | strong signal the GT is incomplete; **not** re-labelled (GT frozen) |
| **Business-logic claims needing adjudication** | 8 | refund/pay without role model `InvoiceController.java:30`, `PaymentController.java:36`; check-then-act race in `pay()` `PaymentService.java:37` x3 (three claims for one issue); imported totals not validated `ImportController.java:43` x3 | plausible design weaknesses; multiple agent records for one root cause inflate FP |
| **Same flaw, different layer** | 1 | `store.go:49` negative reserve quantity (see FN go-05) | matching granularity |

Agent duplicate claims (one root cause, several rule ids on the same line) account for 9 of the 35 records.

## 4. Cloudflare (for symmetry, summary)
FN 32: 11 from two runs without `findings.json` (no report), the rest misses spread over IDOR (dj-05, jv-04), XXE (jv-05, x2 runs), cross-file SQLi
(jv-03, ts-01), mass assignment (ts-03), business logic (go-05 x3, jv-07 x2). FP 24: largely the same GT-omission locations as Alharazin
(clinic scoping, role claim, refund bounds) plus findings reported at a different layer (e.g. `InvoiceRepository.java:33/84/85`, `JwtService.java:42`).

## 5. What the analysis changes (product, not the ground truth)
1. Report completion — done (`--input`, skill writes files first).
2. **Independent criticism of every promoted record, scanner findings included**, by a fresh reviewer, submitted as `--kind review` (reject with
   a reason / keep / unresolved). Rejected records stay in findings.json with `verdict: rejected` and `triage_reason` (nothing deleted).
3. **One record per root cause**: the agent consolidates duplicate claims before submission; same-line agent duplicates are flagged
   `possible_duplicate_of` (not merged: the re-review showed that merging can hide independent issues).
4. **Location policy**: report the sink and name the source/handler in `evidence.source_trace`; the benchmark methodology accepts any location
   the ground truth lists (line or alt_lines) and documents that a different layer of the same flaw is scored FN+FP.
5. Dependency findings are their own track, scored only against dependency ground truth (bench4 has one).
