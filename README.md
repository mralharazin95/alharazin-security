# Alharazin Security

**الحرازين للأمن السيبراني** · *AI-Native Security for Modern Software* · **Audit. Fix. Verify. Protect.**

Alharazin Security (formerly SDI-Drift), by Mahmoud J. M. Alharazin. The Security Drift Index (SDI) is the scientific methodology it implements, not the product name. Status: under development, release **NO-GO**. Future site: https://security.alharazin.com (not live yet).

> Renamed from SDI-Drift: install and run it as `alharazin-security` (Python module `alharazin_security`). The former `sdi-drift` command and `sdi_drift` import still work as deprecated aliases. Output directories (`sdi-drift-out/`) and evidence schema identifiers (`sdi-*/N`) keep their names so earlier evidence stays verifiable. See [PROJECT_IDENTITY.md](PROJECT_IDENTITY.md).

**Your tests stayed green. Did your security?** Track the Security Drift Index (SDI) across the iterations of an AI-assisted edit loop, from SARIF scans you already have.

[العربية](#بالعربية)

AI coding agents fix a bug, run the tests, and repeat. Functional tests do not measure security, so vulnerabilities can build up over many rounds while everything stays green. `alharazin-security` compares the scans taken after each iteration and tells you whether the code got less safe, by how much, and whether you can trust the comparison.

It does not run an AI model and has no dependencies (Python 3.9+, standard library only). It reads SARIF 2.1.0, so it works with Semgrep, CodeQL, Bandit (via SARIF output) and any other scanner that exports SARIF.

## What it does

- **Per-CWE drift.** Each finding is weighted by CWE and severity. The score of a snapshot is the weighted sum (per kLOC if you give it line counts). SDI is the change in score between two snapshots. Positive means worse.
- **Gross regression, not only net.** Fixing one old issue while adding a new one can leave the net score flat. `alharazin-security` also reports the sum of all per-CWE increases, so a swap is visible.
- **Reintroduced findings.** A finding that was fixed and then comes back is counted separately.
- **Evidence integrity.** A finding that disappears is not proof of a fix. If the scan failed, or the scanner version or ruleset changed between two snapshots, the step is marked not comparable, the disappearances are counted as "not credited", and `--fail-on-incomparable` fails the run.
- **CI friendly.** Exit code 1 when a policy is broken (`--fail-on-step`, `--fail-on-cumulative`, `--fail-on-incomparable`), 2 on bad input. JSON and Markdown (PR comment) output.
- **Evidence-gated repair (`alharazin-security fix`, EXPERIMENTAL).** Hand regressions to your own coding agent and accept its patch only if every gate passes. See below.
- **Explain.** `--explain` lists the individual findings (rule, CWE, file:line, weight) behind every step's score change, in the text output, JSON and HTML.
- **Noise and config checks.** `alharazin-security noise a.sarif b.sarif` compares two scans of the same unchanged code. `fix` scans the baseline twice and refuses to start if the scanner is unstable. `git` and `fix` hash the scan command and `--config-file` files; a change makes the step not comparable.
- **Offline HTML report.** `--html report.html` writes a single self-contained page (charts, steps, rounds, diffs). No external assets.
- **Agent skill.** `skills/alharazin-security-engine/SKILL.md` tells a coding agent when to snapshot and how to stop when drift is too high.

## Install

```bash
pip install git+https://github.com/mralharazin95/alharazin-security
# or run from a clone
python -m alharazin_security --help
```

## Status and current restrictions (0.6.0rc1, candidate)

Release decision: **NO-GO**; see [RELEASE_READINESS.md](docs/assurance/RELEASE_READINESS.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

- **Human review required.** No result is a verdict of "secure" or "fixed"; no human security review has signed off this candidate.
- **H-05 (trusted verification restricted).** `fix` and `fix-check` run the gates, ledger and key as the agent's OS user: a same-user check, not tamper-proof. An opt-in verifier under a separate OS identity is implemented (`verifier`, [owner setup](docs/security/H05_VERIFIER.md)) but has not been set up or run on a real machine; until `verifier doctor` proves separation, every result stays RESTRICTED.
- **R17 open.** The isolation tests run in Linux CI (bubblewrap, egress proxy, budget; a skip fails the gate); macOS does not run them; the isolation human review is open.
- **macOS os-sandbox: RESTRICTED.** Seatbelt reviewer isolation has named restrictions (`alharazin_security/reviewiso.py`), shown in every record.
- **Estimator: experimental.** Calibrated on 3 recorded runs only (leave-one-run-out error for invocations: mean 64%, max 98%); not for budget authorization.
- **Platforms.** Claude Code: the last owner acceptance run was on an earlier candidate (0.5.0rc4, aedd8f8), not yet repeated on this one. Copilot CLI, Antigravity (`agy`), Gemini CLI, OpenCode and omp reviewer adapters are tested only against fake CLIs. Codex: an earlier acceptance ran on 17ad29b; on the current candidates the provider blocked the assessment steps (C5–C15), so nothing is claimed for this candidate. Antigravity and Gemini CLI: not run; no support is claimed. See [PLATFORM_COMPATIBILITY_MATRIX.md](docs/assurance/PLATFORM_COMPATIBILITY_MATRIX.md).
- **Benchmarks.** Bench7 was not run. A comparison harness (`bench/compare/`) exists and has only been dry-run with a stub model; its ground truth is author-written and not independently reviewed. No comparative or superiority claim is made against any other tool.
- Results compare only within the same scanner and ruleset; a scanner cannot see everything, and an agent can hide a problem from the scanner (`tests/test_v03.py` shows it). SDI weights are a heuristic. Secret redaction and untrusted-data fencing are best-effort.
- Semgrep writes absolute paths: pass `--root`. Bandit and CodeQL list only the rules that fired, so their ruleset cannot be verified.

## Use

Scan after each iteration, then compare in order:

```bash
semgrep scan --config auto --sarif -o runs/01.sarif .
# ... agent edits ...
semgrep scan --config auto --sarif -o runs/02.sarif .
# ... agent edits ...
semgrep scan --config auto --sarif -o runs/03.sarif .

alharazin-security run runs/01.sarif runs/02.sarif runs/03.sarif --fail-on-step 5 --fail-on-incomparable
```

Or let it scan every commit in a range in throwaway worktrees (the command is not run through a shell):

```bash
alharazin-security git --range main~5..HEAD \
  --cmd "semgrep scan --config auto --sarif -o {out} {src}" \
  --fail-on-cumulative 10 --markdown drift.md
```

Example output (synthetic fixtures in `tests/fixtures`, see `examples/`):

```
step  from -> to                                   score    SDI   cumul  new/gone/back  comparable
1     01_clean.sarif -> 02_secret_added.sarif      6.00  +6.00  +6.00  1/0/0        yes
2     02_secret_added.sarif -> 03_sqli_added.sar  10.50  +4.50 +10.50  1/0/0        yes
3     03_sqli_added.sarif -> 04_sqli_fixed.sarif   6.00  -4.50  +6.00  0/1/0        yes
4     04_sqli_fixed.sarif -> 05_sqli_back.sarif   10.50  +4.50 +10.50  0/0/1        yes

peak drift: +10.50   gross regression: 15.00   reintroduced findings: 1   disappearances not credited: 0
```

Weights: the defaults are the FinTech-calibrated weights from the SDI reference implementation. They are hyperparameters, not ground truth. Pass `--weights my.json` (`cwe_weights`, `severity_multipliers`, `normalize_by_loc`, `loc_normalization_unit`) and publish your weights next to your results.

## Scan: one command, several scanners (`alharazin-security scan`)

`alharazin-security` bundles no scanner. `scan` runs the ones you installed, with fixed argument lists (no shell), reads their machine output and merges everything into one `findings.json` (schema `sdi-findings/1`, check it with `alharazin-security validate`).

| Category | Tools | Notes |
|---|---|---|
| sast | Semgrep, Bandit | CodeQL SARIF can still be fed to `run` |
| secrets | gitleaks | secrets are redacted, never stored |
| dependencies | OSV-Scanner, pip-audit, npm audit | needs network for the advisory databases |

```bash
alharazin-security scan . --out sdi-drift-out --require semgrep,gitleaks --fail-on high
```

- **Fail closed.** A missing or failed tool is a coverage gap in the report, never "no findings". `--require` makes the run exit 3 if a named tool did not run.
- **Provenance.** Each tool run records version, command hash, ruleset hash and the scanned input hash, so two scans can be compared like for like. `alharazin-security run a/findings.json b/findings.json` computes drift from two scans.
- **Categories stay separate.** Code weaknesses, secrets and vulnerable dependencies are reported as three counts, never one blended score.
- **Duplicates across tools** are marked as corroborated, not deleted, so per-tool counts stay true.
- **Verdicts.** Every finding is `needs_validation`. `confirmed` needs a recorded reproducing test. `rejected` needs a reason in a `--triage` file.
- **Tags, not claims.** Findings carry their OWASP Top 10:2021 category and 2025 CWE Top 25 membership, using OWASP's and MITRE's own lists (stored in `alharazin_security/data` with their source). A tag helps reading the result. It does not mean the code was assessed against that standard.
- **ASVS coverage status.** `asvs-coverage.json` lists every ASVS 4.0.3 requirement as `automated`, `partial` or `manual`. `partial` means a scanner that ran has a rule for a related weakness. It does not mean the requirement is met. Nothing is called "pass".
- **What this cannot see:** authorization and business-logic flaws, and anything the scanners' rules do not know.

## Manual audit skill (`skills/alharazin-security-audit`)

Scanners match patterns; they do not see missing authorization checks, IDOR or business-logic abuse. `skills/alharazin-security-audit/SKILL.md` is an original, agent-readable audit skill that covers them in three phases: **recon** (map entry points, authz checks, data flows), **coverage-led hunting** (walk the ASVS requirements the scanners left at `manual` and read the real code paths), and **adversarial validation** (a fresh verifier pass tries to disprove every candidate). It emits a normalized findings document (`sdi-findings/1`) via `scripts/emit_findings.py` that enforces honest verdicts: `confirmed` only with a reproducing test that ran in a container, `rejected` only with a reason, and everything else `needs_validation` - without a sandbox nothing is promoted and nothing is dropped.

```bash
python3 skills/alharazin-security-audit/scripts/emit_findings.py candidates.json audit-findings.json
alharazin-security validate audit-findings.json
alharazin-security merge sdi-drift-out/findings.json audit-findings.json --out merged-out
```

The merged document feeds drift (`alharazin-security run`), the ASVS coverage status and the fix loop below; where the audit and a scanner report the same CWE at the same place, the findings are marked as corroborating each other. The skill's text is original work for this repo (the idea of an agent-driven audit skill is not new; Cloudflare's MIT-licensed security-audit-skill popularized it).

## Measured detection quality

Results on the OWASP Benchmark for Python (1,230 tests) are in `benchmarks/BENCHMARKPYTHON.md`, as measured, with tool versions and benchmark commit. Reproduce with `scripts/run_benchmark.sh`. On that synthetic benchmark, Semgrep (security-audit + owasp-top-ten rule packs) scored +0.059 and Bandit +0.191 (TPR minus FPR, exact CWE match), so each finds a minority of the seeded vulnerabilities. This is why `scan` reports coverage gaps and why nothing here says code is secure.

Results on real fixes (`benchmarks/REALFIX.md`, reproduce with `scripts/run_realfix_eval.sh`): from a seeded sample of 16 PyPI advisories with a public fix commit (OSV bulk export), 9 fix commits touched non-test Python files; both Bandit and Semgrep flagged the touched files at the vulnerable revision in 3 of 9 cases, and the fix cleared those findings in 2 of 9. A synthetic benchmark and real fix commits tell the same story: scanners alone see a minority, which is what the coverage gaps, the audit skill and the fix-loop evidence levels are for.

## Use in CI (GitHub Action)

```yaml
- uses: mralharazin95/alharazin-security@main
  with:
    src: .
    fail-on: high   # optional: exit 1 on any non-rejected finding at or above this severity
```

Writes `findings.json`, `REPORT.md` and `asvs-coverage.json` and uploads them as an artifact. `alharazin-security git` (drift across a commit range) and `alharazin-security run` (compare two scans) work the same way in a workflow.

## Repair: `alharazin-security fix`

You asked "if it gets less secure, can it fix it?". The honest answer: the tool contains no AI model and does not write patches. It runs **your** coding agent (Claude Code, Codex, a script, anything with a command line) on the regressions, and then decides whether to **accept the patch as evidence-backed**. It never merges and never pushes.

```bash
alharazin-security fix --since main~5 \
  --scan-cmd  "semgrep scan --config auto --sarif -o {out} {src}" \
  --test-cmd  "pytest -q" \
  --agent-cmd "claude -p \"$(cat {brief})\" --allowed-tools Edit" \
  --max-rounds 3
```

What happens:

1. It creates a git worktree on a new branch `sdi-drift/fix-<time>`. Your working tree is never touched.
2. It scans, picks the regressed findings (new since `--since`, or all findings at HEAD), and writes a repair brief. Secret-class findings (hardcoded credentials) are sent as location only, never with the code. Scanner text is fenced as untrusted data.
3. It runs your agent command with an allowlisted environment, no shell, and a timeout.
4. A round is **accepted only if all gates pass**; otherwise the worktree is reset and the reason goes into the next brief:
   - the patch touches only files named in the brief and stays under `--max-lines`
   - no test files, test config, CI, scanner config or suppression files changed
   - no `nosec`, `nosemgrep`, `noqa: S...` style suppression added
   - no suspicious deletion (removing code to remove the finding)
   - the agent did not commit, and git history is unchanged
   - the re-scan succeeded, with the same scanner, version and ruleset, and no drop in files scanned
   - every targeted finding is absent and **no new finding** appears
   - your test command passes (and it must pass on the baseline first)
   - every accepted patch is committed and re-verified in a fresh checkout (re-scan with the same scanner and re-run the tests), so untracked or ignored files in the agent's worktree cannot matter. On by default; `--no-clean-verify` turns it off (not recommended)
   - optional test-first gate: `--security-test-cmd "pytest tests/test_sec.py"` (repeatable). Each such test must **fail on the baseline** (otherwise it proves nothing and the run refuses to start) and **pass after the patch**, in the worktree and in the fresh checkout. Add `--security-test-file` globs so the agent cannot edit them, and keep these tests out of `--test-cmd`. With it the result is labelled "test-backed"; without it, "scanner-only"
   - optional mutation check (on by default with security tests; `--no-revert-check` turns it off): the patch is reverted and every security test must **fail again**, or the test does not detect the vulnerability and the round is rejected. A run that passes is labelled "mutation-checked"
   - optional second-opinion gate: `--also-scan "<scanner cmd>"` (repeatable, same `{src}`/`{out}` contract). The patch must clear the targeted findings under **every** scanner and introduce none under any of them. This catches patches that fool one scanner's rules, such as aliasing a secret so only one scanner still sees it
   - optional container sandbox: `--sandbox auto` (default) runs the test commands in Docker with `--network none --cap-drop ALL --read-only` when Docker is usable, labels the evidence "unsandboxed" when it is not, and never fails the run for it. `--sandbox docker` fails closed when Docker is missing; `--sandbox off` never uses it. Commands must be runnable inside the image (`--sandbox-image`, default `python:3.12-slim`). Check your setup with `bash scripts/verify_docker.sh`
   - CWE fix playbooks: for the classes alharazin-security sees most (SQLi, XSS, path traversal, hardcoded secrets, plus aliases) the brief carries the fix pattern that addresses the cause, and a patch whose added lines match a known fake-fix shape (escaping instead of parameterizing, splitting a secret into pieces, marking output "safe") is rejected. `--no-playbook-gate` disables the gate
5. Every round is written to a hash-chained `ledger.jsonl` (brief hash, diff hash, scan hash, verdict, gate failures), plus a `report.html`. The report also shows **repair-induced drift**: the security score added by the repair attempts themselves, including rejected ones.

Add `--pr-body review.md` to write a Markdown review bundle: findings, per-round evidence, the evidence level (mutation-checked, test-backed or scanner-only), the sandbox state, what was not checked, and a reviewer checklist. It is built only from the run's own data. The tool never opens a pull request.

The result is worded "absent under scanner X, tests passing, human review required". It is never "fixed" or "secure". Exit code 0 only if every targeted finding is absent; 1 otherwise.

Safety notes: the agent you plug in runs with your permissions, so run untrusted agents in a container or VM with no network. The test commands can be containerised with `--sandbox` (see above); the report always says whether they were. `alharazin-security` is not a sandbox itself. The hash chain detects accidental corruption and partial edits only. It is not signed, so anyone can rewrite the whole file; keep a copy in CI if you need stronger evidence. A try-it demo with a toy scanner and a scripted agent: `python examples/run_demo.py`.

## What it does not do

- It does not find vulnerabilities. It compares what your scanner finds.
- It does not fix anything by itself and has no AI model. Repair is only as good as the agent you plug in, and many findings need a human.
- The repair gates catch common ways of faking a fix. They cannot catch every one. Review the branch.
- It does not check that a finding is exploitable. SAST findings are leads.
- A finding that vanished because the file was deleted or the code moved out of the scan scope looks like a fix. Keep scan scope constant between iterations.
- Findings are matched by scanner fingerprint, or by rule, file and snippet text when the scanner gives none. Heavy rewrites of the flagged line can look like one fix plus one new finding.
- Store your baseline scans where the agent under test cannot edit them.

## Background and related work

The SDI is defined in the companion research repository, [security-drift-research](https://github.com/mralharazin95/security-drift-research) (reference implementation, 150 snapshots, FinTech Semgrep rules). The paper is under review at Computers & Security and is not yet published.

Related, and different in scope:

- The [security drift pattern](https://www.agentpatterns.ai/security/security-drift-iterative-refinement/) on agentpatterns.ai describes security checkpoints in agent loops. This project is a tool that implements the measurement.
- [secdrift_revised](https://github.com/widdendream/secdrift_revised) is a benchmark of sector-conditioned drift in generated code, not a tool for your own repo.
- [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) audits a codebase at one point in time and supports repeated runs. `alharazin-security` measures the change between runs and checks that the runs are comparable.
- SARIF has baseline states and fingerprints, and platforms such as DefectDojo track finding lifecycle. `alharazin-security` adds weighted per-CWE drift, gross regression and the comparability check on top of that idea.

## Develop

```bash
python -m unittest discover -s tests -v
```

## License

MIT. Author: Mahmoud J. M. Alharazin.

---

## بالعربية

**الحرازين للأمن السيبراني** (Alharazin Security، واسمها السابق SDI-Drift)، من تأسيس محمود ج. م. الحرازين. شعارها: «أمن أصيل بالذكاء الاصطناعي للبرمجيات الحديثة» — **Audit. Fix. Verify. Protect.** أما «مؤشر الانحراف الأمني» (SDI) فهو المنهجية العلمية التي تطبقها الأداة، وليس اسم المنتج. الأمر الجديد هو `alharazin-security`، ويبقى الأمر القديم `sdi-drift` يعمل كاسم بديل مُهمَل.

**الاختبارات بقيت خضراء. فهل بقي الأمان كما هو؟** أداة سطر أوامر تتتبع «مؤشر الانحراف الأمني» (Security Drift Index، ويُختصر SDI) عبر دورات التعديل التي ينفذها وكيل البرمجة بالذكاء الاصطناعي، اعتمادا على نتائج الفحص التي تملكها أصلا بصيغة SARIF.

### المشكلة

وكلاء البرمجة بالذكاء الاصطناعي يصلحون خللا، ثم يشغلون الاختبارات، ثم يكررون. الاختبارات الوظيفية لا تقيس الأمان، لذلك قد تتراكم الثغرات على مدى دورات كثيرة بينما تبقى النتائج كلها خضراء. تقارن `alharazin-security` نتائج الفحص بعد كل دورة، وتخبرك: هل صار الكود أقل أمانا؟ وبكم؟ وهل المقارنة نفسها موثوقة؟

الأداة لا تشغل أي نموذج ذكاء اصطناعي، ولا تعتمد على أي مكتبة خارجية (بايثون 3.9 فأعلى والمكتبة القياسية فقط). تقرأ صيغة SARIF 2.1.0، فتعمل مع Semgrep وCodeQL وBandit (عبر مخرجات SARIF) وأي فاحص آخر يصدّر هذه الصيغة.

### ماذا تفعل الأداة

- **الانحراف لكل CWE.** يُوزن كل اكتشاف بحسب رقم CWE وخطورته. درجة اللقطة هي مجموع الأوزان (لكل ألف سطر إن زودتها بأعداد الأسطر). مؤشر SDI هو الفرق في الدرجة بين لقطتين، والقيمة الموجبة تعني أن الحال ساء.
- **التراجع الإجمالي لا الصافي فقط.** إصلاح ثغرة قديمة مع إدخال ثغرة جديدة قد يترك الصافي ثابتا. لذلك تعرض الأداة أيضا مجموع كل الزيادات لكل CWE، فيظهر هذا التبادل.
- **الاكتشافات العائدة.** الاكتشاف الذي أُصلح ثم رجع يُحسب بشكل منفصل.
- **سلامة الدليل.** اختفاء اكتشاف لا يثبت أنه أُصلح. إن فشل الفحص، أو تغير إصدار الفاحص أو مجموعة القواعد بين لقطتين، تُعلَّم الخطوة «غير قابلة للمقارنة»، وتُحسب الاختفاءات «غير معتمدة»، ويجعل الخيار `--fail-on-incomparable` التشغيل يفشل.
- **مناسبة لأنظمة التكامل المستمر (CI).** رمز الخروج 1 عند مخالفة سياسة (`--fail-on-step` و`--fail-on-cumulative` و`--fail-on-incomparable`)، ورمز الخروج 2 عند مدخلات خاطئة. المخرجات بصيغة JSON وMarkdown (لتعليق على طلب الدمج).
- **الإصلاح المقيد بالأدلة (`alharazin-security fix`، تجريبي).** تسلّم التراجعات إلى وكيل البرمجة الخاص بك، ولا تقبل تعديله إلا إذا اجتازت كل البوابات. التفاصيل أدناه.
- **التفسير.** الخيار `--explain` يعرض الاكتشافات الفردية (القاعدة، وCWE، والملف:السطر، والوزن) التي تقف وراء تغير الدرجة في كل خطوة، في المخرجات النصية وJSON وHTML.
- **فحص الضجيج والإعدادات.** الأمر `alharazin-security noise a.sarif b.sarif` يقارن فحصين للكود نفسه دون تغيير. وأمر `fix` يفحص الأساس مرتين ويرفض البدء إذا كان الفاحص غير مستقر. الأمران `git` و`fix` يحسبان بصمة لأمر الفحص ولملفات `--config-file`، وأي تغيير فيها يجعل الخطوة غير قابلة للمقارنة.
- **تقرير HTML بلا اتصال.** الخيار `--html report.html` يكتب صفحة واحدة مستقلة (رسوم وخطوات وجولات وفروق)، دون أي موارد خارجية.
- **مهارة للوكيل.** الملف `skills/alharazin-security-engine/SKILL.md` يخبر وكيل البرمجة متى يأخذ لقطة وكيف يتوقف إذا كان الانحراف مرتفعا.

### التثبيت

```bash
pip install git+https://github.com/mralharazin95/alharazin-security
# أو التشغيل من نسخة محلية
python -m alharazin_security --help
```

### الاستخدام

افحص بعد كل دورة، ثم قارن اللقطات بالترتيب:

```bash
semgrep scan --config auto --sarif -o runs/01.sarif .
# ... الوكيل يعدّل ...
semgrep scan --config auto --sarif -o runs/02.sarif .
# ... الوكيل يعدّل ...
semgrep scan --config auto --sarif -o runs/03.sarif .

alharazin-security run runs/01.sarif runs/02.sarif runs/03.sarif --fail-on-step 5 --fail-on-incomparable
```

أو اترك الأداة تفحص كل تعديل (commit) ضمن نطاق محدد داخل نسخ عمل مؤقتة (لا يمر الأمر عبر الصدفة shell):

```bash
alharazin-security git --range main~5..HEAD \
  --cmd "semgrep scan --config auto --sarif -o {out} {src}" \
  --fail-on-cumulative 10 --markdown drift.md
```

الأوزان الافتراضية معايرة لقطاع التقنية المالية، وهي مأخوذة من التطبيق المرجعي للمؤشر. هي معاملات قابلة للضبط وليست حقيقة مطلقة. مرر `--weights my.json` لاستخدام أوزانك، وانشر أوزانك بجانب نتائجك.

قياس الجودة على إصلاحات حقيقية (`benchmarks/REALFIX.md`، ويُعاد إنتاجه بـ `scripts/run_realfix_eval.sh`): من عينة عشوائية ببذرة ثابتة من 16 تنبيها على PyPI له commit إصلاح عام، 9 commits مسّت ملفات Python غير اختبارية؛ كل من Bandit وSemgrep أبلغ عن الملفات الملموسة عند النسخة المصابة في 3 من 9 حالات، وأزال الإصلاح تلك البلاغات في 2 من 9. الفاحص وحده يرى أقلية من الثغرات، ولهذا توجد فجوات التغطية ومهارة التدقيق ومستويات الدليل في حلقة الإصلاح.

### مهارة التدقيق اليدوي (`skills/alharazin-security-audit`)

الفواحص تطابق الأنماط، ولا ترى غياب فحوص الصلاحيات ولا إساءة استخدام منطق العمل (مثل IDOR). مهارة `skills/alharazin-security-audit/SKILL.md` مهارة تدقيق أصلية مقروءة بالوكيل تغطيها على ثلاث مراحل: **الاستطلاع** (خريطة نقاط الدخول وفحوص الصلاحيات وتدفقات البيانات)، ثم **الصيد الموجه بالتغطية** (السير على متطلبات ASVS التي بقيت بلا تغطية آلية وقراءة مسارات الكود الفعلية)، ثم **التحقق الخصم** (جولة تحقق جديدة تحاول دحض كل اكتشاف مرشح). وتُنتج وثيقة اكتشافات موحدة (`sdi-findings/1`) عبر `scripts/emit_findings.py` تفرض أحكاما صادقة: «مؤكد» فقط باختبار يعيد الإنتاج داخل حاوية، و«مرفوض» فقط بسبب مسجل، وكل ما عداه «يحتاج تحققا» — فبدون بيئة معزولة لا يُرقّى شيء ولا يُحذف شيء.

```bash
python3 skills/alharazin-security-audit/scripts/emit_findings.py candidates.json audit-findings.json
alharazin-security validate audit-findings.json
alharazin-security merge sdi-drift-out/findings.json audit-findings.json --out merged-out
```

الوثيقة المدموجة تغذي تتبع الانحراف (`alharazin-security run`) وحالة تغطية ASVS وحلقة الإصلاح أدناه؛ وحين يتفق التدقيق اليدوي مع فاحص على الثغرة نفسها في الموضع نفسه يُوسم الاكتشافان بأنهما يعزز أحدهما الآخر. نص المهارة عمل أصلي لهذا المستودع (فكرة مهارة تدقيق يقودها وكيل ليست جديدة؛ فقد روّج لها عمل Cloudflare المفتوح برخصة MIT).

### ما بعد اكتشاف الثغرات: الإصلاح بـ `alharazin-security fix`

السؤال الطبيعي: «إذا صار الكود أقل أمانا، هل تستطيع الأداة إصلاحه؟». الجواب الصادق: الأداة لا تحتوي أي نموذج ذكاء اصطناعي ولا تكتب التصحيحات بنفسها. إنها تشغّل **وكيلك أنت** (Claude Code أو Codex أو سكربت أو أي أداة لها سطر أوامر) على التراجعات، ثم تقرر هل **تقبل التعديل بوصفه مدعوما بالأدلة**. لا تدمج التعديل ولا ترفعه أبدا.

```bash
alharazin-security fix --since main~5 \
  --scan-cmd  "semgrep scan --config auto --sarif -o {out} {src}" \
  --test-cmd  "pytest -q" \
  --agent-cmd "claude -p \"$(cat {brief})\" --allowed-tools Edit" \
  --max-rounds 3
```

ما الذي يحدث:

1. تنشئ شجرة عمل git على فرع جديد باسم `sdi-drift/fix-<الوقت>`. شجرة عملك لا تُمس.
2. تفحص وتختار الاكتشافات المتراجعة (الجديدة منذ `--since`، أو كل اكتشافات الرأس HEAD)، وتكتب موجزا للإصلاح. الاكتشافات من فئة الأسرار (بيانات اعتماد مكتوبة في الكود) تُرسل موقعا فقط دون الكود. ونص الفاحص يُحاط بسياج على أنه بيانات غير موثوقة.
3. تشغّل أمر وكيلك ببيئة مسموحة محددة، دون صدفة، وبمهلة زمنية.
4. **لا تُقبل الجولة إلا إذا اجتازت كل البوابات**، وإلا أُعيد ضبط شجرة العمل وأُضيف السبب إلى الموجز التالي:
   - التعديل يمس الملفات المذكورة في الموجز فقط ويبقى تحت حد `--max-lines`
   - لا تغيير في ملفات الاختبار أو إعداد الاختبار أو CI أو إعداد الفاحص أو ملفات الإسكات
   - لا إضافة تعليق إسكات من نوع `nosec` أو `nosemgrep` أو `noqa: S...`
   - لا حذف مريب (حذف الكود لإخفاء الاكتشاف)
   - الوكيل لم ينفذ commit، وتاريخ git لم يتغير
   - نجح إعادة الفحص بالفاحص والإصدار ومجموعة القواعد نفسها، دون انخفاض في عدد الملفات المفحوصة
   - كل اكتشاف مستهدف اختفى، **ولم يظهر أي اكتشاف جديد**
   - أمر الاختبار ينجح (ويجب أن ينجح على الأساس أولا)
   - كل تعديل مقبول يُثبَّت (commit) ويُعاد التحقق منه في نسخة نظيفة جديدة (إعادة الفحص بالفاحص نفسه وإعادة الاختبارات)، حتى لا تؤثر ملفات غير متتبعة أو مستثناة في شجرة عمل الوكيل. مفعّل افتراضيا، ويعطّله `--no-clean-verify` (لا يُنصح بذلك)
   - بوابة اختيارية «الاختبار أولا»: `--security-test-cmd "pytest tests/test_sec.py"` (قابل للتكرار). يجب أن يفشل كل اختبار منها **على الأساس** (وإلا فهو لا يثبت شيئا ويرفض التشغيل أن يبدأ)، وأن **ينجح بعد التعديل**، في شجرة العمل وفي النسخة النظيفة. أضف أنماط `--security-test-file` ليتعذر على الوكيل تعديلها، وأبقِها خارج `--test-cmd`. معها توصف النتيجة بأنها «مدعومة باختبار»، وبدونها «بحسب الفاحص فقط»
   - فحص تحوير اختياري (مفعّل افتراضيا مع اختبارات الأمان، ويعطّله `--no-revert-check`): يُراجَع التعديل بالتراجع عنه ويجب أن **يفشل** كل اختبار أمان من جديد، وإلا فالاختبار لا يكشف الثغرة فعلا وتُرفض الجولة. التشغيل الناجح يوصف بأنه «مؤكد بالتحوير»
   - بوابة رأي ثان اختيارية: `--also-scan "<أمر فاحص>"` (قابل للتكرار، بعقد `{src}`/`{out}` نفسه). يجب أن يزيل التعديل الاكتشافات المستهدفة بحسب **كل** فاحص دون أن يضيف شيئا لدى أي منها. هذا يكشف التعديلات التي تخدع قواعد فاحص واحد، مثل إخفاء السر عبر متغير وسيط
   - عزل اختياري بالحاويات: `--sandbox auto` (الافتراضي) يشغّل أوامر الاختبار داخل Docker بلا شبكة (`--network none --cap-drop ALL --read-only`) عندما يتوفر Docker، ويوسم الدليل بأنه «دون عزل» عندما لا يتوفر، ولا يفشل التشغيل بسبب ذلك. الوضع `--sandbox docker` يفشل بأمان عند غياب Docker، و`--sandbox off` لا يستخدمه أبدا. يجب أن تعمل الأوامر داخل الصورة (`--sandbox-image`، الافتراضية `python:3.12-slim`). تحقق من إعدادك بالأمر `bash scripts/verify_docker.sh`
5. تُسجَّل كل جولة في سجل `ledger.jsonl` مترابط بالبصمات (بصمة الموجز، وبصمة الفرق، وبصمة الفحص، والحكم، والبوابات الفاشلة)، مع `report.html`. ويعرض التقرير أيضا **الانحراف الناتج عن الإصلاح**: الدرجة الأمنية التي أضافتها محاولات الإصلاح نفسها، بما فيها المرفوضة.

أضف `--pr-body review.md` لكتابة حزمة مراجعة بصيغة Markdown: الاكتشافات، وأدلة كل جولة، ومستوى الدليل (مؤكد بالتحوير، أو مدعوم باختبار، أو بحسب الفاحص فقط)، وحالة العزل، وما لم يُفحص، وقائمة تحقق للمراجع. تُبنى من بيانات التشغيل نفسه فقط، والأداة لا تفتح طلب دمج أبدا.

صياغة النتيجة دائما: «غائب بحسب الفاحص X، والاختبارات ناجحة، والمراجعة البشرية مطلوبة». لا تُكتب أبدا عبارة «تم الإصلاح» أو «آمن». رمز الخروج 0 فقط إذا غابت كل الاكتشافات المستهدفة، وإلا 1.

ملاحظات أمان: الوكيل الذي تصله بالأداة يعمل بصلاحياتك، فشغّل الوكلاء غير الموثوقين داخل حاوية أو جهاز افتراضي دون شبكة. أما أوامر الاختبار فيمكن عزلها بالحاويات عبر `--sandbox` (انظر أعلاه)، والتقرير يوضح دائما ما إذا جرى ذلك. `alharazin-security` ليست بيئة معزولة بذاتها. السلسلة المترابطة بالبصمات تكشف التلف العرضي والتعديل الجزئي فقط. وهي غير موقعة رقميا، فيستطيع أي شخص إعادة كتابة الملف كله، فاحتفظ بنسخة في CI إن احتجت دليلا أقوى. للتجربة السريعة بفاحص بسيط ووكيل مبرمج مسبقا: `python examples/run_demo.py`.

### الحالة والقيود الحالية (0.6.0rc1، إصدار مرشح)

قرار الإصدار: **غير جاهز للإصدار (NO-GO)**؛ انظر [RELEASE_READINESS.md](docs/assurance/RELEASE_READINESS.md) و[THREAT_MODEL.md](THREAT_MODEL.md).

- **المراجعة البشرية مطلوبة.** لا تعني أي نتيجة أن الشيفرة «آمنة» أو «أُصلحت»، ولم يوقّع أي مراجع أمني بشري على هذا الإصدار المرشح.
- **H-05 (التحقق الموثوق مقيّد).** يشغّل `fix` و`fix-check` البوابات والسجل والمفتاح بمستخدم نظام التشغيل نفسه الذي يعمل به الوكيل: فحص بالمستخدم نفسه، لا يمنع العبث. وقد نُفّذ مُتحقِّق اختياري يعمل بهوية نظام منفصلة (`verifier`، [إعداد المالك](docs/security/H05_VERIFIER.md))، لكنه لم يُعدّ ولم يُشغَّل على جهاز حقيقي؛ وإلى أن يثبت `verifier doctor` الفصل تبقى كل النتائج مقيّدة.
- **R17 مفتوح.** تعمل اختبارات العزل في CI على Linux (bubblewrap ووسيط الخروج والميزانية؛ وأي تخطٍّ يُفشل البوابة)، ولا تعمل على macOS، ومراجعة العزل البشرية مفتوحة.
- **عزل os-sandbox على macOS مقيّد (RESTRICTED).** لعزل المراجِعين عبر Seatbelt قيود مسمّاة (`alharazin_security/reviewiso.py`) تظهر في كل سجل.
- **المقدِّر تجريبي.** معايَر على 3 تشغيلات مسجّلة فقط (خطأ عدد الاستدعاءات بطريقة استبعاد تشغيل واحد: متوسط 64%، وأقصى 98%)، ولا يصلح لاعتماد الميزانيات.
- **المنصات.** Claude Code: آخر اختبار قبول أجراه المالك كان على إصدار مرشح سابق (0.5.0rc4، aedd8f8) ولم يُكرَّر على هذا الإصدار. ومحوّلات Copilot CLI وAntigravity (`agy`) وGemini CLI وOpenCode وomp مختبرة على برامج وهمية فقط. Codex: شُغّل قبول سابق على 17ad29b، أما على الإصدارات المرشحة الحالية فقد حجب المزوّد خطوات التقييم (C5–C15)، فلا ندّعي شيئًا لهذا الإصدار. Antigravity وGemini CLI: لم يُشغَّلا، ولا ندّعي دعمهما. انظر [PLATFORM_COMPATIBILITY_MATRIX.md](docs/assurance/PLATFORM_COMPATIBILITY_MATRIX.md).
- **المقارنات المعيارية.** لم يُشغَّل Bench7. توجد بيئة مقارنة (`bench/compare/`) جُرّبت بنموذج وهمي فقط، وحقيقتها المرجعية كتبها المؤلف ولم تُراجَع باستقلال. ولا ندّعي أي تفوق أو أفضلية مقارنة بأي أداة أخرى.
- النتائج قابلة للمقارنة فقط ضمن الفاحص نفسه ومجموعة القواعد نفسها، والفاحص لا يرى كل شيء، وقد يخفي الوكيل مشكلة عنه (يوضحه `tests/test_v03.py`). أوزان SDI تقدير اجتهادي، وإخفاء الأسرار وسياج البيانات غير الموثوقة جهد بأفضل ما يمكن.
- يكتب Semgrep مسارات مطلقة: مرر `--root`. وBandit وCodeQL يسردان القواعد التي أُطلقت فقط، فلا يمكن التحقق من مجموعة قواعدهما.

### ما لا تفعله الأداة

- لا تكتشف الثغرات: تقارن ما يكتشفه فاحصك.
- لا تصلح شيئا بنفسها ولا تحتوي نموذج ذكاء اصطناعي. جودة الإصلاح بقدر جودة الوكيل الذي توصله بها، وكثير من الاكتشافات يحتاج إنسانا.
- بوابات الإصلاح تكشف الطرق الشائعة لتزييف الإصلاح، لكنها لا تكشفها كلها. راجع الفرع.
- لا تتحقق من إمكانية استغلال الثغرة. اكتشافات SAST مؤشرات تحتاج تحققا.
- الاكتشاف الذي اختفى لأن الملف حُذف أو الكود نُقل خارج نطاق الفحص يبدو إصلاحا. أبقِ نطاق الفحص ثابتا بين الدورات.
- تُطابَق الاكتشافات ببصمة الفاحص، أو بالقاعدة والملف ونص المقطع إن لم يعطِ الفاحص بصمة. وإعادة كتابة السطر المشار إليه بشكل كبير قد تبدو إصلاحا واحدا واكتشافا جديدا.
- احفظ فحوصات الأساس في مكان لا يستطيع الوكيل قيد الاختبار تعديله.

### الخلفية والأعمال المشابهة

يُعرَّف المؤشر في المستودع البحثي المرافق [security-drift-research](https://github.com/mralharazin95/security-drift-research) (التطبيق المرجعي، و150 لقطة، وقواعد Semgrep للتقنية المالية). والورقة قيد المراجعة في Computers & Security ولم تُنشر بعد.

أعمال مشابهة لكن مختلفة في النطاق:

- [نمط الانحراف الأمني](https://www.agentpatterns.ai/security/security-drift-iterative-refinement/) في agentpatterns.ai يصف نقاط تحقق أمنية في حلقات الوكلاء. هذا المشروع أداة تنفذ القياس.
- [secdrift_revised](https://github.com/widdendream/secdrift_revised) معيار اختبار للانحراف الخاص بالقطاعات في الكود المولَّد، وليس أداة لمستودعك.
- [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) تدقق قاعدة الكود في لحظة واحدة وتدعم التشغيل المتكرر. أما `alharazin-security` فتقيس التغير بين التشغيلات وتتحقق من أنها قابلة للمقارنة.
- لدى SARIF حالات أساس وبصمات، ومنصات مثل DefectDojo تتتبع دورة حياة الاكتشاف. تضيف `alharazin-security` فوق هذه الفكرة الانحراف الموزون لكل CWE والتراجع الإجمالي وفحص القابلية للمقارنة.

### التطوير

```bash
python -m unittest discover -s tests -v
```

### الرخصة

MIT. المؤلف: محمود جميل مسعود الحرازين.
