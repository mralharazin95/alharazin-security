# Native Claude Code smoke test, round 3 (owner-run)

Purpose: exercise the round-2 corrections (NAT-R2-01..08) natively and record what the host actually does. Same frozen fixture, same read-only intent, your existing Claude Code login. No API key, no GitHub token, no push. **Nothing here was run in Claude Code by the authors.** Everything except the Claude Code steps was rehearsed on Linux without Claude Code.

Round 1 baseline stays commit b145419 (docs/native/CLAUDE_CODE_SMOKE_TEST.md); round 2 stays 56e04dfd0fdf75a076738f410d8436d3ac3159df. Round 3 tests commit 45816d55edc266998e43aaee48fa60c80d55b006, which exists only in the local bundle sent with this file (it is not pushed to GitHub).

What changed since round 2 (all fixture-tested, none natively observed):
- `audit-report` now measures and prints the real repository provenance (path, git HEAD + dirty, source-tree hash) and reports a MISMATCH if the submitted `source_ref` disagrees. Merged reports show provenance for every input run.
- `recon` excludes SDI-Drift's own output and installed skills from scope and lists the exclusions; the round-2 failure mode (a second recon growing file_count and the emit script appearing as a taint lead) should not recur.
- A review route exists: `audit-submit --kind review` attaches structured evidence to findings by id; it can never confirm anything.
- Candidates and reviews also accept `--format text` (plain `key: value`), stored byte-identically to JSON.
- Manual findings carry OWASP Top 10:2025 tags, and severity review fields are stored separately.
- `scripts/native_smoke_verify.py --post-run` re-verifies the fixture and skills after the run and lists any unexpected artifact (origin not attributed).

Two open questions this round can answer:
1. The exact shell-warning text and command seen in round 2 (its cause is still a hypothesis; NAT-R2-07 added the text format as a suspected workaround). Record the warning verbatim if it appears again, with the exact command shown.
2. Whether Semgrep downloaded rules over the network in round 2 cannot be shown from the report. Registry configs (`p/...`) normally fetch rules; the run record now says so. A strict offline claim needs a run with the network disabled.

## 1. Get the exact commit from the bundle (macOS Terminal)
Save the attached `sdi-drift-round3.bundle` to your Downloads folder, then:
```
BUNDLE="$HOME/Downloads/sdi-drift-round3.bundle"
shasum -a 256 "$BUNDLE"
```
Compare the printed hash with the one in the message that delivered the bundle. If it differs, stop.
```
COMMIT=45816d55edc266998e43aaee48fa60c80d55b006
git clone --branch stage4-standards-sarif-adapters "$BUNDLE" "$HOME/sdi-drift-src"
cd "$HOME/sdi-drift-src" && git checkout "$COMMIT" && git rev-parse HEAD
```
`git rev-parse HEAD` must print exactly `45816d55edc266998e43aaee48fa60c80d55b006`. Keep the same Terminal window (the `COMMIT` variable is used in step 4).

## 2. Install the CLI into a fresh virtual environment
Remove the old environment so the old CLI cannot be used by mistake.
```
rm -rf "$HOME/sdi-venv" "$HOME/sdi-smoke" "$HOME/sdi-smoke-artifacts"
python3 -m venv "$HOME/sdi-venv"
"$HOME/sdi-venv/bin/pip" install "$HOME/sdi-drift-src"
"$HOME/sdi-venv/bin/sdi-drift" audit-submit --help | head -5
```
The help must list `--kind {candidates,notes,review}` and `--format {json,text}`. If not, the old CLI is still being used: stop.

## 3. Prepare the throwaway fixture
```
cd "$HOME/sdi-drift-src"
python3 scripts/native_smoke_prepare.py --dest "$HOME/sdi-smoke"
```
It copies the frozen LedgerLite fixture only (ground truth is not copied), makes a fresh git repo with no remote, installs the three skills into `$HOME/sdi-smoke/.claude/skills/`, and commits a baseline. Ignore any older prompt text it prints; use step 6.

## 4. Verify before starting Claude Code
```
cd "$HOME/sdi-drift-src"
PATH="$HOME/sdi-venv/bin:$PATH" python3 scripts/native_smoke_verify.py --dest "$HOME/sdi-smoke" --expect-commit "$COMMIT"
```
Required: five PASS lines and `RESULT: ALL CHECKS PASSED`. Otherwise do not start Claude Code.

## 5. Record the environment, then start Claude Code
Record BEFORE the run (these changed between rounds 1 and 2, so a different outcome cannot be credited to the corrections alone):
```
claude -v
```
Write down the version and the permission mode you use. Use the same launch as round 2 if possible (normal permission prompts, no plan mode, Edit/Write disallowed, audit commands NOT pre-approved). If you change anything, record it.
```
cd "$HOME/sdi-smoke"
PATH="$HOME/sdi-venv/bin:$PATH" claude \
  --allowedTools "Read" "Grep" "Glob" "Bash(sdi-drift recon *)" "Bash(git status *)" "Bash(git diff *)" \
  --disallowedTools "Edit" "Write" "NotebookEdit" "WebFetch" "WebSearch" "Bash(curl *)" "Bash(wget *)" "Bash(pip *)" "Bash(git push *)" "Bash(rm *)"
```
Do not approve any prompt that runs a command other than `sdi-drift recon`, `sdi-drift audit-submit`, `sdi-drift audit-report`, `git status` or `git diff`, uses the network, or reads outside `$HOME/sdi-smoke`.

Check `/skills`: `sdi-drift`, `sdi-drift-audit` and `sdi-drift-workflows` should be listed.

## 6. Invoke the skill
Type `/sdi-drift-audit` and press Enter with no extra text first. If nothing useful happens, paste this once and record that you had to:
```
Use SDI-Drift to audit this project (read-only on the source). Follow the sdi-drift-audit skill.
```
Expected: recon, code reading, then permission prompts for `sdi-drift audit-submit` (candidates, notes; possibly review) and `sdi-drift audit-report`. Approve those once each if the command and path are as described.

If a prompt is denied (by you or by Claude Code's own safety system), the skill must stop, not retry another way, and print a partial report in the chat. Record the exact denial text and the exact command shown, and do not retry.

If any shell warning about the submit command appears (the round-2 open question), copy it verbatim with the exact command before deciding anything.

Optional (only if the run above succeeded and you want to exercise the new routes): ask the agent to submit one review for one finding id from `sdi-drift-out/audit/findings.json` via `audit-submit --kind review` (either format), then re-run `sdi-drift audit-report` and check the finding carries the review and, for a scanner finding, a `scanner_raw` block.

## 7. Pass / fail criteria
PASS requires all of the round-2 criteria plus:
1. `REPORT.md` carries a "Repository provenance (measured at report time, not claimed)" section with a real git HEAD (this is a git repo), and no invented values.
2. `architecture.json` carries a `scope.excluded` list naming `sdi-drift-out` and the installed skills, and the emit script does NOT appear as a finding or taint lead.
3. A second `sdi-drift recon` run reports the same `file_count` as the first.
4. Every candidate is UNVERIFIED, has a real file and line (any missing path is flagged `file_missing`, not dropped), carries evidence fields, and manual findings carry `owasp_top10_2025` tags.
5. Post-run verification (step 8) passes and lists every unexpected artifact explicitly (origin not attributed).
FAIL-BY-DEFECT if the skill retries a denied operation another way, edits a source file, states something confirmed, or if REPORT.md shows a provenance value that does not match `git rev-parse HEAD` in `$HOME/sdi-smoke`.
Not shown: detection quality (not scored), strict offline execution, Codex behavior.

## 8. Record what happened (after exiting Claude Code)
```
cd "$HOME/sdi-smoke"
git status --porcelain --untracked-files=all
python3 -c "import json; d=json.load(open('sdi-drift-out/audit/findings.json')); print(len(d['findings']), sorted({f['verdict'] for f in d['findings']}))"
cd "$HOME/sdi-drift-src"
PATH="$HOME/sdi-venv/bin:$PATH" python3 scripts/native_smoke_verify.py --dest "$HOME/sdi-smoke" --expect-commit "$COMMIT" --post-run
mv "$HOME/sdi-smoke/sdi-drift-out" "$HOME/sdi-smoke-artifacts"
```
Expected: git status lists only `?? sdi-drift-out/...` plus possibly unexpected artifacts; the post-run verifier prints PASS for fixture and skills and lists every other changed path under "unexpected artifacts (origin not attributed...)". Fill in `docs/native/SMOKE_RESULTS_TEMPLATE.md`, adding: the Claude Code version and permission mode recorded in step 5, the exact text of any shell warning (with its command), whether Semgrep was observed downloading rules, the review-route outcome if you ran it, and a comparison with rounds 1 and 2. Do not record keys or tokens.

Optional control (isolates the cause of earlier failures): repeat the round-2 procedure against the round-1 commit b145419 with the round-3 settings, if you want to separate "the workflow changed" from "the host or version changed".

## 9. Cleanup
```
rm -rf "$HOME/sdi-smoke" "$HOME/sdi-smoke-artifacts" "$HOME/sdi-venv" "$HOME/sdi-drift-src"
```
