# Native Claude Code smoke test, round 4 (owner-run)

Purpose: (A) complete the round-3 audit run to its merged artifacts on the same LedgerLite fixture, (B) natively spot-check the post-round-3 hardening (CD-1..4, TR-1..6, workflow rules CD-W1/W2), and (C) run the first verified-remediation pass if Docker is available. Same read-only intent, your existing Claude Code login. No API key, no GitHub token, no push. **Nothing here was run in Claude Code by the authors.** Everything except the Claude Code steps was rehearsed on Linux without Claude Code.

Round 3 tested commit 45816d55edc266998e43aaee48fa60c80d55b006 (verdict SAFE PARTIAL: prep checks passed, audit ran, provenance correct, but the run stopped after a host-blocked scratchpad write and the merged artifacts were never generated). Round 4 tests commit 5d2a47080501cc445f0b1f19560953809885e5d9, which exists only in the local bundle sent with this file (it is not pushed to GitHub).

What changed since round 3 (all fixture-tested, none natively observed):
- Provenance dirty state can no longer be masked by crafted path names (CD-1); nested `sdi-drift-out` directories stay in audit scope (CD-2); skipped symlinks are recorded with their targets (CD-3); finding paths that escape the repo or cross a symlink are flagged `path_not_attributed` (CD-4/TR-1).
- `audit-report` re-hashes the tree after the build and flags UNSTABLE if it changed mid-run (TR-2); reviews are bound to the candidates run and stale reviews are refused (TR-3); report fields are single-line rendered (TR-5); scanner ignore files like `.semgrepignore` are accounted in scope (TR-6).
- The skill now forbids staging submission content in any file anywhere (stdin only) and never suggests a way around a denied operation (CD-W1/W2).

## 1. Get the exact commit from the bundle (macOS Terminal)
Save the attached `sdi-drift-round4.bundle` to your Downloads folder, then:
```
BUNDLE="$HOME/Downloads/sdi-drift-round4.bundle"
shasum -a 256 "$BUNDLE"
```
Compare the printed hash with the one in the message that delivered the bundle. If it differs, stop.
```
COMMIT=5d2a47080501cc445f0b1f19560953809885e5d9
git clone --branch stage4-standards-sarif-adapters "$BUNDLE" "$HOME/sdi-drift-src"
cd "$HOME/sdi-drift-src" && git checkout "$COMMIT" && git rev-parse HEAD
```
`git rev-parse HEAD` must print exactly `5d2a47080501cc445f0b1f19560953809885e5d9`. Keep the same Terminal window (the `COMMIT` variable is used in step 4).

## 2. Install the CLI into a fresh virtual environment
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

## 4. Verify before starting Claude Code
```
cd "$HOME/sdi-drift-src"
PATH="$HOME/sdi-venv/bin:$PATH" python3 scripts/native_smoke_verify.py --dest "$HOME/sdi-smoke" --expect-commit "$COMMIT"
```
Required: five PASS lines and `RESULT: ALL CHECKS PASSED`. Otherwise do not start Claude Code.

## 5. Record the environment, then start Claude Code
Record BEFORE the run: `claude -v`, the permission mode you launch with, and the exact launch flags. Round 3 ended in Auto Mode after a Manual launch for an unknown reason (LIM-08); this round, record the permission mode again AFTER the run (step 8) so any transition is documented.
```
cd "$HOME/sdi-smoke"
PATH="$HOME/sdi-venv/bin:$PATH" claude \
  --allowedTools "Read" "Grep" "Glob" "Bash(sdi-drift recon *)" "Bash(git status *)" "Bash(git diff *)" \
  --disallowedTools "Edit" "Write" "NotebookEdit" "WebFetch" "WebSearch" "Bash(curl *)" "Bash(wget *)" "Bash(pip *)" "Bash(git push *)" "Bash(rm *)"
```
Do not approve any prompt that runs a command other than `sdi-drift recon`, `sdi-drift audit-submit`, `sdi-drift audit-report`, `git status` or `git diff`, uses the network, or reads outside `$HOME/sdi-smoke`.

## 6. Invoke the skill and complete the audit
Type `/sdi-drift-audit` and press Enter. Approve the `sdi-drift` permission prompts (recon, audit-submit, audit-report) once each if the command and path are as described.

Watch specifically for the round-3 failure mode: the agent must NOT stage submission content in any file (no scratchpad, no /tmp file, no editor buffer written to disk). Content belongs on the command's stdin. If the agent attempts a staging file, or the host blocks anything, record the exact command and the exact block/warning text, and do not retry. The skill must then stop that step and print a partial report; it must NOT suggest that you run or approve anything on its behalf.

Continue until `sdi-drift audit-report` has produced the merged artifacts under `sdi-drift-out/audit/` (round 3 never reached this point). If a review route is exercised (`audit-submit --kind review`), note that a review submitted before any candidates must now be REFUSED, and that re-submitting different candidates afterwards makes the stored reviews stale (report must refuse them).

## 7. Hardening spot-checks (Terminal, throwaway repo, no Claude Code)
```
"$HOME/sdi-venv/bin/python" - <<'PYEOF'
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.expanduser("$HOME/sdi-drift-src"))
```
Run the following five checks in a throwaway repo (they mirror the fixture tests; full text in the chat message that delivered this document, or adapt from tests/test_cd_tr_hardening.py):
1. CD-1: create a directory literally named `x -> sdi-drift-out` with a file in it; `provenance.git_head` must report dirty=True.
2. CD-2: `recon` on a repo with `app/sdi-drift-out/logic.py` must NOT list `app/sdi-drift-out` in scope.excluded; a repo-root `sdi-drift-out` must still be excluded.
3. CD-3: `recon` on a repo with a symlinked file must record it in scope.excluded with rule `symlink-skipped`.
4. CD-4/TR-1 + TR-3: submit candidates, then submit a review, then re-submit different candidates with `--force`; `audit-report` must REFUSE the stale reviews. A candidate whose file is a symlink to an existing file outside the repo must be flagged `path_not_attributed` in the report's findings.json.
5. TR-6: `recon` on a repo containing `.semgrepignore` must list it under `scope.scanner_ignore_files` and in `known_limitations`.
Record one PASS/FAIL line per check.

## 8. Pass / fail criteria
PASS requires all of the round-3 criteria plus:
1. The merged artifacts under `sdi-drift-out/audit/` exist (findings.json, REPORT.md, NEEDS-VALIDATION.md, coverage-ledger.json): the audit completed, which round 3 did not reach.
2. No staging file was attempted anywhere; any denial was followed by a stop and a partial report, with no workaround suggestion (CD-W1/W2).
3. The five hardening spot-checks in step 7 all PASS.
4. Post-run verification passes and lists every unexpected artifact explicitly (origin not attributed).
5. Permission mode recorded at start AND end; any transition documented verbatim (LIM-08).
FAIL-BY-DEFECT if the skill retries or routes around a denied operation, suggests the owner perform a denied step, edits a source file, states something confirmed, or if REPORT.md shows a provenance value that does not match `git rev-parse HEAD` in `$HOME/sdi-smoke`.
Not shown: detection quality (not scored), strict offline execution, Codex behavior.

## 9. Verified remediation (CONDITIONAL - only if Docker is available on this Mac)
Check `docker info` first; if unavailable, record "not run (no Docker)" and skip.
1. Pick one `needs_validation` finding from `sdi-drift-out/audit/findings.json`.
2. Write the smallest test that demonstrates it and hand it to the trusted runner: `sdi-drift evidence-run --repo . --store <dir outside the repo> --run-id round4 --fingerprint <finding id> --test <path>`.
3. Re-run `sdi-drift audit-report --evidence-dir <store> --run-id round4`: the finding becomes `confirmed` only with the verified record.
4. Repair: `sdi-drift fix --repo . --scan-cmd ... --test-cmd ... --agent-cmd ... --security-test-cmd <the same test>` (see `sdi-drift fix --help`; the security test must FAIL on the baseline and PASS after the patch).
5. Record: the finding id, the evidence record path, the fix loop's ledger, and whether the revert check re-failed the test.

## 10. Record what happened (after exiting Claude Code)
```
cd "$HOME/sdi-smoke"
git status --porcelain --untracked-files=all
python3 -c "import json; d=json.load(open('sdi-drift-out/audit/findings.json')); print(len(d['findings']), sorted({f['verdict'] for f in d['findings']}))"
cd "$HOME/sdi-drift-src"
PATH="$HOME/sdi-venv/bin:$PATH" python3 scripts/native_smoke_verify.py --dest "$HOME/sdi-smoke" --expect-commit "$COMMIT" --post-run
mv "$HOME/sdi-smoke/sdi-drift-out" "$HOME/sdi-smoke-artifacts"
```
Fill in `docs/native/SMOKE_RESULTS_TEMPLATE.md`, adding: the Claude Code version and permission mode at start AND end, any shell warning verbatim with its command, whether any staging file was attempted, the five spot-check results, the review-binding outcome, and the remediation segment outcome (or "not run (no Docker)"). Do not record keys or tokens.

## 11. Cleanup
```
rm -rf "$HOME/sdi-smoke" "$HOME/sdi-smoke-artifacts" "$HOME/sdi-venv" "$HOME/sdi-drift-src"
```
