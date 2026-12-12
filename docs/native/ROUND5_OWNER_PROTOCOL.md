# Round 5 owner protocol (local, no paid API, no real agent)

Tested code: commit 1ab9ba9db93b1f2603f206823537e4f3207ec949 (local bundle only, not pushed). Set `COMMIT=1ab9ba9db93b1f2603f206823537e4f3207ec949` in step 1. Everything below marked "owner-run" was NOT executed by the authors; Docker is not usable in the authoring sandbox.

## Labels you must keep
- The repair agent in the end-to-end run is SYNTHETIC (a fixed edit script). It shows the gates work, not that an AI agent can repair code.
- The default scanner is a SIMULATED stand-in. Use `SCANNER=semgrep` only with Semgrep installed; then the rule file is bench/rules/ledgerlite-cwe78.yml (local, pinned by sha256 in E2E_EVIDENCE.json).
- The security test is printed-outcome based. A reviewer record pins its sha256, but the reviewer field in the sample is a placeholder until a person fills it in.

## 1. Get the commit
Same bundle procedure as Round 4: verify the bundle sha256 against the message, clone, `git checkout <COMMIT>`, check `git rev-parse HEAD`.

## 2. Docker-required segment (owner-run, Mac with Docker running)
```
cd ~/sdi-drift-src
sh scripts/r5_owner_docker_check.sh
```
It runs the self-check, then the LedgerLite end-to-end repair with `--sandbox docker --sandbox-scope all`, then both Round 5 test files. Expected: `E2E_EVIDENCE.json` shows scope tests/scanner/agent all true and agent_network none; the two Docker-gated tests run instead of skipping. If Docker is not running the script stops (fail closed).

## 3. Observe scanner network access (R5-05, protocol)
Run the scanner under `--sandbox-scope all` (network none) and note whether it works offline. For Semgrep use only local rules with metrics off (the e2e script does this: `--metrics=off --disable-version-check`, local `--config` file). If the scanner needs the network it fails in the box; record that. Do not switch to `--agent-network bridge` for the scanner: that flag only affects the agent.

## 4. Permission mode (R5-05, protocol)
When you run Claude Code natively, record `claude -v`, the permission mode and launch flags BEFORE the run and the permission mode AFTER the run. Any transition (for example Manual to Auto) is an observation to report with the exact text; the code cannot prevent or explain it. No mechanism is added to bypass host safety classifiers; stop-on-denial is unchanged.

## 5. Report back
Paste: the E2E_EVIDENCE.json, the unittest output (executed, passed, failed, skipped), and any transition or network observation. Skips must be reported as skips.
