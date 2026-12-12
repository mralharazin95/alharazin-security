# External verification runner — security review record

Component: `alharazin_security/runner.py` (`alharazin-security runner serve|verify`). Threat model: `docs/security/TRUSTED_RUNNER_THREAT_MODEL.md`.
All rounds are preserved; nothing below is a claim that the runner is secure. A human review has not happened.

## Round 1 — v1 (commit 9d511e3), reviewers: Codex (read-only) + fresh Claude subagent with PoCs
High: verifier replaced by a package in the checkout (`python -m` from the clone's directory) → owner code execution; the engine evaluated the
plan's recorded repository, not the private clone (so the first end-to-end run was NOT valid evidence and is kept labelled INVALID); sandbox
fail-open (`sandbox=auto` falls back to the host when the scrubbed environment loses Docker); branch/tag ambiguity; arbitrary file overwrite
and deletion through symlinks in the agent-writable spool; incomplete evidence verification. Medium: descendants survive the timeout, FIFO plan
blocks, RecursionError ends the session, concurrent writers break the chain, resource limits miss parent stages.

## v2 corrections (1920b41, 8b32933)
`python -I -m` + `PYTHONSAFEPATH` + empty working directory; explicit `--repo` override in the engine; plan must use sandbox `docker` with a
digest-pinned image; owner Docker endpoint passed explicitly; `--no-tags` clone and ref resolution checks; directory fds with
`O_NOFOLLOW|O_DIRECTORY`, `O_EXCL` random temp names, fd-relative rename/unlink; verification reconciles audit records, results, nonces and
output hashes, `--expect-head`; process-group kill; `O_NONBLOCK` plan/request opens; catch-all fail-closed; exclusive lock. 27 tests.

## Round 2 — Codex re-review of v2 (10-qa/codex-rereview.md) and corrections (edf58ef, 7e94533)
Confirmed closed: the round-1 defects above. New: repository hooks during verification (fixed: `core.hooksPath=/dev/null` for every git
started by fix-check/verify-repair), DOCKER_CONFIG forwarding (removed), host scanner under scope `tests` and mutable scanner image (runner
requires scope `all` + digest-pinned scanner image), spool ancestor race (fd-walk from the repository root), Docker endpoint precedence
(RR-3), evidence inventory (RR-5), container cleanup on timeout (RR-4, open).

## Round 3 — adversarial review (fresh Claude subagent, commit 7e94533)
Result: core guarantees not broken. Tried and held: clone configuration injection from an agent-controlled `.git` (core.fsmonitor,
core.sshCommand, filter smudge/process with `.gitattributes`, uploadpack.packObjectsHook) — no marker fired, the clone has a fresh config;
verifier shadowing; HMAC forgery/substitution of results and audit lines; commit/plan/base rebinding; replay across restarts; planted result
symlinks; tags; request injection, FIFO, oversize, non-UTF-8, symlinked requests; environment leakage. Findings: RUN-F1 disk exhaustion via
the container bind mount (open), RUN-F2 plan file inside the repository (fixed fdb6598), RUN-F3 swapped spool folder ends the loop (fixed
fdb6598).

## End-to-end evidence (real engine, Docker)
`acceptance/hardening/07-runner/e2e-v4-final`: plan with Docker + digest-pinned test and scanner images; the private clone was evaluated;
tests and scanner in Docker; ACCEPTED `host-agent, mutation-checked`; verify-repair 0; `runner verify --expect-head` intact; a hook planted in
the workspace did not run during verification.

## Host permission decisions
The runner never asks for or performs a host-denied operation: the agent only writes a JSON file into a folder it already controls; the
owner decides to start the runner and which plan, base, CLI and evidence directory it uses.

## Limits (cannot be enforced here)
L1 trust in OS/git/Python/Docker; L2 key readable after a host-sandbox escape; L3 proves what ran, not correctness; L4 code under test is
contained by Docker, not by the runner; L5 floods bounded, not prevented; L6 the owner must start it; L7 tail truncation needs the head;
RUN-F1 disk quota; RR-4 container lifetime.
