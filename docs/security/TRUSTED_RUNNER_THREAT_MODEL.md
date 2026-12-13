# Trusted external verification runner — threat model (written before the implementation)

## Purpose
Let a host agent (Codex, Claude Code, any host that can write a file in its workspace) ask for an **independent verification** of its repair
without the agent itself getting Docker, escalation or broader permissions. The owner starts the runner once, in the owner's own terminal,
outside every agent sandbox. The runner is not a way around a host restriction: it only runs fixed verification operations that the owner
pre-authorised for one repository, and the agent only ever reads results.

## Actors and trust
| Actor | Trust | Can |
|---|---|---|
| Owner | trusted | starts/stops the runner, chooses repo, operations, approved plan fingerprints, CLI path, limits, key and evidence directory |
| Host agent | **untrusted** | write files in the workspace (including the request spool and the repository's `.git`), read the workspace |
| Repository content | **untrusted** | anything the agent wrote: code, tests, git objects, config files |
| Runner process | trusted (owner's user) | read the repo through `git clone`, run the allow-listed CLI, write the evidence directory |
| Host OS / Docker daemon / git | trusted platform | — |

## Assets
A1 host system and Docker daemon (must not become reachable by the agent); A2 runner key (authenticates results; never in the workspace);
A3 evidence directory and audit log (independent of the workspace); A4 the owner's approval (plan fingerprints); A5 integrity of each result.

## Threats and controls
| # | Threat | Control (enforced in code unless marked) |
|---|---|---|
| T1 | agent asks for an arbitrary command or extra flags | requests are JSON with a closed schema (`v`, `op`, `commit`, `plan_sha256`, `nonce`, `created`); unknown keys, wrong types or values outside strict regexes are rejected; argv is built only from the owner's fixed template; no shell |
| T2 | agent asks for an operation the owner did not allow | `op` must be in the owner's `--allow` list (subset of `fix-check`, `verify-repair`) |
| T3 | agent asks to verify an unapproved plan | `plan_sha256` must be in the owner's `--approved-plan` list |
| T4 | agent changes files while the runner works (TOCTOU) | the runner clones the repository into its own temporary directory and checks out the requested commit detached; it never runs in the workspace |
| T5 | malicious repository config/hooks run on clone | clone with `core.hooksPath=/dev/null`, no global/system git config (`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`), hooks are not copied by clone |
| T6 | replayed or stale requests | each nonce is recorded with `O_CREAT|O_EXCL` in the evidence directory before anything runs (survives restarts); requests older than the TTL or from the future are rejected |
| T7 | spool tricks: symlinks, FIFOs, huge files | request files are opened with `O_NOFOLLOW`, must be regular files ≤ 4 KiB, the spool must not be a symlink |
| T8 | forged or edited results | every result and audit-log line carries HMAC-SHA256 with the runner key; the audit log is a hash chain; `runner verify` checks both |
| T9 | key or evidence exposed to the agent | key file must be a regular 0600 file outside the repository; evidence directory must be outside the repository; both are refused otherwise |
| T10 | resource exhaustion | per-operation wall-clock timeout, POSIX rlimits (CPU, address space, file size, process count) on the child, request size cap, `--max-requests` per session |
| T11 | environment leakage (tokens in env) | child environment is rebuilt from a minimal allow-list (`PATH`, `LANG`, `HOME`=temp dir) |
| T12 | Docker socket exposure | the runner never passes a socket or Docker access to the agent; Docker is used only by the engine's own sandbox (`--sandbox docker`, digest-pinned image) inside the runner's child |
| T13 | silent failure | every request produces a signed result: `completed` (with the exit code) or `rejected` (with the reason); nothing runs after a validation error (fail closed) |
| T14 | log injection | reasons and fields are written as JSON values; the agent-supplied request is stored only as its sha256 plus validated fields |
| T15 | symlinks in the agent-writable spool (planted result names, swapped `requests/`/`results/`, symlinked ancestors) | every spool path component below the repository is checked; directories are opened with `O_NOFOLLOW|O_DIRECTORY` per pass and every read, write, rename and unlink is relative to those fds; results are written with `O_CREAT|O_EXCL|O_NOFOLLOW` under a random name and renamed (a planted symlink is replaced, never followed) |
| T16 | the scrubbed environment silently loses Docker, so `sandbox=auto` falls back to the host | the owner's Docker endpoint is resolved at start and passed as `DOCKER_HOST`; the approved plan must say sandbox `docker` with a digest-pinned image, otherwise the request is rejected |
| T17 | the checkout shadows the verifier (`python -m` imports from the working directory) | default CLI is `python -I -m alharazin_security`, `PYTHONSAFEPATH=1`, the working directory is a separate empty folder, an owner `--cli` must be absolute |
| T18 | descendants outlive the timeout and keep writing | each child runs in its own session; the whole process group is killed on timeout and on exit |
| T19 | two runners interleave the audit chain; a truncated log | an exclusive lock per evidence directory; `serve` prints the final audit head, `runner verify --expect-head` checks it; verify also reconciles every `completed` record with its stored result, the result's nonce with its directory, and every output hash |
| T20 | a FIFO or special file as plan or request blocks the runner | plan and requests are opened `O_NONBLOCK|O_NOFOLLOW` and must be regular files; any unexpected exception becomes a signed rejection (the session continues) |
| T21 | branch/tag name ambiguity (a tag named like the plan branch) | clone with `--no-tags`; the branch, `refs/heads/<branch>` and `HEAD` must all resolve to the requested commit before anything runs |

## Correction after the independent review (version 1 -> 2)
Version 1's end-to-end run reported a private-clone verification, but the engine's `fix-check --plan` used the repository path recorded in the
plan, so it evaluated the original repository (read-only use; no change was left there). Version 2 adds an explicit `--repo` override in the
engine (the plan's base and branch must exist in that checkout) and the runner passes its private clone that way.

## Limits that cannot be enforced (reported honestly)
L1 The runner trusts the host OS, git, Python and Docker; a vulnerability in git's object parsing reachable through an agent-written `.git`
is out of scope. L2 If the agent escapes its own host sandbox it runs as the owner's user and can read the key. L3 The runner proves *what it
ran and what came out*, not that the repair is correct; correctness is the engine's gates plus human review. L4 Code under test is
agent-written by design; its containment is the engine's Docker sandbox profile, not the runner. L5 A flood of requests is bounded by
`--max-requests` and the size cap, not prevented. L6 The owner must start the runner; nothing here makes an approval for them. L7 Without `--expect-head` (or an external copy of the head) a
truncated audit tail cannot be distinguished from a shorter session.
