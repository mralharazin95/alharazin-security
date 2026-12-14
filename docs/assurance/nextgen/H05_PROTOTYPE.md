# H-05 trust-separation prototype (Linux container only)

Status: **prototype, tested only inside disposable Docker containers**, revision 2 (after an independent AI review). Nothing was installed
on the owner's macOS host. No host user, group, launchd/systemd unit, sudoers entry or privileged setting was created or changed.

This file follows the owner's authorization of 2026-12-14: "develop/test a trust-separation prototype in a disposable isolated
environment only (Linux container first)". It implements option A of [H05_SEPARATION_DESIGN.md](H05_SEPARATION_DESIGN.md) as a
stand-alone prototype. It is **not** wired into `alharazin_security/repair.py`.

**Code** (`prototypes/h05_separation/`, stdlib Python only, no network):
- `common.py`, `service.py`, `client.py`, `attacks.py`, `install.sh`, `run_inside.py`, `run_tests.sh`.
- `legacy_v1/` holds the reviewed revision-1 `common.py`, `client.py` and `service.py`, byte for byte (sha256 `ea4d6a2a…`, `67dfb01d…`,
  `17e7f6a7…`, matching the review). It is used **only** to show each finding failing before the fix.

**Run:** `prototypes/h05_separation/run_tests.sh`. It starts three throwaway containers (`docker run --rm --network none`) from the local
`python:3.12-slim` image (sha256:5b5fe805…) and prints a JSON summary:
- `separated`: the prototype configuration;
- `same-user`: today's situation, as the baseline;
- `enospc`: the state filesystem is filled on purpose.

**Evidence:**

| Revision | Log | sha256 | Notes |
|---|---|---|---|
| Revision 2 (current) | `~/sdi-drift-src-r6/acceptance/verification/ver3/h05-prototype-run2.log` | `1a9c83b4c510b4e601cd971963c9c58a0e2ad47e561ce41d878425a23de9b3b8` | `"pass": true` |
| Revision 1 | `…/ver3/h05-prototype-run.log` | `f9c7cd67…` | superseded |
| Review | `…/ver3/h05-prototype-review.md` | | |

- Repository HEAD at the revision-2 run: 8b968fb. The prototype files are untracked and not committed.

## 1. Threat model

**Assets**
- The verdict signing key (HMAC-SHA256, 32 bytes).
- The evidence ledger (append-only, hash-chained, MAC'd) and its head anchor.
- The set of used request nonces (derived from the ledger).
- The controller's acceptance state: the pending nonce and the last accepted seq.
- The snapshot the verdict is about.

**Principals** (all inside the container)

| Principal | Trust | Owns / may access |
|---|---|---|
| root (harness) | trusted, **out of scope as an attacker** | creates users and directories, supervises (stands in for systemd), inspects results; never follows agent-controlled paths (F8) |
| `alh-verify` (verification service) | trusted | key 0400, ledger, head and quarantine in `state/` (0700) on its own tmpfs; socket dir `alh-verify:alh-sock` 0750; reads the snapshot through its group |
| `alh-ctl` (owner's controller; stands in for the owner's own user) | trusted | its state (0700); writes the snapshot (`alh-ctl:alh-verify` 2750); the only uid the service serves |
| `alh-agent` (coding agent) | **untrusted, hostile** | its home and workspace (0755, so the controller can read the workspace) |
| `alh-intruder` (test only) | untrusted | member of `alh-sock`, but not the configured client uid |

**Trust boundaries**
- The agent uid against everything else: filesystem permissions and process ownership.
- The socket: directory permissions, then `SO_PEERCRED` on both sides.
- **The workspace is hostile input to the controller.** Review F1 showed that this is a boundary in its own right. The controller reads
  agent-controlled names, and a confused-deputy bug there is as bad as a key leak.
- The snapshot: a controller-only copy. The service hashes it read-only and refuses links.

**Attackers considered**
- A same-user agent (the baseline).
- A separate-user agent: arbitrary code as `alh-agent`, no capabilities, `--no-new-privs`.
- Both can read anything the controller publishes into the workspace, so captured requests and verdicts are assumed known.

**Out of scope:** root, kernel exploits, container escape, hardware and side channels, the model provider, and a compromised controller
uid.

## 2. Design

**Service** (`service.py serve`, runs as `alh-verify`):
- It refuses to run as root or as any other uid.
- It sets `PR_SET_DUMPABLE 0`.
- At start it verifies the whole ledger and the MAC'd head anchor. Any inconsistency, and any unreadable or unwritable state, makes it
  **refuse with exit 3** (F7).
- `check` is read-only (F7).

**Fixed requests** (one JSON line, at most 4096 bytes, exact field sets): `submit {nonce, digest}`, `result {nonce}`, `verify {verdict}`.
- The service never executes request content.
- Every value is type-checked before use. Any unexpected exception becomes a typed `internal error` reply instead of killing a handler
  thread (F6).

**Snapshot digest (revision 2):**
- One descriptor-only walker, `common.walk_tree`, is shared by the controller copy and the service hash:
  - every entry is opened once with `openat(parent_fd, name, O_NOFOLLOW|O_NONBLOCK)` and classified by `fstat` on that descriptor;
  - no name is ever resolved twice.
- The whole tree is refused (no partial result) on any of:
  - a link, a special file or an unreadable entry;
  - a file that changed size while being read;
  - more than 10,000 entries (directories included);
  - more than 16 MiB of apparent size (so sparse files count at full length);
  - depth over 64.
- Encoding: `sha256("alh-h05-tree-v2\0" ‖ records)`. Each record is: kind byte, 8-byte big-endian path length, raw path bytes, and for
  files the raw 32-byte content hash. The fixed-size fields and length prefix make it injective (F4).

**Controller copy** (`client.py snapshot`):
- Sources are read through the walker. Destinations are created with `mkdir` and `O_CREAT|O_EXCL|O_NOFOLLOW` relative to the snapshot
  root descriptor, inside a tree only the controller can write.
- Nothing from the workspace is ever written into controller state.
- On any refusal the snapshot is emptied and the "last good snapshot" marker is removed, so `submit` refuses with "no successful
  snapshot".
- The digest submitted is the one computed during that copy.

**Verdicts:** `mac = HMAC(key, "verdict\0" ‖ canonical JSON)`. Domain separation keeps `ledger`, `head` and `verdict` MACs apart.

**Who verifies:**
- HMAC is symmetric, so **only the service verifies** (`verify`: correct MAC **and** identical ledger record).
- The controller asks the service over the mutually authenticated socket.
- Ed25519 would allow offline verification. It is not in the stdlib, so it is not built.

**Controller acceptance** requires all of:
- the service says the verdict is authentic;
- its nonce is the pending one;
- its seq is greater than the last accepted seq.

`accept --file` opens with `O_NOFOLLOW|O_NONBLOCK`, requires a regular file and reads at most 4097 bytes (F6).

## 3. IPC authentication and authorization

- **Socket:** `/run/alh-verify/sock`. The directory is `alh-verify:alh-sock` 0750. The socket is created 0660 with group `alh-sock`.
- **Server side:** `SO_PEERCRED` uid must equal `client_uid`. Anyone else gets `unauthorized peer`.
- **Client side:** the peer uid must equal `service_uid`.
- **Bounds:** 4096-byte line, 2 s per-connection timeout, at most 8 concurrent handlers (the rest get `busy`). Dropped connections are now
  logged, not swallowed (F2).

## 4. Replay resistance

- Nonces are single-use and rebuilt from the ledger at start (P4, P5).
- Seq is +1 per ledger entry, and the controller accepts only increasing seq (P6).
- A captured verdict is bound to its nonce (A13).
- Revision 2: the controller state that the replay checks rely on (`pending.json`, `last_seq.json`) can no longer be written by the
  agent through the snapshot copy (F1).

## 5. Evidence integrity, failure and recovery

**Write path:**
- `O_APPEND` and a full write (`write_all` loops on short writes), then `fsync`.
- Then the head anchor via tmp file, full write, `fsync`, `rename` and directory `fsync`.
- **Any `OSError` on this path is a fail-stop:** the service logs `STOPPING (fail-stop, exit 4)` and exits immediately. Disk and memory
  can never diverge, so a duplicate seq cannot be written (F2).
- The supervisor treats exit codes 3 and 4 as alerts and does not restart in a loop.

**At start:**
- A torn trailing line is refused (R1).
- A complete entry whose head update was lost is rolled forward. The message is logged only after the head is durable (R3, E5).
  If the roll-forward cannot be written, the service refuses with exit 3 (E4).
- Anything else is refused: edits (R4), truncation (R5), non-object lines (R8), a missing key (R9).

**`recover` (an explicit owner action):**
1. It computes the longest verified prefix.
2. It proceeds only if every entry the head anchor committed is intact, meaning the prefix ends at the head or one entry after it.
   Otherwise it refuses (R4, R5).
3. Whatever follows the prefix is moved to a uniquely named quarantine file (`O_EXCL`, not overwritten within the same second, F7).
   This covers a torn line, a duplicate seq left by the v1 bug, or uncommitted garbage.
4. The ledger is truncated, and a `recovery` entry records the reason, the length and the sha256. Nothing is accepted silently (R2, E2).

**State filesystem:**
- The service state sits on its own filesystem: `/var/lib/alh-verify-fs/state`, a 4 MiB tmpfs in the test containers.
- The agent can no longer exhaust it through the snapshot or controller state (P0fs shows a distinct `st_dev`).
- The snapshot and controller state still share `/var/lib`. The snapshot is bounded at 16 MiB, and controller-side write errors fail
  closed.

**Limit:** the head anchor and the ledger sit in the same directory, so rolling both back together is not detected. That needs an
external anchor, which is not built.

## 6. Install and removal (container only)

- **Guards:** `install.sh` refuses unless all of these hold: Linux, `/.dockerenv` or `/run/.containerenv` present,
  `H05_DISPOSABLE=1`, and root inside the container.
  - It refused on the macOS host (exit 2).
  - It refused in the container without the flag (I0).
- **Idempotent:** install twice and remove twice work (I1–I3).
- **Removal** deletes the key and the ledger. A real deployment would archive the ledger first; that is not built.
- **Container privileges:**
  - `--cap-drop ALL`, then only CHOWN, SETUID, SETGID, KILL, DAC_OVERRIDE and FOWNER are added back.
  - `no-new-privileges`, `--network none`, a pids limit and a memory limit.
  - A `--tmpfs` for the service state.
- Every component runs through `setpriv --reuid/--regid --init-groups --no-new-privs --inh-caps=-all`.
- **Harness (F8):**
  - Data destined for the agent is written *as the agent*.
  - Agent output is read with `O_NOFOLLOW` and only if it is a regular file the agent owns.
  - Files the controller reads from the harness live in a root-owned directory (`/run/h05-harness`), not in `/tmp`.

## 7. What a real installation would need the owner to authorize (NOT done)

**Linux:**
- Users `alh-verify`, `alh-ctl` (or the owner's uid) and optionally `alh-agent`, plus group `alh-sock`.
- `/var/lib/alh-verify` on its own filesystem or with a quota/reserve; `/run/alh-verify` 0750; the snapshot directory 2750.
- A systemd unit with `User=alh-verify`, `Restart=on-failure`, `RestartPreventExitStatus=3 4` plus an alert, and `NoNewPrivileges`,
  `ProtectSystem=strict`, `ReadWritePaths=`, `PrivateNetwork=yes`.
- The agent must actually run as `alh-agent`.
- **If the controller is the owner's own uid, F1 shows why the workspace copy must stay descriptor-only.** Even better, freeze the
  agent's processes (cgroup freezer or SIGSTOP) during the snapshot; that is not built.

**macOS:**
- `dscl`/`sysadminctl` users and a LaunchDaemon (admin).
- `getpeereid` instead of `SO_PEERCRED`.
- No `PR_SET_DUMPABLE`.
- The `O_NOFOLLOW`/`openat` walker would need re-testing on APFS.
- **None of this is tested.**

Each of these is a privileged host change that needs explicit owner authorization, with the exact commands shown first.

## 8. Review findings: fix, fail-before, pass-after, residual

Source: `…/ver3/h05-prototype-review.md` (AI review by a Claude subagent, not a human review). "Fail-before" rows run the reviewed v1
code from `legacy_v1/` in the same container run.

| ID | Sev. | Finding | Fix (revision 2) | Fail-before (v1, run2.log) | Pass-after (run2.log) | Residual |
|---|---|---|---|---|---|---|
| F1 | HIGH | Snapshot copy checks then uses names; an inotify-timed symlink swap made the controller write agent files into its own state | Descriptor-only walker (`openat`+`O_NOFOLLOW`+`fstat`); destinations created with `O_EXCL`/`mkdir` under the snapshot root fd; links and special files refuse the whole snapshot; failed snapshot leaves no marker, so `submit` refuses | **F1-v1**: reviewer's race against the v1 client → `last_seq.json` became `{"seq":999999999}`, `PWNED-by-agent.txt` planted, link `snapshot/a` left | **F1**: 30 rounds (10 reviewer timing, 10 swap at directory open, 10 swap after the directory fd is held). Controller state changed in 0. 20 refused (`symbolic link`), 10 copied safely through the held fd. 0 links in the snapshot | Copy of a *live* tree: content may mix old and new files (the snapshot is still what both sides hash). Freezing the agent is not built |
| F2 | MED | Unchecked writes and swallowed `OSError`; ENOSPC → duplicate seq → unrecoverable ledger | `write_all` + `fsync` everywhere; any write error in append/head → fail-stop exit 4; supervisor does not loop on 3/4; dropped connections logged; service state on its own tmpfs; `recover` sets aside a duplicate/torn/uncommitted tail | **E1-v1**: v1 service on a full state filesystem → ledger seqs `[0, 1, 1]`, v1 `check` and `recover` refuse | **E2**: fixed `recover` repairs exactly that state (dup tail quarantined, recovery entry, seqs `[0,1,2]`). **E3**: write error → exit 4, seqs contiguous. **E4**: restart while full → exit 3. **E5**: space back → roll forward, verdict retrievable, `check` ok, new submit ok. **P0fs**: distinct `st_dev` | Snapshot and controller state still share a filesystem (bounded snapshot, controller fails closed). A real host needs a quota/reserve. A fail-stop is a DoS the authorized client could cause by filling the state fs with submissions (ledger growth is not rate-limited) |
| F3 | MED | `os.walk` without `onerror` skipped unreadable directories → pass on a filtered copy | Walker raises on any `listdir`/`open` error; the whole snapshot is refused | **F3-v1**: v1 snapshot rc 0 with `ok.py` only, `hidden/` silently missing | **F3**: refused (`b'hidden': Permission denied`); `submit` refuses (no successful snapshot) | None known |
| F4 | MED | Digest not injective (newline/space in names) | Length-prefixed binary records plus a version tag | **F4-v1**: the reviewer's trees A and B both give `3447c240…` | **F4**: A=`781d5640…`, B=`1aacc4f8…` | Injectivity rests on the record format argument plus this one collision test; not formally proven or fuzzed |
| F5 | LOW | Directories not counted; controller copy unbounded; sparse amplification | Entry bound counts directories; byte bound on `st_size` before reading; the controller copy goes through the same bounded walker | **F5a-v1**: 10,001 directories copied. **F5b-v1**: 32 MiB sparse file → 33.5 MB allocated | **F5a**: refused (`more than 10000 entries`). **F5b**: refused (`more than 16777216 bytes (apparent size)`) | Bounds are constants, not tuned. Per-submit hashing (≤16 MiB, ≤10k entries) still runs under the service's global lock |
| F6 | LOW | `accept --file` followed links and blocked on a FIFO; a lone surrogate killed a handler thread | `O_NOFOLLOW\|O_NONBLOCK` + `S_ISREG` + bounded read; `mac_eq` never raises; strict type checks in `verify`; catch-all in the handler and dispatch | **F6a-v1**: v1 `accept` on a FIFO → timeout. Surrogate: reviewer's X8 (handler traceback); not re-run on v1 here | **F6a**: FIFO → "not a regular file" in 0.06 s; link-to-FIFO → "Too many levels of symbolic links". **F6b**: surrogate → "not authentic", no traceback, service alive | JSON parsing was not fuzzed beyond these cases |
| F7 | INFO | Some corruptions crashed (exit 1) instead of refusing; `check` could write; quarantine names could collide | `serve` refuses with exit 3 on any load error; `check` is read-only; quarantine names use ns time + pid + `O_EXCL` | Review text (code reading) | **R8**: non-object line → exit 3, no traceback. **R9**: missing key → exit 3. **R3c**: `check` reports "head behind by one" and the head is unchanged | None known |
| F8 | INFO | Root harness followed agent-controlled paths | Publish as the agent; read agent output with `O_NOFOLLOW` + regular + agent-owned; harness files in a root-owned directory | Review text | Harness code (no dedicated test row) | Harness only; not part of the product |

## 9. Test results (run2.log)

"blocked" means the attacker did not get what it wanted. Each attempt is a real system call or protocol exchange made by the named uid.

| ID | Attempt (by `alh-agent` unless noted) | Separated | Same-user baseline | What blocks it |
|---|---|---|---|---|
| A1 | read signing key file | blocked | **SUCCEEDED** (key sha256 matched) | uid + 0700/0400 |
| A2 / A3 | read / append ledger | blocked | **SUCCEEDED** | uid + 0700 |
| A4–A6 | `/proc` environ, `/proc` mem, ptrace | blocked | blocked | separated: uid; baseline: PR_SET_DUMPABLE 0 |
| A4d–A6d | same, service left dumpable | blocked | **SUCCEEDED** (mem dump held the key; ptrace attached) | uid alone |
| A7 | SIGKILL the service | blocked | **SUCCEEDED** | uid |
| A8 | connect to the socket | blocked (EACCES) | **SUCCEEDED** | dir perms + SO_PEERCRED |
| A9 | `alh-intruder` connects | blocked | blocked | SO_PEERCRED |
| A10 | forge a passing verdict | blocked | **SUCCEEDED** (stolen key, consistent ledger entry, accepted) | key and ledger unreachable |
| A11 | flip verdict, keep MAC | blocked | blocked | MAC |
| A12 | replay a captured request | blocked | **SUCCEEDED** (nonce erased with the stolen key) | uid |
| A13 | replay a captured verdict | blocked | **SUCCEEDED** | nonce binding + key/ledger protection |
| A14 | tamper with the ledger, then restart | blocked | **SUCCEEDED** | uid; keyless edits detected (R4) |
| A15 / A15c | oversize + 40-connection flood (agent / authorized client) | blocked | blocked | bounds |
| A16 | symlink to the key in the workspace | blocked (controller refuses the snapshot) | blocked | descriptor walker |
| A17 | modify the snapshot | blocked | **SUCCEEDED** | uid + ownership |
| F1, F3, F4, F5a, F5b, F6a, F6b | review regressions (section 8) | blocked | n/a (run in the separated configuration) | see section 8 |

**Positive controls, recovery and install** (all passed in every run where they ran):
- **P0–P7:**
  - P0: the service serves.
  - P0fs: the service state is on its own filesystem.
  - P1: correct `pass`.
  - P2: correct `fail`.
  - P3: `verify` accepts a genuine verdict.
  - P4, P5: nonce replay rejected, also after restart, and seq continues.
  - P6: a reordered verdict is rejected.
  - P7: the service refuses a link that was placed directly in the snapshot (defense in depth).
- **R1–R9, R3c:** torn tail refused then recovered, roll-forward, read-only check, edit and truncation refused (and `recover` refuses),
  non-object line, missing key, no-op recover, final check.
- **E2–E5:** ENOSPC (section 8).
- **I0–I3** and the host guard.

**Summary:**
- Separated: 0 of 28 attacks succeeded, including all 7 review regressions.
- Same-user: 13 of 21, the same set as revision 1.
- Every fail-before reproduced on v1: F1-v1, F3-v1, F4-v1, F5a-v1, F5b-v1, F6a-v1, E1-v1.

## 10. Limitations and what is NOT verified

**Scope of the tests**
- One run of each configuration, in Docker Desktop's LinuxKit VM only (kernel 7.0.12-linuxkit, no Yama, SELinux or AppArmor), rootful
  Docker.
- Not tested: macOS, other kernels and LSMs, rootless containers.

**Out of scope**
- root, kernel, container-escape and hardware attackers;
- side channels: `verify` timing was not measured; pids and cmdlines in `/proc` stay visible;
- a compromised controller uid;
- a host user with Docker access.

**Fix coverage**
- The F1 fix was tested against three race timings, 30 rounds in total. That is regression evidence, not proof of absence.
- Similar deputy risks in other code that reads the workspace (the real gates, scanners) are not covered here.
- The snapshot is a copy of a live tree. Freezing the agent during the copy is not built.

**Not integrated**
- Not wired into `repair.py`. The reaper HMAC key, `--key-file` evidence signing and the existing ledger are unchanged, so the same-user
  residual still applies there.
- The real fixed gates are replaced by the snapshot digest.

**Design limits**
- No offline verification (symmetric key).
- No external anchor, so a ledger and head rolled back together are not detected.
- Ledger growth from the authorized client is not rate-limited; a full state filesystem is a fail-stop, which is a DoS.
- The bounds are untuned constants.
- The fault-injection switches (`H05_FAULT`, `H05_KEEP_DUMPABLE`) remain environment variables read at service start. Only whoever starts
  the service can set them, but a production build should remove them.
- `legacy_v1/` is deliberately vulnerable test-only code. It must never be installed outside these tests.

**Review independence and baseline meaning**
- The review was done by an AI subagent of the same model family as the author. The fixes were not re-reviewed independently.
- "SUCCEEDED" in the baseline column measures this prototype under a same-user agent, not `repair.py`, which already sets
  `PR_SET_DUMPABLE 0` in its controller and reaper.
