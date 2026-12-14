# H-05: separating the trusted controller and its keys from untrusted agents (design proposal, not implemented)

Status: **proposal for owner decision**. Nothing below has been created or configured. No OS user, group, service, sudoers entry, launchd or
systemd unit, or privileged setting was changed. Owner decision 2026-12-14 02:05 item 4: H-05 is not accepted as a permanent residual for
trusted-verification claims; OS identities are created only after this design is presented and explicitly authorized.

## 1. Problem

The repair workflow (`fix`, `fix-check`, the Linux reaper) and the evidence store use secrets: the per-round reaper HMAC key, the evidence
signing key (`--key-file`) and the ledger. Today the controller and the coding agent run as **the same OS user**. Round 2 (ca6fefb) made the
controller and the reaper non-dumpable while a key is held (Linux), which blocks ptrace and `/proc/<pid>/mem` for a same-user agent, but the
same user still owns:
- the key files on disk (`--key-file`, evidence store), readable by any process of that user;
- the controller's environment and open files before the non-dumpable flag is set, and every process the user starts later;
- the output, ledger and evidence directories, writable by the agent's user.
So a same-user agent can read the signing key from disk or tamper with evidence written later. On macOS there is no subreaper and no
equivalent of PR_SET_DUMPABLE for this purpose. Conclusion: process hardening alone cannot make **trusted verification** claims against a
hostile same-user agent.

## 2. Trust boundaries required

| Principal | Trust | May access | Must never access |
|---|---|---|---|
| Owner (human) | trusted | everything, approvals | - |
| Verification service (controller) | trusted | signing key, ledger, evidence store, read-only repository snapshot | agent workspace as a writer |
| Coding/review agent | untrusted | its own workspace copy, its provider credentials | keys, ledger, evidence store, other users' files, the controller |
| Test/scanner sandbox | untrusted | read-only source copy, scratch | network (default), keys |

## 3. Options

**A. Separate OS identity for the verification service (recommended for Linux and macOS).**
- A dedicated non-login user (e.g. `alh-verify`) owns the key files (0400) and the evidence store and ledger (0700).
- The agent keeps running as the owner's user, or better as a second dedicated user `alh-agent`, so it does not get the owner's home either.
- The owner's CLI talks to the service over a local socket owned by `alh-verify`. On Linux, peer credentials are checked with
  `SO_PEERCRED`; on macOS, with `getpeereid`. The socket exposes a minimal, fixed request set: submit-for-verification, read-result.
  The service never executes requests' code, only fixed gates inside Docker.
- Keys never leave the service's process. Agents receive only verification results, never key material, MACs over attacker-chosen data,
  or file descriptors to the store.
- Requires: creating users and groups, a service definition (launchd on macOS, systemd on Linux) and directory ownership. These are
  **privileged changes, so the owner must authorize them**.

**B. Isolated verification service in a container or VM.**
- The verification service runs in its own container (rootless Docker or Podman) or a small VM.
- The keys live in a volume mounted only into that container.
- The agent and its tests run in separate containers with no access to that volume.
- The host user still controls Docker, so this protects against the agent, not against the owner's user account. That is enough when the
  agent itself is contained (it runs in a container too). An agent running directly on the host with access to the Docker socket defeats it.
- Requires: Docker for every role (`--sandbox-scope all` plus a containerized agent). No new OS users.

**C. Hardware-backed or OS keystore signing.**
- The signing key is kept in the macOS Keychain with an access control list for one signed binary, or in a TPM, Secure Enclave or HSM.
- This protects the key's bytes, but a same-user agent can still ask the keystore to sign unless the ACL is bound to a binary the agent
  cannot drive. It also does not protect the ledger or evidence directories.
- On its own it is insufficient; it is useful together with A.

## 4. Proposed path

1. **Now, no privileged change:**
   - Classify every trusted-verification result produced while the agent runs as the same user as "**same-user: restricted, not
     independently trusted**" in reports and the ledger. This is the existing fix-check wording, extended to the evidence signature.
   - Recommend option B (`--sandbox-scope all` with a containerized agent) as the only currently available configuration in which the
     agent cannot read the key.
2. **After the owner authorizes:**
   - Implement option A on Linux: a `alh-verify` user, a systemd unit and a socket with `SO_PEERCRED`.
   - Then implement it on macOS: launchd and `getpeereid`.
   - Tests: a hostile agent running as `alh-agent` attempts to read the key, the ledger and the evidence store, and to forge a result; every
     attempt must fail.
3. **Until then:** if separation cannot be achieved, the trusted-verification workflow stays **restricted/blocked** for claims that need it.

## 5. What the owner is asked to authorize (later, separately)

Creating the users `alh-verify` (and optionally `alh-agent`), one service definition and ownership of one directory for the key and evidence
store, on a named machine. Each step would be presented with exact commands before it runs, and nothing runs without that explicit
authorization.

## 6. Limits of this proposal

- It is a design; nothing in it is implemented or verified.
- Root, kernel and hardware attacks remain out of scope.
- The model provider's own handling of prompts is out of scope.
