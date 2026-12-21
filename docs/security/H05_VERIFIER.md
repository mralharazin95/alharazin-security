# H-05: verifier service under a separate OS identity (opt-in)

Status: **implemented in the engine (`alharazin_security/verifier.py`), tested only with the service and the client as the same uid
("simulated: same uid")**. Nothing on any machine was configured. Until the owner runs the setup below and `verifier doctor` passes, every
repair result stays **RESTRICTED (H-05)**, exactly as before; the same-user path is unchanged.

## What changes when it is in effect

| | Today (same user) | With the verifier |
|---|---|---|
| Who runs the gates | the agent's OS user | the verifier user (`alh-verify` / `_alhverify`), from git objects it fetched itself |
| Signing key | readable by the agent's user | 0600 in the verifier's 0700 state directory; doctor proves the caller gets "permission denied" |
| Approved plans | any file with the right hash | only plans the owner installed with sudo into the verifier's `plans/` |
| What the agent can send | files (report, ledger, scan output) | a git bundle; it can only ask for a verification of a commit, never sign one |
| Result | report + ledger the agent can rewrite | a record bound to commit id, tree id and plan fingerprint, kept by the verifier; `confirm` asks the verifier |
| Label | RESTRICTED (H-05) | "verified by separate identity NAME" only when doctor passes, else RESTRICTED (H-05) |

Agent code (tests, the patched tree) still runs only inside Docker with digest-pinned images (`runner` rules), never as the verifier user:
otherwise the agent's own tests could read the verifier's key.

## Owner steps (turn RESTRICTED into "separated")

1. Build the engine once: `python3 scripts/build_engine.py` (the same build must make the fix plans: the plan records its fingerprint).
2. Read `scripts/h05/setup-macos.sh` or `scripts/h05/setup-linux.sh` completely, then run it yourself:
   `sudo bash scripts/h05/setup-<os>.sh <your-login> <engine.pyz>`. It creates one service user, one clients group (you are added), the
   state directory, a root-owned copy of the engine, the config and the launchd/systemd service. Log out and in again.
3. Give the verifier user its own Docker endpoint and the digest-pinned images your plans name (Linux: rootless Docker for `alh-verify`;
   macOS: a Colima/Podman machine started as `_alhverify`), then add `"docker_host": "unix://..."` to the config and restart the service.
   Without it every verification is refused (fail closed).
4. Run the coding agent as a user that has no sudo/admin rights and is not in `docker` (Linux). Doctor fails on `docker` membership and
   warns on `admin`/`sudo`/`wheel`.
5. For each plan you authorize: `sudo install -o <verifier> -g <verifier> -m 0400 plan.json <state>/plans/<sha256>.json`.
   Removing that file revokes every record made under the plan.
6. `alharazin-security verifier doctor --socket <socket> --expect-user <verifier>` must print `SEPARATED`.
7. Grade: `alharazin-security fix-check --plan P --plan-sha256 H --verifier <socket>`; before merging:
   `alharazin-security verify-repair --trusted --verifier <socket> --plan-sha256 H <out>/fix-check/verifier-result.json`, then merge the
   exact commit it prints (`git merge --ff-only <commit>`), not the branch name. Run these from an installation the agent cannot write
   (the root-owned engine: `python3 -I /usr/local/libexec/alharazin-security/engine.pyz ...`).

**Evidence that proves it** (keep it with the release):
- `verifier doctor --json` output with `"separated": true`: socket owner uid != caller uid, kernel peer uid = socket owner, key open by
  the caller fails with EACCES, service not simulated, engine/python/stdlib/config/state/socket directory and their ancestors not
  replaceable by the caller.
- `id <agent-user>` showing no `admin`/`sudo`/`wheel`/`docker` group; `ls -ln <state>` from the agent's user failing with permission denied.
- `verify-repair --trusted --json` with `"separated": true` for a real plan.
- `alharazin-security runner verify --evidence-dir <state>/evidence --key-file <state>/key`, run **as the verifier user**
  (`sudo -u <verifier> ...`): audit chain and every result intact.

## Removal

Linux: `sudo systemctl disable --now alharazin-verifier; sudo rm /etc/systemd/system/alharazin-verifier.service; sudo systemctl daemon-reload;
sudo userdel alh-verify; sudo groupdel alh-verify-clients; sudo rm -r /etc/alharazin-verifier /usr/local/libexec/alharazin-security`
and archive, then delete, `/var/lib/alharazin-verifier`.
macOS: `sudo launchctl bootout system /Library/LaunchDaemons/org.alharazin.verifier.plist; sudo rm /Library/LaunchDaemons/org.alharazin.verifier.plist;
sudo dscl . -delete /Users/_alhverify; sudo dseditgroup -o delete _alhverify; sudo dseditgroup -o delete _alhvclients;
sudo rm -r /usr/local/etc/alharazin-verifier /usr/local/libexec/alharazin-security /usr/local/var/run/alharazin-verifier` and archive, then
delete, `/usr/local/var/alharazin-verifier`.

## What it does not stop

- **An agent that can become root** (sudo, admin with a cached ticket, `docker` group on Linux, a kernel bug): root reads the key.
- **An agent running as the owner's user** can still replace the owner's own `alharazin-security` install or shell aliases, so the
  client's label could be faked on screen. The record itself cannot be forged; run `doctor`/`--trusted` from the root-owned engine, or run
  the agent as a separate user.
- **The repository after verification**: the record is about one commit and tree. A later commit is not covered (`confirm` fails if the
  branch moved); merging by commit id closes the gap between `confirm` and the merge. A force-push between confirm and merge does not
  change the commit you merge by id.
- **Replay**: a request nonce is single-use; a genuine old record stays a true statement about its own commit/tree under its plan, and
  `confirm` refuses it for any other tip. There is no expiry; revoke by removing the plan.
- **Symmetric key**: the agent side cannot check the MAC offline; it asks the verifier (`confirm`), which compares the MAC and its kept copy.
- **Denial of service**: one request at a time; the agent's user can keep the verifier busy or fill its disk with bundles (256 MiB cap
  per request, no rate limit). Fail closed: no result, label stays RESTRICTED.
- **Docker escape** by agent code, and the scanner/test images themselves: out of scope (as for the runner).
- `fix` (the agent loop), `evidence-run`, `bind-evidence`, `approve-test` and the report re-check still use the same-user key: RESTRICTED.
- Not tested: a real second user on macOS or Linux, launchd, systemd, rootless Docker for the verifier user.

### Engine update and verification records

The service fingerprints its package at startup and refuses requests if the package files change while it runs. Restart the protected service after an authorized engine update. The client requires the same package fingerprint in doctor and in the signed verification record; older records may remain historically authentic but cannot authorize a current-build merge. The test-only custom gate CLI is rejected outside simulation. Installation and restart remain owner-controlled actions.
