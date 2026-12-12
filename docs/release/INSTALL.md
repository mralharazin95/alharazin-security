# Installing Alharazin Security (release candidate — not published)

Release status: **NO-GO**. Nothing is published to PyPI, a plugin directory or a marketplace. These steps install from a local checkout.

## 1. Engine (CLI)
```bash
python3 -m venv ~/alharazin-venv
~/alharazin-venv/bin/pip install /path/to/alharazin-security      # a checkout or the locally built wheel
~/alharazin-venv/bin/alharazin-security doctor                    # what is available on this machine
```
Scanners are optional and detected by `doctor` (Semgrep, Bandit, pip-audit, gitleaks, OSV-Scanner, hadolint, trivy). Install them from their
official sources and verify their checksums (see `docs/security/CI_SUPPLY_CHAIN.md` for the versions and hashes CI uses).

## 2. Skills (one canonical copy per host)
```bash
python3 skills/install.py --agent <host> --scope project --repo /path/to/project     # or --scope user
python3 skills/install.py --agent <host> --scope project --repo /path/to/project --uninstall
```
`<host>`: claude, codex, agents (the shared `.agents/skills` folder), cursor, copilot, gemini, antigravity, opencode, devin, cline, junie.
An existing, edited copy is never overwritten or removed without `--force`. Which hosts were actually run is in `docs/product/PLATFORM_MATRIX.md`.
Claude Code and Codex can also load the repository as a plugin (`claude --plugin-dir`, Codex local marketplace), which adds the routing note.

## 3. Host permissions (keep the confirmation step)
- Approve `alharazin-security …` commands one at a time; do not grant blanket shell approval.
- **OpenCode allows shell commands by default**: add an `ask` rule for `alharazin-security *` before use.
- Never add `shell`/`bash` to a skill's `allowed-tools` (Copilot CLI would stop asking).

## 4. Independent verification without agent escalation
Start the trusted runner yourself, in your own terminal, for one repository and one approved plan:
```bash
alharazin-security runner serve --repo R --spool R/sdi-drift-out/runner --evidence-dir ~/alharazin-evidence/R \
  --key-file ~/.alharazin/runner.key --plan-file R/sdi-drift-out/fix-plan/plan.json --approved-plan <plan sha256> --base <base commit>
alharazin-security runner verify --evidence-dir ~/alharazin-evidence/R --key-file ~/.alharazin/runner.key
```
The key file must be a private (0600) file of at least 32 bytes, outside the repository (for example 64 hex characters). See
`docs/security/TRUSTED_RUNNER_THREAT_MODEL.md` for what it does and does not protect.

## 5. Wording
Reports say "absent under <scanner>, tests passing, human review required". They never say "fixed" or "secure".
