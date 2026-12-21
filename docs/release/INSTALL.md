# Installing Alharazin Security (release candidate — not published)

Release status: **NO-GO**. Nothing is published to PyPI, a plugin directory or a marketplace. These steps install from a local checkout.

## 1. One step: skills and engine together
From a checkout, with Python 3.9 or newer and git 2.31 or newer (no pip, no virtual environment, no network, no sudo):
```bash
python3 skills/install.py --agent <host> --scope user          # installs the skills AND the engine
python3 skills/install.py --agent <host> --scope user --check  # skills, engine sha256 and version, Python, git; Docker/scanners optional
python3 skills/install.py --agent <host> --scope user --update # after pulling a newer checkout
python3 skills/install.py --agent <host> --scope user --uninstall
```
The engine is a single file built from the checkout (a reproducible zipapp; `python3 scripts/build_engine.py OUT.pyz` builds the same bytes
and prints the sha256). The installer writes only these, under your home, and records them in the manifest:

| Path | What |
|---|---|
| `~/.local/share/alharazin-security/alharazin-security.pyz` | the engine (run by Python 3.9+) |
| `~/.local/share/alharazin-security/install-manifest.json` | sha256, version, interpreter, hosts, folders the installer made |
| `~/.local/bin/alharazin-security` | launcher; an existing file there that the installer did not write is left alone |

If `~/.local/bin` is not on your `PATH` the installer prints the line to add to `~/.zshrc` or `~/.bashrc`; it never edits those files. Until
then the skills use the launcher's absolute path. `--check` never runs an engine whose sha256 differs from the recorded one. `--update`
replaces the engine only while it still has the recorded sha256. `--uninstall` removes the skills, the folders the installer made for them,
and, when no other host is recorded, the engine, launcher, manifest and their empty folders; a file whose hash changed is kept unless
`--force`. `--no-engine` handles only the skills. The engine is always per user, also with `--scope project`.

Alternatives (standard Python tools; they download nothing from us, but may contact a package index for build tools):
```bash
pipx install /path/to/alharazin-security        # or: uv tool install /path/to/alharazin-security
python3 -m venv ~/alharazin-venv && ~/alharazin-venv/bin/pip install /path/to/alharazin-security
```
Then install the skills with `--no-engine`. Scanners are optional and detected by `doctor` (Semgrep, Bandit, pip-audit, gitleaks,
OSV-Scanner, hadolint, trivy). Install them from their official sources and verify their checksums (see `docs/security/CI_SUPPLY_CHAIN.md`
for the versions and hashes CI uses).

## 2. Skills (one canonical copy per host)
```bash
python3 skills/install.py --agent <host> --scope project --repo /path/to/project     # or --scope user
python3 skills/install.py --agent <host> --scope project --repo /path/to/project --uninstall
```
`<host>`: claude, codex, agents (the shared `.agents/skills` folder), cursor, copilot, gemini, antigravity, opencode, devin, cline, junie, omp (user scope only).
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
