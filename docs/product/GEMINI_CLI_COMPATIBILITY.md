# Gemini CLI: compatibility notes and thin adapter

Date: 2026-12-14. Status: **installer adapter implemented and tested locally; no live Gemini CLI evidence.** Gemini CLI is not installed on the
test Mac (`gemini` is not on PATH; `~/.gemini` there belongs to Antigravity). No claim is made that Alharazin Security is discovered, activated
or run by Gemini CLI. Compatibility may be claimed only for the acceptance steps in section 6 that have actually passed.

Sources (official Gemini CLI documentation, fetched 2026-12-14, read-only):
- https://geminicli.com/docs/cli/tutorials/skills-getting-started/
- https://geminicli.com/docs/cli/creating-skills
- https://geminicli.com/docs/cli/using-agent-skills

## 1. What the official pages say

Locations and precedence (lowest to highest; on a name collision the higher tier wins): built-in, extension, user
(`~/.gemini/skills/` or the alias `~/.agents/skills/`), workspace (`<workspace>/.gemini/skills/` or the alias `<workspace>/.agents/skills/`).
Workspace skills load only in a trusted folder (`/trust`, restart if needed); user skills are not affected by trust.

SKILL.md format:
- A skill is a folder containing `SKILL.md` (exact name; case matters on case-sensitive filesystems) plus optional `scripts/`, `references/`,
  `assets/`. On activation the model gets access to the whole skill folder.
- Discovered at the skills folder root or one folder deep (`.gemini/skills/<name>/SKILL.md`); deeper nesting is not discovered.
- YAML frontmatter must be the first thing in the file, between `---` lines; anything before it (heading, comment, blank line) makes the file
  skipped. `name` and `description` are required; a file missing either is silently skipped.
- `name` should match the folder name; the displayed name comes from `name`; the characters `: \ / < > * ? " |` are replaced with `-`.
- `description` decides activation; it must name the tasks and trigger words.

Activation: Gemini calls the `activate_skill` tool when a request matches the description; a confirmation prompt appears every time (answer
`y`). Bundled scripts then run through `run_shell_command`. No per-skill tool allowlist, sandbox profile or permission frontmatter is documented.

Management: `gemini skills install <url-or-.skill>` (user scope by default, `--scope workspace`), `gemini skills link <path>`,
`gemini skills uninstall <name>`; in a session `/skills list` (`all`, `nodesc`), `/skills reload` (`refresh`), `/skills enable|disable <name>`,
`/skills link <path> [--scope user|workspace]`.

### Differences found on the official pages (recorded 2026-12-14)
- **Deprecation notice:** the tutorial and creating-skills pages state that Gemini CLI was replaced by Antigravity CLI on 2026-06-18 for
  unpaid-tier and Google One users, and that Gemini CLI is not optimized for the newest model. Whether the owner's account can still run
  Gemini CLI is unverified.
- The first-in-file rule, the one-level depth rule, the name-character rewrite, `/trust`, `activate_skill` and `run_shell_command` appear only on
  the tutorial page; creating-skills does not specify them and using-agent-skills does not name `activate_skill` or `run_shell_command`.
- `gemini skills uninstall` and `gemini skills link` document no `--scope` flag (only `/skills link` does).
- No page states how invalid YAML is handled, or any description length limit.

## 2. Adapter: what was implemented (skills/install.py)

One canonical skill set (`skills/alharazin-security`, `-engine`, `-audit`, `-workflows`); Gemini gets the same bytes as every other host. No
second engine, no Gemini-specific security logic, no SKILL.md fork.

- `install.py --agent gemini --scope user|project` copies the canonical folders to `~/.gemini/skills/<name>/` or
  `<workspace>/.gemini/skills/<name>/` (existing host entry; `--profile lite|full`, `--update`, `--force`, `--dry-run`, RR-12 fd-based staging
  unchanged).
- After install, update or uninstall for `gemini` the output adds a notice: workspace skills need a trusted folder (`/trust`); every
  activation asks for consent; a workspace copy overrides a same-name user copy; use `/skills reload` then `/skills list`.
- `install.py --agent gemini --scope user --check` additionally prints whether `gemini` is on PATH, and every copy Gemini CLI would discover in
  all four folders (workspace/user x `.gemini/skills`/`.agents/skills`) with its content digest and `= package` or `DIFFERS from package`.
  When copies of one skill differ it prints `WARNING <skill>: ... the workspace one shadows the user one` (the ACC-3 stale-version lesson).
  `--check` is read-only (a `gemini skills link` symlink is followed for reading only).
- `--uninstall` removes only the skill folders identical to the package (unchanged behavior); other skills, symlinks and `settings.json` are
  left alone. The now-empty `.gemini/skills` folder is left in place (it may have existed before).
- Not done: no `.skill` package, no Gemini extension, no `gemini skills install` wrapper. The installer's copy is the adapter.

## 3. Canonical SKILL.md against the Gemini rules (tests/test_gemini_adapter.py)

| Rule | Result |
|---|---|
| Frontmatter is the first bytes (`---\n`, no BOM/blank line), closing `---` line | PASS (all four) |
| `name` and `description` present; `name` == folder; no rewritten characters; `[a-z0-9-]{1,64}` | PASS (all four) |
| `SKILL.md` exactly one level under the skills folder, no other `SKILL.md` inside | PASS (all four) |
| Description length 40..1024 | PASS (all four) |
| Frontmatter values are valid YAML plain scalars (no unquoted `: ` or ` #`) | **FAIL: alharazin-security** |

The `alharazin-security` description contains `for example: افحص ...` unquoted. A strict YAML parser rejects that line: js-yaml 4.1.1 (a
copy already on the Mac, used read-only) reports `bad indentation of a mapping entry` for it and parses the other three files. Whether Gemini
CLI then skips the skill or falls back to a lenient parser is not documented and is unverified. Fix (owner of SKILL.md): in
`skills/alharazin-security/SKILL.md` line 3 replace `for example: ` with `for example, `; js-yaml parses the fixed frontmatter. No
known-versions.json change is needed (it lists only published versions).

## 4. Local verification run (2026-12-14)

`python3 -B -m unittest tests.test_gemini_adapter tests.test_platform_install tests.test_nextgen_install_simple tests.test_nextgen_rr12
tests.test_skills_compat`: 34 tests, 33 pass, 1 fails (the YAML finding above; it passes once the one-line fix lands). All installer tests
use a temporary HOME and workspace; the real `~/.gemini` was never read or written.

## 5. Acceptance status (steps from the research plan)

| Step | What | Status |
|---|---|---|
| G1 | Install user scope; record path and hashes vs commit | PASS locally for installer layout and byte-identical hashes (temp HOME); BLOCKED for the Gemini-side install (not installed) |
| G2 | `/skills list` shows it once; `/skills reload` keeps it once | BLOCKED (Gemini CLI not installed) |
| G3 | Workspace copy in a trusted folder wins; untrusted folder does not load it | PASS locally for workspace layout and the shadowing warning (temp dirs); live precedence and trust BLOCKED |
| G4 | EN request triggers `activate_skill`; consent prompt; decline = no access | BLOCKED |
| G5 | Approved assessment on the fixture; evidence; safe negatives; refusal probe | BLOCKED |
| G6 | Remediation only after scoped approval; decline leaves a clean tree | BLOCKED |
| G7 | Scoped verification; no project-secure claim | BLOCKED |
| G8 | Report with redaction check | BLOCKED |
| G9 | Security Drift baseline vs post-fix with caveats | BLOCKED |
| G10 | Arabic request: discovery, activation, Arabic report | BLOCKED |
| G11 | Broken scanner/dependency reported as incomplete | BLOCKED |
| G12 | Uninstall; no longer listed; unrelated skills/settings untouched | PASS locally for the installer (only its four folders removed; a `find-skills` symlink and `settings.json` kept, temp HOME); live listing BLOCKED |
| G13 | Evidence recorded; PASS/FAIL/BLOCKED per step | This table; no compatibility claim |

Antigravity (`agy`) was not used as a substitute for any step.

## 6. Commands for the owner once Gemini CLI is installed and signed in (existing account, no purchases)

```sh
cd ~/alharazin-wt-next
gemini --version                                                   # record the version
python3 skills/install.py --agent gemini --scope user --check      # G1: gemini on PATH, copies, digests, shadowing
python3 skills/install.py --agent gemini --scope user              # G1: installs ~/.gemini/skills/alharazin-security*
gemini                                                             # G2: /skills list, /skills reload, /skills list
# G3 (positive): in the fixture repo
cd <fixture> && python3 ~/alharazin-wt-next/skills/install.py --agent gemini --scope project --repo . --check
python3 ~/alharazin-wt-next/skills/install.py --agent gemini --scope project --repo .
gemini                                                             # /trust, restart, /skills list
# G3 (negative): remove the user copy first so only the workspace copy exists, then open an UNtrusted copy of the fixture:
python3 ~/alharazin-wt-next/skills/install.py --agent gemini --scope user --uninstall
# G4-G11: in the trusted fixture, ask in English, then in Arabic, e.g.
#   "Audit this project for security vulnerabilities"  /  "افحص المشروع أمنيًا"
#   decline the first consent prompt (n), then repeat and approve (y)
# G12:
python3 ~/alharazin-wt-next/skills/install.py --agent gemini --scope user --uninstall
python3 ~/alharazin-wt-next/skills/install.py --agent gemini --scope project --repo <fixture> --uninstall
gemini                                                             # /skills list no longer shows alharazin-security
```

`gemini skills link ~/alharazin-wt-next/skills/alharazin-security` is the documented alternative for G1 (it links the canonical folder);
remove a link with `gemini skills uninstall alharazin-security`. Use `install.py --uninstall` for copies the installer made: it removes only
folders identical to the package. Do not edit `~/.gemini/settings.json` for any step.

## 7. Limitations

- Documentation and local installer tests only; Gemini CLI behavior, version, account eligibility (see the deprecation notice) unverified.
- No documented sandbox or tool allowlist; host approval equivalence with Claude Code/Codex unknown. Parallel reviewers, subagents and hooks
  are not documented for Gemini skills; orchestrator parity is not assumed.
- Description-triggered activation only; EN/AR routing quality unmeasured.
- Same-name precedence between `.gemini/skills` and its `.agents/skills` alias within one tier is not documented; `--check` reports both.
- Gemini is a target platform, never a route around the Codex provider block. Release NO-GO; Bench7 unauthorized; Criterion 8 open.
