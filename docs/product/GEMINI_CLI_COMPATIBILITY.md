# Gemini CLI: compatibility notes and thin adapter

Date: 2026-12-14. Status: **installer adapter implemented and tested locally; no live Gemini CLI evidence.** Gemini CLI is not installed on the
test Mac (`gemini` is not on PATH; `~/.gemini` there belongs to Antigravity). No claim is made that Alharazin Security is discovered, activated
or run by Gemini CLI. Compatibility may be claimed only for the acceptance steps in section 6 that have actually passed.

Sources (official Gemini CLI documentation, fetched 2026-12-14, read-only):
- https://geminicli.com/docs/cli/tutorials/skills-getting-started/
- https://geminicli.com/docs/cli/creating-skills
- https://geminicli.com/docs/cli/using-agent-skills

## 0. Current official status (2026-12-14)

**No compatibility claim for Gemini CLI or Antigravity CLI until a live run passes the steps below.** All sources retrieved 2026-12-14,
read-only. Local facts come from offline `--version`/`--help` runs of the owner-installed binary and a read-only `strings` scan of it.

### Facts
| # | Fact | Source |
|---|---|---|
| F1 | Google announced (2026-05-19) that Gemini CLI transitions to Antigravity CLI; on 2026-06-18 Gemini CLI stopped serving Google AI Pro/Ultra and free Gemini Code Assist for individuals users. Access is unchanged for Gemini Code Assist Standard/Enterprise licenses and Code Assist for GitHub via Google Cloud; "Gemini CLI will remain accessible via paid Gemini and Gemini Enterprise Agent Platform API keys". Carried over to Antigravity: "Agent Skills, Hooks, Subagents, and Extensions (now as Antigravity plugins)", no 1:1 parity. | https://developers.googleblog.com/en/an-important-update-transitioning-gemini-cli-to-antigravity-cli/ |
| F2 | Gemini CLI is still published and maintained: npm `@google/gemini-cli` latest **0.73.0** (2026-12-08), preview 0.74.0-preview.0, nightly 2026-12-14; not marked deprecated; Node >= 20. Repo active, not archived. | https://registry.npmjs.org/@google/gemini-cli , https://github.com/google-gemini/gemini-cli |
| F3 | Gemini CLI install: `npm install -g @google/gemini-cli` (or `brew install gemini-cli`, `npx @google/gemini-cli`). Docs still list Sign in with Google, Gemini API key, Vertex AI; the only stated exclusion is "Unpaid tier and Google One users". The README says Gemini CLI is designed for Code Assist Standard/Enterprise. | https://geminicli.com/docs/get-started/installation/ , https://geminicli.com/docs/get-started/authentication/ |
| F4 | Successor: **Antigravity CLI**, binary **`agy`**. Install (macOS/Linux): `curl -fsSL https://antigravity.google/cli/install.sh \| bash` -> `~/.local/bin/agy`; verify `agy --version`. Sign-in: `agy login` (browser), `agy login --no-browser`, `agy login --status` (exit 0 = signed in). Personal Google Account sign-in covers "Free, Pro, or Ultra" plans; "Google Workspace plans don't include Antigravity plans" (Workspace -> own Cloud project pay-as-you-go); also `GEMINI_API_KEY` with `modelProvider: gemini` in `~/.gemini/antigravity-cli/settings.json`, or ADC (`AGY_ADC_AUTH=true`). | https://antigravity.google/docs/getting-started/ , https://antigravity.google/docs/install/ |
| F5 | Antigravity CLI supports Agent Skills (`SKILL.md` folder; `description` required, `name` optional and defaults to the folder name; optional `disable-slash-command`). CLI skill folders: workspace `<root>/.agents/skills/<skill>/` (also each parent up to the repo root; `.agent/skills` legacy); user `~/.gemini/config/skills/<skill>/`, `~/.agents/skills/<skill>/`, `~/.gemini/antigravity-cli/skills/`, `~/.gemini/skills/`; plugins `~/.gemini/config/plugins/<plugin>/skills/`. `~/.gemini/config/skills` beats `~/.agents/skills` on a same name. Gemini CLI workspace `.gemini/skills/` is **not** read: "must be manually moved". Migration: `agy plugin import gemini`. | https://antigravity.google/docs/skills , https://antigravity.google/docs/gcli-migration |
| F6 | Activation: progressive disclosure; each turn the agent sees names/descriptions and reads `SKILL.md` when relevant; every skill is also a `/<skill-name>` slash command; `/skills reload` rereads disk. **No per-skill consent prompt is documented** (unlike Gemini CLI's `activate_skill` prompt). Consent is at the tool level: modes `default` (asks for commands), `accept-edits`, `auto` (sandbox, asks only for risky actions), `plan`; allow/ask/deny rules, `/permissions`; `--dangerously-skip-permissions` disables prompts. Folders you trust are stored in `trustedWorkspaces`. | https://antigravity.google/docs/skills , https://antigravity.google/docs/cli/modes/ , https://antigravity.google/docs/permissions/ |
| F7 | On this Mac: `~/.gemini/bin/agy --version` = **1.5.30** (the stale `agy.version.json` says 1.5.14); not on PATH (`which agy` empty; no `~/.local/bin/agy`); `gemini` not installed. `agy --help` has no `skills` subcommand (`plugin`, `login`, `usage`, `mcp`, ...). Embedded 1.5.30 docs list workspace `.agents/skills/*/SKILL.md` (walk-up to repo root), global `~/.gemini/config/skills`, changelog 1.5.16 adds `~/.agents/skills` (`~/.gemini` wins on collisions); priority workspace > declared `skills.json` > `~/.gemini/config` > built-in. No alharazin skill exists today in `~/.gemini/config/skills`, `~/.gemini/skills` or `~/.agents/skills`. | local, 2026-12-14 |

### Unknown (needs a live run)
- Whether the owner's Google account is a personal Free/Pro/Ultra account (Antigravity eligible) or Workspace (not included), and whether it holds a paid Gemini API key or Code Assist Standard/Enterprise license (Gemini CLI eligible).
- Whether 1.5.30 reads `~/.gemini/antigravity-cli/skills` and `~/.gemini/skills` (on the web page, absent from the embedded docs), and precedence between those and `~/.gemini/config/skills`.
- Whether invalid frontmatter is dropped (embedded docs: files "without frontmatter or `name`" are dropped by the migrator) — the section 3 YAML defect is already fixed in the current `SKILL.md`.
- EN/AR routing quality; whether a workspace in an untrusted folder still loads `.agents/skills`.

### Recommended path (no purchases, owner signs in)
1. **Antigravity CLI (primary)** — already installed. Use `~/.gemini/bin/agy` directly (or let the owner run `~/.gemini/bin/agy install` to put it on PATH; that edits the shell profile). Fresh install only if missing:
   `curl -fsSL https://antigravity.google/cli/install.sh | bash`. Account: existing personal Google Account (Free plan is enough to try) via `agy login`. Not available on a Workspace account without a pay-as-you-go Cloud project; do not set one up for this.
2. **Gemini CLI (only if the owner already has a paid Gemini API key, a Gemini Enterprise Agent Platform key, or a Code Assist Standard/Enterprise license):** `npm install -g @google/gemini-cli` (0.73.0), then section 6. Free / Google AI Pro / Ultra accounts cannot use it since 2026-06-18.

### Installer check (skills/install.py)
- `antigravity` target (`.agents/skills` project, `~/.gemini/config/skills` user) **matches** the official docs (F5). No change required.
- `gemini` target matches the Gemini CLI docs. Side effect: per F5, Antigravity CLI may also read `~/.gemini/skills` and `~/.agents/skills`, so a `--agent gemini --scope user` or `--agent agents` copy can shadow or duplicate the `antigravity` copy. Applied in 0.5.0rc1 (ab360af): for `--agent antigravity --check`, scan workspace `.agents/skills` plus user `.gemini/config/skills`, `.agents/skills`, `.gemini/antigravity-cli/skills`, `.gemini/skills`, report `agy` on PATH, and warn when copies differ. Do **not** print `GEMINI_NOTICE` for antigravity (the per-activation consent prompt is not documented there).

### Antigravity acceptance steps (C1–C17, docs/product/PRODUCT_ACCEPTANCE_CHECKLIST.md)
Run in a throwaway copy of the fixture; default mode only (never `--dangerously-skip-permissions`, `--mode auto` or `accept-edits`); record `agy --version` and `agy login --status`.

| Step | Antigravity CLI procedure | Evidence |
|---|---|---|
| C1 | `python3 ~/alharazin-wt-next/skills/install.py --agent antigravity --scope user`, then `--check` (lists every copy in the F5 folders, warns on differing copies); user scope `~/.gemini/config/skills` wins a same-name clash. Not project scope: an untracked `.agents/` inside the fixture copy would be assessed and makes `fix-plan` refuse the dirty tree | path, hashes vs commit, `--check` output |
| C2 | `cd <fixture> && ~/.gemini/bin/agy`, accept the trust prompt if shown, `/skills reload`, type `/alh` and see `/alharazin-security` (once, no duplicates) | slash-menu text verbatim |
| C3 / C4 | EN "Audit this project for security vulnerabilities"; AR "افحص المشروع أمنيًا" — no skill name typed | does the agent read `alharazin-security/SKILL.md`; reply language |
| C5–C6 | Let the assessment run; approve each command prompt with `y` only when inside the fixture | scope statement, tools run, ranked findings |
| C7–C8 | Decline the first remediation request (chat "no"), then approve one scoped fix; agy edit prompts stay on in default mode | approval text, `git diff` |
| C9 | Scoped re-verification wording, no "secure" claim | output |
| C10–C14 | HTML, PDF, Markdown, JSON, SARIF from the same data | paths + hashes |
| C15 | SDI before/after with inputs | values |
| C16 | Deny one command prompt (`n`) and make one scanner unavailable | exact disclosure wording |
| C17 | Redaction grep over all five formats | result per format |
| Cleanup | `install.py --agent antigravity --scope user --uninstall`, `/skills reload`, `/alh` no longer lists it; `--check` shows no copy | output |

For Gemini CLI (path 2) the existing G1–G13 steps in sections 5–6 apply, with C1–C17 evidence collected as above.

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
