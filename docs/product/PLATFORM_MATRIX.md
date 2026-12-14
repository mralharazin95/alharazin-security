# Platform matrix (hardening round, 2026-12-12)

One canonical copy of each skill (`skills/<name>/SKILL.md`) and one engine (`alharazin-security` CLI) serve every host; `skills/install.py`
copies the same folders into each host's documented skill folder (`--uninstall` removes only unmodified copies). Paths and permission
behaviour come from the vendors' official docs (citations: acceptance/hardening/08-platforms/PLATFORM_SPECS.md). "Verified" means run here.

| Host | Skill folder (project / user) | Install | Discovery | Explicit invoke | NL audit / report | Remediation + scoped verification (RESTRICTED, H-05) | Blocker |
|---|---|---|---|---|---|---|---|
| Claude Code 2.1.336 | `.claude/skills` / `~/.claude/skills` or plugin | verified | verified | verified (`/alharazin-security:alharazin-security`, 2/2) | verified (routing 36/36, bench) | run, scoped (Phase A 5/5; runner E2E; product acceptance 2026-12-14 C8–C9 PASS); H-05 same-user check, not tamper-proof; human review required | — |
| Codex 0.177.1 | `.agents/skills` / `~/.agents/skills` or plugin | verified | verified | verified | verified (16/16 earlier) | run earlier, scoped (GX 8/8 ×2; runner removes per-command escalation); H-05 same-user check, not tamper-proof | product acceptance 2026-12-14: C5–C15 BLOCKED by the provider (record preserved; no circumvention) |
| OpenCode 1.14.20 | `.opencode/skills`, `.agents/skills`, `.claude/skills` | verified (3 paths) | **verified** (4/4 skills each path; 0 after uninstall) | documented `@skill-id`, not run | not run | not run | no model provider configured (0 credentials); creating one is not authorised |
| Antigravity IDE 2.8.0 | `.agents/skills` / `~/.gemini/config/skills` | installer path per spec | not run (GUI, sign-in) | documented `/name` | not run | not run | GUI-only on this Mac; needs the owner's sign-in |
| Cursor (now Grok Build) | `.cursor/skills`, `.agents/skills` | installer path per spec | not run | documented `/name` | not run | not run | app not installed |
| GitHub Copilot (VS Code / CLI) | `.github/skills` / `~/.copilot/skills` (CLI also `.agents`, `.claude`) | installer path per spec | not run | documented `/name` | not run | not run | VS Code and Copilot CLI not installed; Copilot needs a subscription sign-in |
| Gemini CLI | `.gemini/skills`, `.agents/skills` | installer path per spec | not run | documented `/skills`, model-activated | not run | not run | not installed (replaced by Antigravity CLI for unpaid tiers since 18 Jun 2026) |
| Windsurf (now Devin Desktop) | `.devin/skills`, `.agents/skills` / `~/.config/devin/skills` | installer path per spec | not run | documented `/name` | not run | not run | not installed |
| Cline | `.cline/skills` / `~/.cline/skills` | installer path per spec | not run | documented `/name` | not run | not run | not installed |
| JetBrains Junie | `.junie/skills`, `.agents/skills` | installer path per spec | not run | documented `/name`, `$name` | not run | not run | not installed |
| Roo Code | — | — | — | — | — | — | product archived 15 May 2026: dropped |

Permission notes from the vendors' docs (installation guidance, not claims about runs):
- **OpenCode allows shell commands by default.** Add an `ask` rule for `alharazin-security *` (the docs' current `permissions` schema; the schema
  of 1.14.20 is UNVERIFIED) before using the skill there.
- Copilot CLI: a skill that lists `shell`/`bash` in `allowed-tools` removes the confirmation prompt; our skills list none (enforced by
  `tests/test_platform_install.py`).
- The routing hook is shipped for Claude Code and Codex only; project-level hooks are ignored by default on some hosts (Junie), so on other
  hosts explicit invocation is the dependable path.
No compatibility claim is made for any row that is not "verified".
