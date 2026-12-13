# Platform compatibility matrix (2026-12-13)

One canonical skill set (`skills/`) + one engine (`alharazin-security`); `skills/install.py --agent <host>` puts the same folders where each
host's official documentation says (sources: acceptance/hardening/08-platforms/PLATFORM_SPECS.md). No claim from install or discovery alone.

| Host | Installed here | Install | Discovery | Conversational audit / report | Remediation + independent verification | Permissions respected | Update / removal | Blocker |
|---|---|---|---|---|---|---|---|---|
| Claude Code 2.1.336 | yes | verified | verified | verified (routing 50/50; bench2-4) | verified (Phase A; runner E2E) | verified (allowedTools; settings unchanged) | verified (installer tests) | — |
| Codex 0.177.1 | yes | verified | verified | verified (16/16) | verified (GX 8/8 ×2) | verified (narrow approvals) | verified | — |
| OpenCode 1.14.20 | yes | verified | verified (3 paths) | **blocked** | not run | config prepared (edit deny, bash deny except alharazin-security) | verified (uninstall → 0 skills) | free hosted tier refused (400 model unavailable, 429 free usage limit); needs a paid plan or the owner's provider login (re-probed 2026-12-13 with 4 free models and a trivial prompt: still 429) |
| Antigravity CLI 1.5.14 / IDE 2.8.0 | yes | installer path per spec | not run | **blocked** | not run | — | — | account eligibility check failed; needs the owner's Google account verification |
| Cursor (Grok Build), Copilot (VS Code/CLI), Gemini CLI, Windsurf (Devin Desktop), Cline, JetBrains Junie/AI Assistant | no | installer path per spec | — | — | — | — | — | not installed; installing apps or subscriptions is not authorised |
| Roo Code | — | — | — | — | — | — | — | product archived 15 May 2026 |
