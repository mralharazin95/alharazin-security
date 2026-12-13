# Platform compatibility matrix (closure, 2026-12-13)

One canonical skill set (`skills/`) + one engine (`alharazin-security`); `skills/install.py --agent <host>` puts the same folders where each
host's official documentation says (sources: acceptance/hardening/08-platforms/PLATFORM_SPECS.md). No claim from install or discovery alone.

| Host | Status | Installed here | Install | Discovery | Conversational audit / report | Remediation + independent verification | Permissions respected | Update / removal | Blocker |
|---|---|---|---|---|---|---|---|---|---|
| Claude Code 2.1.336 | **verified** | yes | verified | verified | verified (routing 50/50; bench2-4) | verified (Phase A; runner E2E) | verified (allowedTools; settings unchanged) | verified (installer tests) | — |
| Codex 0.177.1 | **verified** | yes | verified | verified | verified (16/16) | verified (GX 8/8 ×2) | verified (narrow approvals) | verified | — |
| OpenCode 1.14.20 | **blocked** (adapter present) | yes | verified | verified (3 paths) | **blocked** | not run | config prepared (edit deny, bash deny except alharazin-security) | verified (uninstall → 0 skills) | free hosted tier refused (400 model unavailable, 429 free usage limit); needs a paid plan or the owner's provider login (re-probed 2026-12-13 with 4 free models and a trivial prompt: still 429) |
| Antigravity CLI 1.5.14 / IDE 2.8.0 | **blocked** (adapter present) | yes | installer path per spec | not run | **blocked** | not run | — | — | account eligibility check failed; needs the owner's Google account verification |
| Cursor (Grok Build), Copilot (VS Code/CLI), Gemini CLI, Windsurf (Devin Desktop), Cline, JetBrains Junie/AI Assistant | **experimental** (installer path only, never run) | no | installer path per spec | — | — | — | — | — | not installed; installing apps or subscriptions is not authorised |
| Roo Code | **unsupported** | — | — | — | — | — | — | — | product archived 15 May 2026 |

Status vocabulary: **verified** = install, discovery, a conversational audit with report, remediation with independent verification, and
permission behaviour all observed on this machine; **experimental** = a portable adapter (installer path from the host's official
documentation) exists but nothing was run; **blocked** = adapter present, functional run prevented by an account, plan or provider limit
(no purchase or credential was used to get past it); **unsupported** = no adapter.

First release scope: Claude Code and Codex only. The release does not depend on the other hosts; they stay experimental or blocked until
verified the same way. Next to verify, preferring hosts that need no subscription: OpenCode with the owner's provider login or a local
model runtime (none is installed here; installing one is the owner's decision), Gemini CLI (free tier, needs the owner's Google login),
Cline (open source; bring-your-own model). The same canonical skill folders and the same engine serve every host; there are no per-host forks.
