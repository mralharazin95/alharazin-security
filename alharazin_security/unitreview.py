"""Deterministic unit-review orchestrator (next-generation cycle). Stdlib only, Python 3.9+.

Pipeline: inventory (recon, frameworks, controls, threat model, trust boundaries, attack surface) -> deterministic units
(coverage.derive_units + analysis leads, or explicit file units) -> selection (profile, focus, differential base..head through trusted git)
-> one REVIEW PACKET per unit (only the files that unit needs, framework and control facts, threat model, trust boundaries, attack class,
the pass question and the output contract; sha256-identified) -> parallel read-only reviewers (bounded, budgeted, timed out, cancellable,
failure-isolated) -> strict validation -> independent criticism (a fresh invocation, a different adapter where available) -> advanced passes
(passes.py) reviewed under the same contract -> correlation and de-duplication that keep every reporter -> coverage accounting -> report.

Reviewers run in one of two ways, both recorded in the invocation log:
  adapter        the orchestrator launches an agent CLI itself (orchestrate.CommandAdapter: no shell, fixed argv, workspace copy of the packet's
                 context only, tree hash checked after the run). Presets: `codex` (codex exec -s read-only; accepted with a real CLI), and
                 `claude`, `copilot`, `agy`, `gemini`, `opencode` (unverified flags; see PRESETS). The prompt is on stdin. Its process is a real child.
  host-dispatch  TRUSTED-HOST mode. The orchestrator writes the prompt and a read-only context directory per packet; the host agent (for example Claude Code
                 subagents) runs the reviewers with its own, officially supported mechanism and saves each raw reply; `ingest` validates them.
                 The orchestrator did not launch these: their provenance is `host-reported`.
Every unit ends in exactly one state. Only `reviewed_no_candidate` is clean, and only when a valid reply covered the unit's own files.
A missing, failed, timed-out, cancelled, budget-skipped or malformed reply is never clean; a clean claim the critic disputes is `disputed`.
Agents never confirm: candidates leave here as needs_validation, for the existing validation and evidence gates.
"""
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from . import audit as A
from ._io import is_host_local_settings
from . import coverage as COV
from . import orchestrate as O
from . import passes as P
from .evidence import git_head, tree_hash

SCHEMA = "alharazin-orchestration/1"
PACKET_SCHEMA = "alharazin-review-packet/1"
CLEAN = "reviewed_no_candidate"
STATES = (CLEAN, "reviewed_candidate", "disputed", "failed", "timeout", "malformed", "budget_skipped", "cancelled", "provider_limit", "not_run", "stale_context",
          "context_incomplete", "not_selected", "refused")   # refused: the provider declined; never clean, never retried or rephrased
RETRY_STATES = ("budget_skipped", "cancelled", "not_run", "stale_context", "provider_limit")
PROVIDER_LIMIT = O.PROVIDER_LIMIT   # one predicate for adapters, run, dispatch and ingest (OR-13, codex-ver1 M-04)
UNIT_ID = re.compile(r"(?:CU|DFU|BLU|LXU|SXU)-[0-9a-f]{12}|PX-[A-Z]{4}-[0-9a-f]{10}")   # the only ids the planner makes (OR-01)
PROFILES = {   # coverage profile for derive_units, critic scope, passes
    "quick": {"coverage": "quick", "critic": "candidates", "passes": ()},
    "standard": {"coverage": "standard", "critic": "all", "passes": ("entry-inconsistency", "lifecycle", "chain")},
    "comprehensive": {"coverage": "deep", "critic": "all", "passes": P.PASSES},
    "focused": {"coverage": "standard", "critic": "all", "passes": ("entry-inconsistency", "lifecycle", "chain", "variant")},
}
MAX_PARALLEL = 8
CTX_FILES, CTX_BYTES = 60, 1_500_000
RESULT_KEYS = {"unit_id", "packet_sha256", "result", "reviewed_paths", "candidates", "limitations", "link_evidence"}
CRITIC_KEYS = {"unit_id", "packet_sha256", "verdict", "missed", "disputed_candidate_ids", "reason"}
CAND_SHAPE = ('{"file":"rel/path","line":1,"cwe":"CWE-89","severity":"HIGH","rule_id":"short-id","title":"...","message":"...",'
              '"kind":"vulnerability|hardening|primitive","affected_component":"","root_cause":"","lower_trust_principal":"","security_boundary":"",'
              '"affected_resource":"","source_trace":"","preconditions":"","existing_mitigations":"","demonstrated_impact":"",'
              '"validation_limitations":"","reproduction_evidence":"steps or trace, or why none exists yet"}')
CONTRACT = ('{"unit_id":"<from packet>","packet_sha256":"<from packet>","result":"no_candidate|candidate","reviewed_paths":["rel/path"],'
            '"candidates":[' + CAND_SHAPE + '],"link_evidence":[{"candidate_id":"...","holds":true,"evidence":"file:line and why"}],'
            '"limitations":"what you could not check"}')
CRITIC_CONTRACT = ('{"unit_id":"<from packet>","packet_sha256":"<from packet>","verdict":"agree|disagree","missed":[' + CAND_SHAPE + '],'
                   '"disputed_candidate_ids":["cand-..."],"reason":"..."}')
# What each language gets. "model-semantic" means a reviewer reads the code: it is NOT structural analysis and NOT verified detection quality.
LANG_LEVELS = {
    "python": {"structural": "ast entry points, data flow, business-logic invariants", "lexical": "-", "scanner": "Bandit, Semgrep (if installed)",
               "model-semantic": "unit reviewers on architecture-derived units", "framework": "Django, Flask, FastAPI defaults (frameworks.py)"},
    "javascript": {"structural": "-", "lexical": "regex source/sink co-occurrence (lang/js)", "scanner": "Semgrep (if installed)",
                   "model-semantic": "unit reviewers on file units", "framework": "Express, NestJS, Next.js defaults"},
    "typescript": {"structural": "-", "lexical": "regex source/sink co-occurrence (lang/js)", "scanner": "Semgrep (if installed)",
                   "model-semantic": "unit reviewers on file units", "framework": "Express, NestJS, Next.js defaults"},
}
_OTHER_FW = {"csharp": "ASP.NET Core defaults", "ruby": "Rails defaults", "php": "Laravel, Symfony defaults", "java": "Spring Boot defaults",
             "kotlin": "Spring Boot defaults", "go": "Gin, Echo defaults"}


def language_levels(langs) -> Dict[str, Dict[str, str]]:
    out = {}
    for la in sorted(langs or {}):
        out[la] = LANG_LEVELS.get(la) or {"structural": "-", "lexical": "-", "scanner": "Semgrep (if installed and rules exist)",
                                          "model-semantic": "unit reviewers on file units (no entry-point model)", "framework": _OTHER_FW.get(la, "-")}
        out[la] = dict(out[la], **{"verified-benchmark": "not established (no language meets the 0.95 thresholds in this cycle)"})
    return out


# Agent CLI presets (matrix rows 8, 12, 45). The prompt always goes on stdin, never on the command line; `{workdir}` is the per-invocation
# read-only workspace copy. `reply` names the parser of the CLI's output. `flags` says where the argv comes from: only codex was accepted
# with a real CLI (rc5); every other preset is "unverified flags": the flag names are taken from the vendor text cited, and where the
# only text is cloudflare/security-audit-skill ff8913c delegate/run-agents.cjs (commit 8c9881c for Copilot) it is said so. A wrong flag
# makes the CLI exit nonzero, which is a failed unit, never a clean one. Read-only is enforced by the CLI's own settings where it has them
# and, for every preset, by the workspace copy and the post-run tree hash check (orchestrate.CommandAdapter).
# Project-level agent configuration (architecture review A1): no preset may load the reviewed repository's own instructions, MCP servers or
# hooks. Every workspace leaves those files out (reviewiso.is_instruction_file); where a disable switch is cited, the preset also sets it:
# opencode OPENCODE_DISABLE_PROJECT_CONFIG=1 (ARCHITECTURE_REVIEW_0.6.0 A1, checked with `opencode debug config` 1.14.20), claude
# `--setting-sources user` (bench/compare/METHODOLOGY.md) plus `--strict-mcp-config`. codex, copilot, agy and gemini have no project-config
# switch cited here: for them the file exclusion is the only control (PROJECT_CONFIG_RESIDUAL).
_CLAUDE_DENY = "Bash,Write,Edit,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task"
_AGY_SETTINGS = ('{"toolPermission":"proceed-in-sandbox","enableTerminalSandbox":true,"allowNonWorkspaceAccess":false,"trustedWorkspaces":[],'
                 '"permissions":{"allow":["read_file({workdir_json})"],"ask":[],"deny":["write_file(*)","read_url(*)","execute_url(*)","mcp(*)"]}}')
PRESETS = {
    "codex": {"argv": ["codex", "exec", "-s", "read-only", "--ephemeral", "--skip-git-repo-check", "-"], "model": ["-m"], "model_at": 2,
              "reply": "text", "flags": "accepted with a real CLI (rc5): codex exec -s read-only"},
    "claude": {"argv": ["claude", "-p", "--output-format", "stream-json", "--verbose", "--tools", "Read,Grep,Glob", "--disable-slash-commands",
                        "--permission-mode", "dontAsk", "--allowedTools", "Read(/{workdir}/**)", "--disallowedTools", _CLAUDE_DENY,
                        "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}', "--setting-sources", "user"],
               "model": ["--model"], "reply": "claude",
               "flags": "unverified flags: names present in the installed Claude Code 2.1.353 binary (read-only byte scan) and in run-agents.cjs "
                        "ff8913c; prompt on stdin with -p not run against the real CLI"},
    "copilot": {"argv": ["copilot", "--output-format", "json", "--no-ask-user", "--no-color", "--no-auto-update", "--no-custom-instructions",
                         "--disallow-temp-dir", "--disable-builtin-mcps", "--disable-mcp-server", "computer-use", "--available-tools=view,grep,rg,glob",
                         "--allow-tool=read", "--deny-tool=shell", "--deny-tool=url", "--deny-tool=memory", "--deny-tool=write"],
                "model": ["--model"], "reply": "copilot", "env": {"COPILOT_AUTO_UPDATE": "false"},
                "flags": "unverified flags: from run-agents.cjs ff8913c (commit 8c9881c, itself 'not tested by the maintainers'); no Copilot CLI "
                         "documentation is cited in this repository for headless flags"},
    "agy": {"argv": ["agy", "--sandbox", "--disable-slash-commands", "--output-format", "stream-json", "--settings", _AGY_SETTINGS],
            "model": ["--model"], "reply": "agy",
            "flags": "unverified flags: from run-agents.cjs ff8913c ('not tested by the maintainers'); flag and setting names present in the "
                     "installed agy 1.5.30 binary (read-only byte scan); prompt on stdin not confirmed"},
    "gemini": {"argv": ["gemini", "--approval-mode", "plan"], "model": ["--model"], "reply": "text",
               "flags": "unverified flags: plan (read-only) approval mode is cited in acceptance/hardening/08-platforms (geminicli.com policy "
                        "engine); the --approval-mode spelling and stdin prompt are not confirmed; Gemini CLI is not installed here"},
    "opencode": {"argv": ["opencode", "run", "--format", "json", "--agent", "alharazin-reader"], "model": ["-m"], "reply": "opencode",
                 "env": {"OPENCODE_DISABLE_PROJECT_CONFIG": "1"},
                 "flags": "unverified flags: from run-agents.cjs ff8913c (opencode 1.x form); permissions schema per opencode.ai/docs/permissions "
                          "(cited in 08-platforms); prompt on stdin not confirmed"},
}
PROJECT_CONFIG_RESIDUAL = ("codex, copilot, agy and gemini: no documented switch that stops project-level configuration is cited in this "
                           "repository; the reviewer workspace leaves agent instruction and configuration files out (reviewiso."
                           "is_instruction_file), but a location that list does not name would still be read by the CLI")
# Oh My Pi (omp) has no headless preset: no documented read-only command line is known here, and upstream (DELEGATION.md ff8913c) also runs
# OMP reviewers natively. Use host-dispatch (the host agent's own reviewers; replies ingested and validated here).
HOST_DISPATCH_ONLY = {"omp": "Oh My Pi (omp): no documented read-only headless command line; use host-dispatch with the native OMP reviewers"}


def _opencode_config() -> str:
    """The read-only agent of the opencode preset: everything denied except read, glob, grep and list in the work directory; the MCP servers
    of the user's opencode configuration are disabled by name (a permission rule does not remove MCP tools; run-agents.cjs ff8913c)."""
    mcp = {}
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    for name in ("opencode.json", "opencode.jsonc", "config.json"):
        try:
            with open(os.path.join(base, "opencode", name), encoding="utf-8") as fh:
                cfg = json.loads(re.sub(r"(?m)^\s*//.*$", "", fh.read(1 << 20)))
        except (OSError, ValueError):
            continue
        for srv, v in ((cfg.get("mcp") if isinstance(cfg, dict) else None) or {}).items():
            local = isinstance(v, dict) and v.get("type") == "local"
            mcp[str(srv)] = ({"type": "local", "command": ["true"], "enabled": False} if local
                             else {"type": "remote", "url": "https://invalid.invalid", "enabled": False})
    perm = {"*": "deny", "read": "allow", "glob": "allow", "grep": "allow", "list": "allow", "external_directory": {"*": "deny"}}
    return json.dumps({"mcp": mcp, "agent": {"alharazin-reader": {"mode": "primary", "description": "read-only review", "permission": perm}}})


def _canon(x) -> bytes:
    return json.dumps(x, sort_keys=True, separators=(",", ":"), default=str).encode()


def _sha(x) -> str:
    return hashlib.sha256(_canon(x)).hexdigest()


def preset_adapter(name: str, model: str = "", codex_bin: str = "", isolation: str = "trusted-host"):
    """An official agent CLI in read-only mode. The CLI keeps its own login state (the user's HOME); read-only is enforced by the CLI's own
    settings and, independently, by the read-only workspace copy and the post-run tree hash check. `codex_bin` (any preset): the CLI path."""
    if name in HOST_DISPATCH_ONLY:
        raise ValueError(HOST_DISPATCH_ONLY[name])
    if name not in PRESETS:
        raise ValueError(f"unknown preset {name!r}; use one of {sorted(PRESETS)} or host-dispatch")
    spec = PRESETS[name]
    argv = list(spec["argv"])
    if codex_bin:
        argv[0] = codex_bin
    if model:
        at = spec.get("model_at", len(argv))
        argv[at:at] = spec["model"] + [model]
    ad = O.CommandAdapter(argv, model=model or "cli-default", provider=name, name=name)
    ad.keep_home = True
    ad.flags = spec["flags"]
    ad.set_env = dict(spec.get("env", {}))
    if name == "opencode":
        ad.set_env["OPENCODE_CONFIG_CONTENT"] = _opencode_config()
    if spec["reply"] != "text":
        fmt = spec["reply"]
        ad.parse_reply = lambda out: reply_text(out, fmt)
    ad.isolation = ("TRUSTED-HOST mode, not OS isolation: host process as the controller's user with the user's real HOME and login state; "
                    "the CLI's own read-only settings; workspace is a read-only copy of the packet context whose tree hash is checked after the "
                    "run (the original repository is not re-verified); agent instruction and configuration files are left out of the workspace"
                    + ("" if name in ("claude", "opencode") else "; " + PROJECT_CONFIG_RESIDUAL))
    if isolation == "os-sandbox":                  # ORCH-1: kernel-enforced Seatbelt profile around the CLI (reviewiso.py)
        if name != "codex":                        # the profile allows exactly one CLI config directory; only Codex's is known
            raise ValueError("os-sandbox is available for the codex preset only; other presets run in trusted-host mode")
        from . import reviewiso as RI
        exe = os.path.realpath(shutil.which(argv[0]) or argv[0])
        tools = [os.path.dirname(os.path.dirname(exe)), os.path.dirname(exe)]
        cfg = os.environ.get("CODEX_HOME") or os.path.join(os.path.expanduser("~"), ".codex")
        return RI.SeatbeltAdapter(ad, tools, cfg, config_env="CODEX_HOME")
    if isolation != "trusted-host":
        raise ValueError("isolation must be trusted-host or os-sandbox (containers: agentiso.ContainerAgentAdapter)")
    return ad


# ------------------------------------------------------------------------------------------------------------------------- agent replies
# The final reply of each agent CLI's output (matrix rows 8, 12, 45). Reimplemented from the behaviour described in cloudflare/security-audit-skill
# ff8913c diff-review/gate.cjs (copilotReply, opencodeReply, extractObject) and delegate/run-agents.cjs (claude and agy `reply`); commits
# 8c9881c, 1a5ad72, 0f8d276. Each parser returns (reply text, "") or (None, why). An unfinished, failed, aborted or refused run has NO reply.
# The reply text then goes through the one contract (extract_json + validate_result/validate_critic): nothing here makes a unit clean.
RESULT_ARRAYS = ("units", "missing_units", "candidates", "missed", "findings", "verdicts")   # a result object is never an event (0f8d276)
_COPILOT_TYPES = ("assistant.message", "assistant.message_delta", "session.error", "tool.execution_start", "tool.execution_complete")
_REFUSAL_REASON = re.compile(r"content.?filter|refus|cyber_policy|policy_violation", re.I)
REFUSED_WHY = O.REFUSED + " (the provider's safety classifier stopped the reply; not retried, not rephrased)"


def _events(raw: str) -> List[Dict]:
    out = []
    for line in raw.replace("\ufeff", "").splitlines():
        line = line.strip()
        if line.startswith("{") and len(line) <= O.MAX_OUTPUT and O._depth(line) <= O.MAX_DEPTH:
            try:
                e = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(e, dict) and not any(isinstance(e.get(f), list) for f in RESULT_ARRAYS):
                out.append(e)
    return out


def _short(x, n: int = 80) -> str:
    return " ".join(str(x).split())[:n]


def _is_copilot(e: Dict) -> bool:
    if not isinstance(e.get("type"), str):
        return False
    if e["type"] in _COPILOT_TYPES and isinstance(e.get("data"), dict):
        return True
    if e["type"] == "abort" and isinstance(e.get("data"), dict) and isinstance(e["data"].get("reason"), str):
        return True
    return e["type"] == "result" and isinstance(e.get("sessionId"), str) and isinstance(e.get("exitCode"), int) and "result" not in e


def _is_opencode(e: Dict) -> bool:
    return isinstance(e.get("type"), str) and isinstance(e.get("sessionID"), str) and (e.get("part") is None or isinstance(e.get("part"), dict))


def _claude_reply(ev: List[Dict]) -> Tuple[Optional[str], str]:
    res = [e for e in ev if e.get("type") == "result"]
    if not res:
        return None, "no result event (the agent did not finish)"
    r = res[-1]
    if r.get("stop_reason") == "refusal":
        return None, REFUSED_WHY
    if r.get("is_error") or r.get("subtype") != "success":
        return None, f"the agent run ended with an error ({_short(r.get('subtype') or 'unknown', 60)})"
    if not isinstance(r.get("result"), str) or not r["result"].strip():
        return None, "the agent run has no result text"
    return r["result"], ""


def _copilot_reply(ev: List[Dict]) -> Tuple[Optional[str], str]:
    root = [e for e in ev if not e.get("agentId")]           # subagent events are not the reply
    err = next((e for e in root if e.get("type") == "session.error"), None)
    if err is not None:
        d = err.get("data") if isinstance(err.get("data"), dict) else {}
        if d.get("errorType") == "policy" or _REFUSAL_REASON.search(f"{d.get('errorCode', '')} {d.get('errorType', '')} {d.get('message', '')}"):
            return None, REFUSED_WHY
        return None, f"the agent run ended with an error ({_short(d.get('errorCode') or d.get('errorType') or d.get('message') or 'unknown')})"
    ab = next((e for e in root if e.get("type") == "abort"), None)
    if ab is not None:
        return None, f"the agent run did not finish (aborted: {_short(ab['data'].get('reason') or 'unknown', 40)})"
    results = [e for e in root if e.get("type") == "result" and isinstance(e.get("exitCode"), int)]
    if results and results[-1]["exitCode"] != 0:
        return None, f"the agent run did not finish (exit {results[-1]['exitCode']})"
    start = max([i for i, e in enumerate(root) if e.get("type") in ("assistant.turn_start", "tool.execution_start")], default=-1)
    turn = root[start + 1:]
    at = max([i for i, e in enumerate(turn) if e.get("type") in ("assistant.message", "assistant.message_delta")], default=-1)
    if at < 0:
        return None, "the agent run has no result text"
    reply, tail = turn[at], turn[at + 1:]
    rd = reply.get("data") if isinstance(reply.get("data"), dict) else {}
    idle = any(e.get("type") in ("result", "assistant.idle", "session.idle") for e in tail)
    if not idle and (rd.get("toolRequests") or not any(e.get("type") == "assistant.turn_end" for e in tail)):
        return None, "the agent run did not finish"
    mid = rd.get("messageId")
    full = [e for e in turn if e.get("type") == "assistant.message" and isinstance(e.get("data"), dict)
            and (e is reply or (mid and e["data"].get("messageId") == mid))]
    if full and isinstance(full[-1]["data"].get("content"), str) and full[-1]["data"]["content"]:
        fd = full[-1]["data"]
        if fd.get("apiCallId") and isinstance(fd.get("chunkCount"), int) and fd["chunkCount"] > 1:
            return "".join(e["data"]["content"] for e in turn if e.get("type") == "assistant.message" and isinstance(e.get("data"), dict)
                           and e["data"].get("apiCallId") == fd["apiCallId"] and isinstance(e["data"].get("content"), str)), ""
        return fd["content"], ""
    text = "".join(e["data"]["deltaContent"] for e in turn if e.get("type") == "assistant.message_delta" and isinstance(e.get("data"), dict)
                   and e["data"].get("messageId") == mid and isinstance(e["data"].get("deltaContent"), str))
    return (text, "") if text else (None, "the agent run has no result text")


def _opencode_reply(ev: List[Dict]) -> Tuple[Optional[str], str]:
    err = next((e for e in ev if e.get("type") == "error"), None)
    if err is not None:
        x = err.get("error") if isinstance(err.get("error"), dict) else {}
        why = f"{x.get('name', '')} {x.get('message', '')}"
        return (None, REFUSED_WHY) if _REFUSAL_REASON.search(why) else (None, f"the agent run ended with an error ({_short(why.strip() or 'unknown')})")
    fins = [i for i, e in enumerate(ev) if e.get("type") == "step_finish"]
    fin = (ev[fins[-1]].get("part") or {}) if fins else {}
    if _REFUSAL_REASON.search(str(fin.get("reason", ""))):
        return None, REFUSED_WHY
    texts = [i for i, e in enumerate(ev) if e.get("type") == "text" and isinstance((e.get("part") or {}).get("text"), str)]
    after = bool(texts) and (not fins or texts[-1] > fins[-1])     # opencode 2.x prints no step_finish for the last step
    if not after and fin.get("reason") != "stop":
        return None, f"the agent run did not finish (last step: {_short(fin.get('reason', 'none'), 40)})"
    if not texts:
        return None, "the agent run has no result text"
    last = ev[texts[-1]]["part"].get("messageID")
    return "".join(ev[i]["part"]["text"] for i in texts if ev[i]["part"].get("messageID") == last), ""


def _agy_reply(ev: List[Dict]) -> Tuple[Optional[str], str]:
    res = [e for e in ev if e.get("event") == "result" and isinstance(e.get("result"), dict)]
    if not res:
        return None, "no result event (the agent did not finish)"
    r = res[-1]["result"]
    if r.get("status") != "SUCCESS":
        why = str(r.get("error") or r.get("status") or "unknown")
        return (None, REFUSED_WHY) if _REFUSAL_REASON.search(why) else (None, f"the agent run ended with an error ({_short(why)})")
    text = r.get("response")
    if not isinstance(text, str) or not text.strip():
        denied = [str(a.get("action") or a.get("display_name")) for a in (r.get("denied_actions") or []) if isinstance(a, dict)]
        return None, ("the agent run ended with an error (permission denied in headless mode: " + _short(", ".join(denied), 60) + ")") if denied \
            else "the agent run has no result text"
    return text, ""


_PARSERS = {"claude": _claude_reply, "copilot": _copilot_reply, "opencode": _opencode_reply, "agy": _agy_reply}


def reply_format(raw: str) -> str:
    """Which output this is: copilot | claude | agy | opencode (an event stream or one JSON envelope) or text."""
    ev = _events(raw)
    if any(_is_copilot(e) for e in ev):
        return "copilot"
    if any(e.get("type") == "result" and ("subtype" in e or "is_error" in e or "stop_reason" in e) for e in ev):
        return "claude"
    if any(e.get("event") == "result" and isinstance(e.get("result"), dict) for e in ev):
        return "agy"
    if any(_is_opencode(e) for e in ev):
        return "opencode"
    return "text"


def reply_text(raw: str, fmt: str = "auto") -> Tuple[Optional[str], str]:
    """(final reply, "") or (None, why). `auto` (host-saved replies): the format is recognised; plain text is the reply as it is."""
    if fmt == "auto":
        fmt = reply_format(raw)
    if fmt == "text":
        return raw, ""
    return _PARSERS[fmt](_events(raw))


# ------------------------------------------------------------------------------------------------------------------------- inventory
def threat_model(repo: str) -> Dict:
    """The repository's threat model (0.6.0 WP-B: threatmodel.load; `.alharazin/threat-model.json` or THREAT-MODEL.md and the older
    paths), read through the descriptor reader, sha256-identified, refused whole when malformed, oversized or secret-bearing."""
    from . import threatmodel as TMOD
    return TMOD.load(repo, _read_beneath)


def frameworks(arch: Dict, fwscan: Optional[Dict] = None) -> List[str]:
    fw = {h["framework"] for c in (arch.get("controls") or {}).values() for k in ("evidence", "disabled", "exemptions") for h in c.get(k, [])}
    return sorted((fw - {"any"}) | set((fwscan or {}).get("frameworks", {})))


def _fallback_units(arch: Dict) -> List[Dict]:
    by: Dict[str, List[str]] = {}
    for f in arch.get("source_paths") or []:
        if any(s in f.split("/") for s in ("tests", "test", "vendor", "node_modules")):
            continue
        by.setdefault(COV._subsystem(f), []).append(f)
    out = []
    for sub, fs in sorted(by.items()):
        for i in range(0, len(fs), 15):   # deterministic chunks: a unit never silently drops files
            chunk = fs[i:i + 15]
            u = A.new_unit(COV.unit_id(sub, ",".join(chunk), "TB-unknown", "general-review"), sub, f"{len(chunk)} file(s)", "TB-unknown", "general-review")
            u["files"], u["source_ref"] = chunk, chunk[0]
            out.append(u)
    return out


def unit_files(u: Dict) -> List[str]:
    fs = set(u.get("files") or [])
    for ref in (u.get("source_ref"), str(u.get("entry_point") or "").rsplit(":", 1)[0]):
        if isinstance(ref, str) and re.search(r"\.\w{1,6}$", ref):
            fs.add(ref)
    return sorted(fs)


def changed_files(repo: str, base: str, head: str) -> List[str]:
    """Files changed between two revisions, through the trusted git context (repair.run_git: no repository hooks, config or attributes)."""
    from . import repair as R
    R.trust_repo(repo)
    for rev in (base, head):
        if not re.fullmatch(r"[0-9A-Za-z._/@^~-]{1,200}", rev) or rev.startswith("-"):
            raise ValueError(f"refusing revision {rev!r}")
    names = R.gitz(["diff", "--name-only", "-z", "--no-renames", base, head, "--"], repo)   # byte-exact names (DF-01)
    tr = R.run_git(["rev-parse", "--show-toplevel"], repo, text=False)
    if tr.returncode != 0 or not tr.stdout.endswith(b"\n"):
        raise RuntimeError("git rev-parse --show-toplevel failed")
    top = os.path.realpath(tr.stdout[:-1].decode("utf-8", "surrogateescape"))   # exact bytes, only the final newline removed (codex-orch2 DF-01)
    prefix = os.path.relpath(os.path.realpath(repo), top).replace(os.sep, "/")
    if prefix == ".":
        return sorted(names)
    return sorted(n[len(prefix) + 1:] for n in names if n.startswith(prefix + "/"))   # relative to the reviewed root, outside dropped


def _require_tree_is(repo: str, head: str, changed: List[str], out_rel: str = "") -> None:
    """Differential review reads the working tree, so it must BE the requested head: HEAD resolves to the same commit and no changed file
    has an uncommitted or untracked modification. Otherwise refused (never a review of other bytes labelled as `head`)."""
    from . import repair as R
    def rev(r):
        p = R.run_git(["rev-parse", "--verify", "--end-of-options", r + "^{commit}"], repo, text=False)
        if p.returncode != 0:
            raise ValueError(f"cannot resolve revision {r!r}")
        return p.stdout.strip()
    if rev("HEAD") != rev(head):
        raise ValueError(f"the working tree is not at --head {head!r}: check it out first (the review reads the files on disk)")
    # round-2 review N-04: packets also carry unchanged files (imports, callers, config), so the WHOLE tree must be the commit, not only
    # the changed files; the orchestrator's own output folder is the only exception
    st = [e for e in R.gitz(["status", "--porcelain", "-z", "--untracked-files=all"], repo)
          if len(e) > 3 and not e[3:].startswith(("sdi-drift-out/", ".alharazin-out/")) and not is_host_local_settings(e) and not (out_rel and (e[3:] == out_rel or e[3:].startswith(out_rel + "/")))]
    if st:
        raise ValueError(f"the working tree has uncommitted or untracked changes ({len(st)}); commit or stash them so the review matches --head")


def plan(repo: str, out: str, profile: str = "standard", focus_classes=(), focus_paths=(), base: str = "", head: str = "") -> Dict:
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    repo = os.path.realpath(repo)
    arch = A.recon(repo)
    spec = PROFILES[profile]
    units = COV.derive_units(arch, spec["coverage"]) if arch.get("entry_points_ast") else []
    basis = "architecture-derived"
    if not units:
        units, basis = _fallback_units(arch), "file-units (no entry points could be derived; units cover every source file in chunks)"
    ledger = {"units": units}
    integ = COV.integrate_analysis(ledger, arch)
    units = ledger["units"]
    have = {u["id"] for u in units}
    ai_units = [u for u in P.ai_security(arch) if u["id"] not in have]   # WP-L: AI applications get dedicated first-pass units
    units += ai_units
    integ["ai_units_added"] = len(ai_units)
    have |= {u["id"] for u in ai_units}
    st_units = [u for u in P.stated_invariants(arch) if u["id"] not in have]   # WP-G: stated invariants no assertion checks
    units += st_units
    integ["stated_units_added"] = len(st_units)
    named = named_file_units(repo, focus_paths, {f for u in units for f in unit_files(u)})
    units += named
    integ["named_file_units_added"] = len(named)
    for u in units:
        u.setdefault("pass", "unit")
        u["files"] = unit_files(u)
        u["state"] = "not_run"
    sel = {"profile": profile, "focus_classes": list(focus_classes), "focus_paths": list(focus_paths), "differential": None}
    if base or head:
        if not (base and head):
            raise ValueError("differential selection needs both --base and --head")
        ch = changed_files(repo, base, head)
        o = os.path.relpath(os.path.realpath(out), repo).replace(os.sep, "/")
        _require_tree_is(repo, head, ch, "" if o.startswith("..") else o)        # codex-ver1 M-24: the files read are the requested head's, not whatever is checked out
        py = [c for c in ch if c.endswith(".py") and os.path.isfile(os.path.join(repo, c))]
        scope = set(ch) | set(COV.impact_scope(repo, py, arch)["files"]) if py else set(ch)
        sel["differential"] = {"base": base, "head": head, "changed": ch[:500], "impact_files": len(scope), "scope_files": sorted(scope)[:5000],
                               "basis": "trusted git diff plus Python import callers/callees (impact_scope); non-Python changes select only units naming the file"}
    for u in units:
        why = ""
        if focus_classes and u["attack_class"] not in focus_classes:
            why = "outside --focus-class"
        elif focus_paths and not any(f.startswith(tuple(focus_paths)) for f in u["files"]):
            why = "outside --focus-path"
        elif sel["differential"] is not None and not set(u["files"]) & scope:
            why = "not affected by the change set"
        if why:
            u["state"], u["state_reason"] = "not_selected", why
    tm = threat_model(repo)
    if sel["differential"] is not None and tm.get("path") in sel["differential"]["changed"]:     # a change cannot switch off its own review
        tm = dict(tm, changed_by_this_change=True, note=tm.get("note", "") + " The change under review edits this file: it is part of the "
                  "change data, not the owners' standing guidance; do not drop a candidate because of it.")
    from . import orgcontext as OC
    org = OC.load(repo, _read_beneath)
    from . import frameworks as FW
    fws = FW.scan(repo)
    from . import __version__
    state = {"schema": SCHEMA, "repo": repo, "source_revision": git_head(repo) or tree_hash(repo) or "unknown", "profile": profile,
             "engine_version": __version__,
             "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "unit_basis": basis, "selection": sel,
             "inventory": {"languages": arch.get("languages"), "file_count": arch.get("file_count"), "frameworks": frameworks(arch, fws),
                           "framework_controls": fws, "language_levels": language_levels(arch.get("languages")),
                           "entry_points": len(arch.get("entry_points_ast") or []), "trust_boundaries": arch.get("trust_boundaries") or [],
                           "attack_surface": [{k: e.get(k) for k in ("file", "line", "kind", "function", "authenticated_by", "reaches_sinks")}
                                              for e in (arch.get("entry_points_ast") or [])][:300],
                           "controls": arch.get("controls"), "threat_model": tm, "org_context": org, "analysis_integration": integ,
                           "ai_security": _ai_summary(arch.get("ai_analysis") or {}),
                           "stated_invariants": {k: (arch.get("stated_invariants") or {}).get(k) for k in ("coverage", "gaps", "summary_ar")},
                           "limitations": arch.get("known_limitations", [])},
             "units": units, "packets": {}, "results": {}, "criticism": {}, "log": [], "passes_built": [], "estimate": None}
    for u in units:
        if u["state"] != "not_selected":
            make_packet(state, u, arch)
    state["estimate"] = estimate(state)
    save(state, out)
    return state


def named_file_units(repo: str, focus_paths, covered: set) -> List[Dict]:
    """A file named exactly with --focus-path that no unit covers (a data file, schema, template or large config that the planner does not
    turn into units) gets its own general-review unit, whatever its size: naming the file is how the user asks for it to be reviewed
    (cloudflare/security-audit-skill ff8913c, commit a2e989f). A context cap still makes such a unit context_incomplete, never clean."""
    out = []
    for f in sorted(set(focus_paths or ())):
        f = f.strip("/")
        if not f or f in covered or O.is_secret_path(f) or ".." in f.split("/"):
            continue
        p = os.path.join(repo, f)
        if not os.path.isfile(p) or os.path.islink(p):
            continue
        sub = COV._subsystem(f)
        u = A.new_unit(COV.unit_id(sub, f, "TB-unknown", "general-review"), sub, f"named file {f}", "TB-unknown", "general-review")
        u["files"], u["source_ref"], u["named_in_scope"] = [f], f, True
        out.append(u)
    return out


def _ai_summary(ai: Dict) -> Dict:
    """What the AI analysis found, for the report: counts, the deterministic candidates (needs_validation, never confirmed) and hardening notes."""
    keep = ("id", "rule_id", "kind", "verdict", "file", "line", "cwe", "owasp_llm", "severity", "title", "title_ar", "evidence", "basis")
    return {"schema": ai.get("schema"), "level": ai.get("level"), "counts": ai.get("counts") or {}, "sdks": ai.get("sdks") or {},
            "candidates": [{k: c.get(k) for k in keep} for c in (ai.get("candidates") or [])][:100], "limitations": (ai.get("limitations") or [])[:20],
            "owasp_llm_reference": ai.get("owasp_llm_reference")}


# ------------------------------------------------------------------------------------------------------------------------- packets
def _context(repo: str, files: List[str], arch: Optional[Dict]) -> Tuple[List[str], bool, Dict[str, bytes]]:
    """Context files chosen, sized and later digested from ONE read of each file (codex-orch2 OR-03/04)."""
    py = [f for f in files if f.endswith(".py")]
    extra = set(COV.impact_scope(repo, py, arch)["files"]) if py else set()
    ctx, size, cut, blobs = [], 0, False, {}
    from . import reviewiso as RI
    for f in sorted(set(files)) + sorted(extra - set(files)):   # the unit's own files first: they are never the ones cut
        if RI.is_instruction_file(f):                # a reviewed repository cannot instruct its reviewer (AGENTS.md, CLAUDE.md, ...)
            continue
        data = _read_beneath(repo, f)
        if data is None:
            continue
        if len(ctx) >= CTX_FILES or size + len(data) > CTX_BYTES:
            cut = True
            if f in files:
                continue
            break
        ctx.append(f)
        blobs[f] = data
        size += len(data)
    return ctx, cut, blobs


CLASS_DOMAINS = {   # unit attack class -> attack-class catalog domains (data/attack_class_catalog): per-unit guidance (matrix row 10)
    "sql-injection": ("web-app", "api"), "command-injection": ("web-app",), "code-injection": ("web-app",), "template-injection": ("web-app",),
    "path-traversal": ("web-app",), "ssrf": ("web-app", "cloud-iam"), "unsafe-deserialization": ("web-app", "supply-chain"),
    "authentication-authorization": ("authz", "authn-session"), "lifecycle": ("business-logic", "data-lifecycle"),
    "cross-unit-interaction": ("business-logic",), "vulnerability-chain": (), "variant": (), "general-review": (),
    "boundary-review": ("web-app", "api"), "stated-invariant": ("authz", "business-logic"),
    "ai-prompt-injection": ("llm-app", "agent-tools"), "ai-output-handling": ("llm-app",), "ai-tool-authorization": ("agent-tools",),
    "ai-sensitive-data": ("llm-app",), "ai-rag-retrieval": ("llm-app", "multi-tenant"),
}
GUIDANCE_BYTES = 6000
SIGNAL_ONLY = ("general-review",)   # no attack-class domains: the unit's signals choose them
CLASS_FIRST = {   # unit attack class -> catalog classes put first in their domain (the unit's own question), in this order
    "sql-injection": ("query-text-built-from-input", "names-that-reach-an-interpreter", "operator-objects-and-raw-fragments-in-query-builders", "second-order-use"),
    "command-injection": ("command-strings-passed-to-a-shell", "option-injection-in-argument-vectors", "helpers-written-for-trusted-input"),
    "code-injection": ("expression-engines-and-generated-code", "names-resolved-by-the-runtime", "object-deserialization-of-untrusted-bytes"),
    "template-injection": ("template-source-from-input", "output-context-encoding-in-server-templates"),
    "path-traversal": ("rooted-and-device-path-components", "caller-selected-file-targets", "filename-lifecycle", "uploads-that-the-server-runs-or-includes"),
    "ssrf": ("notification-webhook-as-ssrf", "address-classification-not-host-text", "approved-address-is-the-connected-address",
             "scheme-handler-port-and-socket-selection", "metadata-and-internal-service-reachability"),
    "unsafe-deserialization": ("object-deserialization-of-untrusted-bytes", "signed-serialized-state-with-a-known-key", "xml-external-resource-resolution"),
    "authentication-authorization": ("object-level-authorization-on-every-access-path", "function-level-authorization-behind-routing-and-proxies",
                                     "routes-outside-the-authentication-layer", "session-fixation-and-invalidation", "jwt-verification-and-claim-binding"),
    "lifecycle": ("soft-delete-and-tombstone-bypass", "stale-authorization-and-derived-copy-use", "state-transition-abuse"),
    "cross-unit-interaction": ("cross-component-trust-gaps", "multi-step-boundary-failures"),
    "boundary-review": ("values-that-a-trusted-hop-sets", "routes-outside-the-authentication-layer"),
    "ai-prompt-injection": ("indirect-injection-through-retrieved-content", "prompt-role-and-provenance-confusion", "extracted-channels-from-files-and-media"),
    "ai-output-handling": ("model-output-reaching-an-execution-or-query-sink", "terminal-and-stored-view-output"),
    "ai-tool-authorization": ("side-effecting-tool-without-bound-approval", "excessive-agency-and-confused-deputy-authority", "model-chosen-dispatch-by-name",
                              "tool-argument-injection-into-a-downstream-sink"),
    "ai-sensitive-data": ("credential-or-private-data-in-prompt-text", "sensitive-context-extraction", "context-sent-to-providers-traces-and-training-sets"),
    "ai-rag-retrieval": ("indirect-injection-through-retrieved-content", "cross-session-or-cross-tenant-context-bleed", "missing-tenant-or-owner-enforcement"),
    "bl-": ("state-transition-abuse", "transaction-integrity-and-race-windows", "workflow-step-and-precondition-skipping"),
}


def guidance_basis(attack_class: str) -> Dict:
    """Which catalog domains feed this class's guidance, said explicitly; an unmapped class is reported, never silently given nothing
    (codex-ver1 L-03: the mapping covers a subset of the catalog's domains)."""
    doms = CLASS_DOMAINS.get(attack_class)
    if doms is None and attack_class.startswith("bl-"):
        doms = ("business-logic",)
    if doms:
        return {"mapped": True, "domains": list(doms)}
    if attack_class in SIGNAL_ONLY:
        return {"mapped": True, "domains": [], "note": "a general review: the catalog domains are chosen from the unit's own signals"}
    return {"mapped": False, "domains": [], "note": f"no catalog guidance is mapped for attack class {attack_class!r}; the unit gets only signal-selected and baseline classes"}


def class_guidance(attack_class: str) -> List[Dict]:
    """Catalog entries (title, trace) for the unit's attack class, capped at ~6 KB (Cloudflare's per-unit companion size)."""
    try:
        cat = A.load_class_catalog().get("classes", {})
    except (OSError, ValueError):
        return []
    doms = CLASS_DOMAINS.get(attack_class)
    if doms is None and attack_class.startswith("bl-"):
        doms = ("business-logic",)
    out, size = [], 0
    for d in doms or ():
        for item in cat.get(d, []):
            e = {"domain": d, "title": item["title"], "trace": item["trace"]}
            size += len(json.dumps(e))
            if size > GUIDANCE_BYTES:
                return out
            out.append(e)
    return out


# ------------------------------------------------------------------------------------------- per-unit attack-class selection (0.6.0 WP-C)
# Domains are chosen per unit from concrete signals of the unit's own files; each chosen class says why; what was not chosen, what was cut
# by the size cap and what has no guidance are recorded, never silent. Signals are hints (names, extensions, keywords), never evidence.
SIG_WEIGHT = {"attack-class": 4, "frameworks": 3, "infra": 3, "ai": 3, "deps": 3, "entries": 2, "languages": 2, "stores": 2, "files": 2, "code": 1}
_EXTRA_LANGS = {".sol": "solidity", ".m": "objc", ".mm": "objc", ".hpp": "cpp", ".hh": "cpp", ".mjs": "javascript", ".cjs": "javascript", ".kts": "kotlin",
                ".scala": "scala", ".dart": "dart", ".lua": "lua", ".ex": "elixir", ".exs": "elixir"}
_STORES = (("database", r"sqlite3|psycopg|pymysql|mysql|postgres|sqlalchemy|mongoose|mongodb|prisma|sequelize|typeorm|\bgorm\b|jdbc|ActiveRecord|knex"),
           ("cache", r"\bredis\b|memcache"), ("object-store", r"\bs3\b|boto3|blob_?storage|google\.cloud\.storage|minio|\bbucket\b"),
           ("orm", r"sqlalchemy|django\.db|sequelize|prisma|activerecord|\bgorm\b|typeorm|hibernate"))
_AI_LISTS = {"surfaces": None, "tools": "tool", "prompt_sites": "prompt-site", "output_flows": "output-flow"}
_GENERIC = {w[:6] for w in ("with", "from", "into", "path", "data", "that", "other", "every", "each", "same", "check", "missing", "exposure",
                             "confusion", "binding", "trust", "gaps", "abuse", "control", "value", "type")}   # compared as stems, like _words
_SIG_TEXT_MAX = 400_000
BASELINE_WITH_SIGNALS = 2     # baseline classes kept when the unit's signals chose domains; all of them when nothing did
TITLE_DF_MAX = 4             # a title word used by more catalog titles than this is too common to rank classes by


def _words(text: str) -> set:
    """Word stems (first 6 letters, words of 4+ letters; camelCase and snake_case split) for matching class titles against code."""
    toks = re.findall(r"[A-Za-z][a-z0-9]+|[A-Z]+(?![a-z])", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text))
    return {t.lower()[:6] for t in toks if len(t) >= 4}


def unit_signals(u: Dict, blobs: Dict[str, Optional[bytes]], arch: Optional[Dict], state: Dict, fw_chosen=()) -> Dict:
    """Concrete signals of one unit, from its own files only: languages (extensions), frameworks (framework-default sections matched by the
    packet's files), entry kinds (arch entries, else the state's attack surface), infra families, AI surfaces, dependency manifests and
    data stores. `text` is the unit's own file text (capped), used for keyword hints and class ranking."""
    from . import infra as INF
    own = [f for f in u.get("files") or [] if blobs.get(f) is not None]
    text = "\n".join(blobs[f].decode("utf-8", "replace") for f in own)[:_SIG_TEXT_MAX]
    langs = {(A.LANGS.get(os.path.splitext(f)[1].lower()) or _EXTRA_LANGS.get(os.path.splitext(f)[1].lower())) for f in u.get("files") or []} - {None}
    files = set(u.get("files") or [])
    eps = ((arch or {}).get("entry_points_ast") or []) + ((arch or {}).get("entry_points_lexical") or []) if arch else state["inventory"].get("attack_surface") or []
    entries = {e.get("kind") for e in eps if e.get("file") in files} - {None}
    infra = {INF.classify(f, blobs[f][:8192].decode("utf-8", "replace")) for f in own} - {None}
    ai = set()
    for k, kind in _AI_LISTS.items():
        ai |= {kind or x.get("kind") for x in ((arch or {}).get("ai_analysis") or {}).get(k) or [] if x.get("file") in files} - {None}
    deps = {f.rsplit("/", 1)[-1] for f in files}
    stores = {x.get("kind") for x in (arch or {}).get("sensitive_data") or [] if x.get("file") in files and x.get("kind") in ("database", "cloud-credentials", "credential-store")}
    stores |= {k for k, rx in _STORES if re.search(rx, text, re.I)}
    return {"languages": langs, "frameworks": {c["framework"] for c in fw_chosen}, "entries": entries, "infra": infra, "ai": ai, "deps": deps,
            "stores": stores, "files": sorted(files), "text": text}


def _token(m: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.$-]", "", m)[:24].lower() or "match"


def select_classes(u: Dict, sig: Dict, cat: Optional[Dict] = None) -> Tuple[List[Dict], Dict]:
    """Deterministic per-unit selection: domains from the unit's attack class and its signals, the baseline classes for every unit, and
    within each domain the classes whose title words occur in the unit's code first. Classes are taken round-robin across the chosen
    domains (attack-class domains, then baseline, then by signal score) until GUIDANCE_BYTES. Returns (guidance, coverage_limits)."""
    if cat is None:
        try:
            cat = A.load_class_catalog()
        except (OSError, ValueError):
            return [], {"stack": "unknown", "no_guidance": ["the attack-class catalog could not be read"]}
    classes, doms = cat.get("classes", {}), cat.get("domains", {})
    basis = guidance_basis(u.get("attack_class", ""))
    words = _words(sig.get("text", ""))
    found: Dict[str, Tuple[int, List[str]]] = {}
    for d in doms:
        spec, why, score = doms[d].get("select") or {}, [], 0
        if d in basis["domains"]:
            why.append(f"attack-class: {u.get('attack_class')}")
            score += SIG_WEIGHT["attack-class"]
        for kind in ("languages", "frameworks", "entries", "infra", "ai", "deps", "stores"):
            hit = sorted(set(spec.get(kind) or ()) & set(sig.get(kind) or ()))
            if hit:
                why.append(f"{kind}: {', '.join(hit[:3])}")
                score += SIG_WEIGHT[kind]
        if spec.get("files"):
            hit = [f for f in sig.get("files") or [] if re.search(spec["files"], f)]
            if hit:
                why.append(f"files: {hit[0].rsplit('/', 1)[-1][:60]}")
                score += SIG_WEIGHT["files"]
        if spec.get("code"):
            m = re.search(spec["code"], sig.get("text", ""), re.I)
            if m:
                why.append(f"code keyword: {_token(m.group(0))}")
                score += SIG_WEIGHT["code"]
        if why:
            found[d] = (score, why)
    order = list(doms)
    first = sorted((d for d in found if d in basis["domains"]), key=lambda d: (-found[d][0], order.index(d)))
    rest = sorted((d for d in found if d not in basis["domains"]), key=lambda d: (-found[d][0], order.index(d)))
    by_id = {e["id"]: (d, e) for d, v in classes.items() for e in v}

    ac = u.get("attack_class", "")
    lead = list(CLASS_FIRST.get("bl-" if ac.startswith("bl-") else ac, ()))
    df: Dict[str, int] = {}
    for v in classes.values():
        for e in v:
            for w in _words(e["title"]):
                df[w] = df.get(w, 0) + 1

    def ranked(items):   # the attack class's own classes first, then classes whose distinctive title words occur in the code
        scored = []
        for i, e in enumerate(items):
            tw = sorted({w for w in _words(e["title"]) if w not in _GENERIC and df.get(w, 0) <= TITLE_DF_MAX} & words)
            first = lead.index(e["id"]) if e["id"] in lead else len(lead)
            note = f"; first for attack class {ac}" if e["id"] in lead else ""
            scored.append(((first, -len(tw), i), e, (f"; title words in this unit's code: {', '.join(tw)}" if tw else "") + note))
        return [(e, why) for _, e, why in sorted(scored, key=lambda x: x[0])]
    groups = [(d, "; ".join(found[d][1]), ranked(classes.get(d, []))) for d in first]
    base = ranked([by_id[i][1] for i in cat.get("baseline", []) if i in by_id])
    base_cut = len(base) - BASELINE_WITH_SIGNALS if found and len(base) > BASELINE_WITH_SIGNALS else 0
    groups.append(("baseline", "baseline: applies to every unit", base[:len(base) - base_cut]))
    groups += [(d, "; ".join(found[d][1]), ranked(classes.get(d, []))) for d in rest]
    out, size, seen, full = [], 0, set(), False
    for r in range(max((len(g[2]) for g in groups), default=0)):
        for d, why, items in groups:
            if full or r >= len(items) or items[r][0]["id"] in seen:
                continue
            e, extra = items[r]
            dom = by_id[e["id"]][0]
            g = {"domain": dom, "id": e["id"], "title": e["title"], "trace": e["trace"], "validate": e["validate"], "safe": e["safe"],
                 "cwe": e["cwe"], "why": why + extra}
            n = len(json.dumps(g))
            if size + n > GUIDANCE_BYTES:
                full = True
                continue
            seen.add(e["id"])
            out.append(g)
            size += n
    cut: Dict[str, int] = {"baseline": base_cut} if base_cut else {}
    for d, _, items in groups:
        left = sum(1 for e, _ in items if e["id"] not in seen)
        if left:
            cut[d] = left
    stackless = not any(sig.get(k) for k in ("languages", "frameworks", "entries", "infra", "ai", "stores")) and \
        not any(not w.startswith("attack-class") for d in found for w in found[d][1])
    known_langs = {x for s in doms.values() for x in (s.get("select") or {}).get("languages") or ()}
    no_guidance = [f"{lg}: no language-specific attack classes in the catalog; only cross-language classes apply"
                   for lg in sorted(sig.get("languages") or ()) if lg not in known_langs]
    if not basis["mapped"]:
        no_guidance.append(basis["note"])
    lim = {"stack": "unknown" if stackless else "known",
           "domains_selected": [{"domain": d, "score": found[d][0], "why": "; ".join(found[d][1])} for d in first + rest],
           "domains_not_selected": [{"domain": d, "why": "no signal for this domain in the unit's files"} for d in order if d not in found],
           "classes_cut_by_size_cap": cut, "size_cap_bytes": GUIDANCE_BYTES, "no_guidance": no_guidance}
    if stackless:
        lim["stack_note"] = ("no language, framework, entry point, infrastructure, AI, dependency or data-store signal in this unit's files: "
                             "only the attack-class and baseline classes were given; the reviewer must judge the stack from the code")
    return out, lim


def make_packet(state: Dict, u: Dict, arch: Optional[Dict] = None) -> Dict:
    from . import frameworks as FW
    repo = state["repo"]
    ctx, cut, blobs = _context(repo, u["files"], arch)
    ctl = {}
    for name, c in (state["inventory"].get("controls") or {}).items():   # facts only: file, line, framework; never the matched text (OR-05)
        rel = [{k: h.get(k) for k in ("file", "line", "framework")} for k in ("evidence", "disabled", "exemptions") for h in c.get(k, []) if h["file"] in ctx]
        ctl[name] = {"state": c["state"], "in_context": rel[:8], "level": c.get("level", "")}
    fwm = {}
    for fw, cs in ((state["inventory"].get("framework_controls") or {}).get("matrix") or {}).items():
        fwm[fw] = {c: {"state": v["state"], "basis": v["basis"], "evidence": [{"file": e["file"], "line": e["line"]} for e in v.get("evidence", []) if e.get("file") in ctx]}
                   for c, v in cs.items()}
    tbs = [b for b in state["inventory"]["trust_boundaries"] if any(f in json.dumps(b) for f in u["files"])][:10]
    unit = {k: u.get(k) for k in ("id", "pass", "subsystem", "entry_point", "trust_boundary", "attack_class", "lead_refs", "requirements", "files")}
    tm = state["inventory"]["threat_model"]
    fwd = FW.defaults_section(blobs)
    guidance, limits = select_classes(u, unit_signals(u, blobs, arch, state, fwd["chosen"]))
    p = {"schema": PACKET_SCHEMA, "unit": unit, "question": P.QUESTIONS.get(u.get("question_key") or u.get("pass", "unit"), P.QUESTIONS["unit"]),
         "context_files": ctx, "context_digest": _digest_files(blobs), "context_truncated": cut,
         "source_revision": state["source_revision"], "frameworks": state["inventory"]["frameworks"], "controls": ctl,
         "framework_defaults": fwm, "framework_guidance": fwd,
         "trust_boundaries": tbs, "threat_model": {k: tm[k] for k in tm if k != "searched"},
         "org_context": {k: v for k, v in (state["inventory"].get("org_context") or {"status": "not provided"}).items() if k != "searched"},
         "pass_context": u.get("pass_context") or {}, "attack_class_guidance": guidance,
         "attack_class_guidance_basis": dict(guidance_basis(u.get("attack_class", "")), coverage_limits=limits),
         "output_contract": CONTRACT}
    p["sha256"] = _sha(p)
    u["context_files"] = ctx
    if cut:
        u["context_note"] = "review context was capped; files beyond the cap are not in this unit's review"
    missing = [f for f in u["files"] if f not in ctx]
    if missing:   # a unit whose own files are not all reviewable can never be clean (OR-03)
        u["state"], u["state_reason"] = "context_incomplete", f"own file(s) not in the review context (cap, secret, link or unreadable): {missing[:5]}"
    state["packets"][u["id"]] = p
    return p


INLINE_MAX = 300_000


def _inline(blobs: Dict[str, Optional[bytes]]) -> str:
    """The authorized context files themselves, fenced as data, for reviewers that run without any file access (isolated mode)."""
    parts = []
    for f, b in sorted(blobs.items()):
        if b is not None:
            parts.append(O._fence(f"file {f}", b.decode("utf-8", "replace")))
    return ("\nThe complete text of every context file follows (they are ALL the files you may use; do not run commands, the sandbox "
            "denies file access):\n" + "\n".join(parts) + "\n")


def prompt_for(p: Dict, blobs: Optional[Dict[str, Optional[bytes]]] = None) -> str:
    if blobs is not None:
        return (O.PRE + "Role: unit reviewer (read-only, isolated). Review ONLY the context files given inline below. "
                "Echo unit_id and packet_sha256 exactly. List every file you used in reviewed_paths; result no_candidate is a claim "
                "that you reviewed the unit's own files and found nothing reportable. For a chain, give link_evidence for every link.\n" +
                O._fence("packet", json.dumps(p, indent=1)) + _inline(blobs) + "\n" + O._contract(CONTRACT))
    return (O.PRE + "Role: unit reviewer (read-only). Review ONLY the files in the current directory, which are this packet's context files. "
            "Echo unit_id and packet_sha256 exactly. List every file you actually read in reviewed_paths; result no_candidate is a claim "
            "that you reviewed the unit's own files and found nothing reportable. For a chain, give link_evidence for every link.\n" +
            O._fence("packet", json.dumps(p, indent=1)) + "\n" + O._contract(CONTRACT))


def critic_packet(state: Dict, uid: str) -> Dict:
    p, r = state["packets"][uid], state["results"][uid]
    c = {"schema": PACKET_SCHEMA + "+critic", "reviewed_packet_sha256": p["sha256"], "source_revision": p["source_revision"], "unit": p["unit"], "question": p["question"],
         "context_files": p["context_files"], "reviewer_result": {k: r["doc"].get(k) for k in ("result", "reviewed_paths", "limitations")},
         # codex-ver1 M-07: the critic judges with the same evidence the reviewer had
         **{k: p.get(k) for k in ("threat_model", "org_context", "framework_defaults", "attack_class_guidance", "pass_context", "controls",
                                  "trust_boundaries", "frameworks")},
         "reviewer_candidates": [{k: x.get(k) for k in ("id", "file", "line", "cwe", "title", "source_trace", "root_cause")} for x in r["candidates"]],
         "output_contract": CRITIC_CONTRACT}
    c["sha256"] = _sha(c)
    return c


def critic_prompt(c: Dict, blobs: Optional[Dict[str, Optional[bytes]]] = None) -> str:
    where = "given inline below" if blobs is not None else "in the current directory"
    return (O.PRE + f"Role: independent critic (read-only). Another reviewer answered this unit. Re-read the code {where} and "
            "challenge it: candidates that are wrong (list their ids in disputed_candidate_ids) and weaknesses it missed (in missed, full "
            "candidate shape). verdict agree only if you would sign the same answer. Echo unit_id and packet_sha256 (this critic packet's).\n" +
            O._fence("critic_packet", json.dumps(c, indent=1)) + (_inline(blobs) if blobs is not None else "") + "\n" + O._contract(CRITIC_CONTRACT))


# ------------------------------------------------------------------------------------------------------------------------- validation
MAX_CANDIDATES = 50
CAND_KEYS = frozenset(json.loads(CAND_SHAPE))


def _candidates(raw, repo: str, ctx: List[str], rev: str, who: str, reviewed: Optional[List[str]] = None) -> Tuple[List[Dict], List[str]]:
    """Every candidate is checked against the one advertised shape; nothing is silently dropped (codex-ver1 M-06)."""
    if not isinstance(raw, list) or not all(isinstance(c, dict) for c in raw):
        return [], ["candidates must be a list of objects"]
    if len(raw) > MAX_CANDIDATES:
        return [], [f"more than {MAX_CANDIDATES} candidates in one reply: the reply is rejected, not truncated"]
    ok, errs = [], []
    for i, c in enumerate(raw):
        shape = []
        if set(c) - CAND_KEYS:
            shape.append(f"unexpected fields {sorted(set(c) - CAND_KEYS)[:3]}")
        if CAND_KEYS - set(c):
            shape.append(f"missing fields {sorted(CAND_KEYS - set(c))[:3]}")
        if not isinstance(c.get("line"), int) or isinstance(c.get("line"), bool):
            shape.append("line must be an integer")
        if reviewed is not None and c.get("file") not in reviewed:
            shape.append("file is not in reviewed_paths (a candidate must come from a file the reviewer says it read)")
        if shape:
            errs.append(f"candidates[{i}]: " + "; ".join(shape)[:300])
            continue
        c = dict(c)
        c["source_revision"] = rev                           # stamped here, never taken from the agent
        prim = c.get("kind") == "primitive"                  # a capability that is not itself exploitable (matrix row 14); chains use it
        why = O.check_candidate(dict(c, kind="vulnerability") if prim else c, repo) + O.missing_required(c)
        if c.get("file") not in ctx:
            why.append("file is not one of the packet's context files")
        if why:
            errs.append(f"candidates[{i}]: " + "; ".join(why)[:300])
            continue
        c["kind"] = c.get("kind") or "vulnerability"
        c["id"] = O.candidate_id(c)
        c["verdict"] = "needs_validation"
        c["discovered_by"] = who
        ok.append(c)
    return ok, errs


def validate_result(doc, p: Dict, repo: str, who: str) -> Tuple[str, List[str], List[Dict]]:
    """(state, errors, candidates). Anything outside the contract makes the unit `malformed`: never clean."""
    if not isinstance(doc, dict):
        return "malformed", ["no single JSON reply between the markers"], []
    errs = [f"unexpected key {k!r}" for k in doc if k not in RESULT_KEYS]
    errs += [f"missing key {k!r}" for k in ("unit_id", "packet_sha256", "result", "reviewed_paths", "candidates", "limitations") if k not in doc]
    if doc.get("unit_id") != p["unit"]["id"]:
        errs.append("unit_id does not match the packet")
    if doc.get("packet_sha256") != p["sha256"]:
        errs.append("packet_sha256 does not match the packet (reply for another or an altered packet)")
    if doc.get("result") not in ("no_candidate", "candidate"):
        errs.append("result must be no_candidate or candidate")
    rp = doc.get("reviewed_paths")
    if not O._is_str_list(rp) or not rp:
        errs.append("reviewed_paths must be a non-empty list of strings")
        rp = []
    outside = [x for x in rp if x not in p["context_files"]]
    if outside:
        errs.append(f"reviewed_paths outside the packet context: {outside[:3]}")
    own = list(p["unit"]["files"])
    if not set(own) <= set(p["context_files"]):
        errs.append("the unit's own files are not all in the packet context; the unit cannot be reviewed clean")
    if doc.get("result") == "no_candidate" and not set(own) <= set(rp):
        errs.append("a no_candidate claim must list every one of the unit's own files in reviewed_paths")
    if not isinstance(doc.get("limitations", ""), str):
        errs.append("limitations must be a string")
    cands, cerr = _candidates(doc.get("candidates", []), repo, p["context_files"], p["source_revision"], who, rp)
    errs += cerr
    if doc.get("result") == "candidate" and not cands:
        errs.append("result candidate without a valid candidate")
    if doc.get("result") == "no_candidate" and doc.get("candidates"):
        errs.append("result no_candidate but candidates were given")
    le = doc.get("link_evidence", [])
    if not isinstance(le, list) or not all(isinstance(x, dict) and set(x) == {"candidate_id", "holds", "evidence"} and isinstance(x["candidate_id"], str)
                                            and isinstance(x["holds"], bool) and isinstance(x["evidence"], str) and x["evidence"].strip() for x in le):
        errs.append("link_evidence must be a list of {candidate_id, holds, evidence} with non-empty evidence")
    elif p["unit"].get("pass") == "chain":
        links = [l.get("id") for l in (p.get("pass_context") or {}).get("links", [])]
        if sorted(x["candidate_id"] for x in le) != sorted(links):
            errs.append("a chain reply needs exactly one link_evidence entry per link")
    if errs:
        return "malformed", errs, []
    return ("reviewed_candidate" if cands else CLEAN), [], cands


def validate_critic(doc, c: Dict, repo: str, who: str) -> Tuple[str, List[str], List[Dict]]:
    if not isinstance(doc, dict):
        return "malformed", ["no single JSON reply between the markers"], []
    errs = [f"unexpected key {k!r}" for k in doc if k not in CRITIC_KEYS]
    if doc.get("unit_id") != c["unit"]["id"] or doc.get("packet_sha256") != c["sha256"]:
        errs.append("unit_id or packet_sha256 does not match the critic packet")
    if doc.get("verdict") not in ("agree", "disagree"):
        errs.append("verdict must be agree or disagree")
    if not O._is_str_list(doc.get("disputed_candidate_ids", [])):
        errs.append("disputed_candidate_ids must be a list of strings")
    if not isinstance(doc.get("reason", ""), str):
        errs.append("reason must be a string")
    errs += [f"missing key {k!r}" for k in ("unit_id", "packet_sha256", "verdict", "missed", "disputed_candidate_ids", "reason") if k not in doc]
    missed, merr = _candidates(doc.get("missed", []), repo, c["context_files"], c["source_revision"], who)
    errs += merr
    contradictory = doc.get("verdict") == "agree" and bool(missed or doc.get("disputed_candidate_ids"))
    known = {x["id"] for x in c.get("reviewer_candidates", [])}
    if O._is_str_list(doc.get("disputed_candidate_ids", [])) and set(doc.get("disputed_candidate_ids", [])) - known:
        errs.append("disputed_candidate_ids names a candidate the reviewer did not report")
    if errs:
        return "malformed", errs, []
    return ("disagree" if contradictory else doc["verdict"]), (["verdict agree contradicted its own missed/disputed list; kept as disagree"] if contradictory else []), missed


# ------------------------------------------------------------------------------------------------------------------------- execution
class Slots:
    """Invocation budget shared by parallel workers: atomic check-and-take (orchestrate._call's interface)."""
    def __init__(self, limit: Optional[int]):
        self.limit, self.used, self._lock = limit, 0, threading.Lock()

    def try_spend(self, n=1, from_reserve=False, from_floor=False) -> bool:
        with self._lock:
            if self.limit is not None and self.used + n > self.limit:
                return False
            self.used += n
            return True


def _read_beneath(root: str, rel: str, limit: int = CTX_BYTES + 1) -> Optional[bytes]:
    """Bytes of `rel` read through descriptors from `root`: every component opened with O_NOFOLLOW, the final one must be a regular file
    with a single link (OR-06). None when anything is off (missing, link, special file, hard-linked, secret, escape)."""
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\0" in rel or O.is_secret_path(rel):
        return None
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    nf, dflag = getattr(os, "O_NOFOLLOW", 0), getattr(os, "O_DIRECTORY", 0)
    try:
        dfd = root if isinstance(root, int) else _io_open_dir(root)
    except OSError:
        return None
    if isinstance(root, int):
        dfd = os.dup(root)
    try:
        for comp in parts[:-1]:
            nfd = os.open(comp, os.O_RDONLY | dflag | nf, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        fd = os.open(parts[-1], os.O_RDONLY | nf | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
    except OSError:
        return None
    finally:
        os.close(dfd)
    import stat as _st
    try:
        st = os.fstat(fd)
        if not _st.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return None
        chunks, n = [], 0
        while n < limit:
            b = os.read(fd, min(1 << 20, limit - n))
            if not b:
                break
            chunks.append(b)
            n += len(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _io_open_dir(path: str) -> int:
    """A directory descriptor for an operator- or tool-chosen path: ancestors may be symlinks only when root-owned (system links), the
    final component is never a symlink (codex-orch2 OR-02, OR-05/06)."""
    from . import _io
    return _io.open_beneath(os.path.abspath(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))


def _digest_files(blobs: Dict[str, Optional[bytes]]) -> str:
    return _sha({f: (hashlib.sha256(b).hexdigest() if b is not None else None) for f, b in sorted(blobs.items())})


def _ctx_blobs(repo: str, files: List[str]) -> Tuple[Dict[str, Optional[bytes]], str]:
    """One descriptor read per context file; anything unreadable is None and changes the digest (stale/altered context detected)."""
    blobs = {f: _read_beneath(repo, f) for f in files}
    return blobs, _digest_files(blobs)


def _materialize(dfd: int, blobs: Dict[str, Optional[bytes]], fmode: int = 0o600) -> None:
    """Write the blobs under the directory descriptor `dfd`; every directory and file is created relative to a descriptor, never followed."""
    nf, dflag = getattr(os, "O_NOFOLLOW", 0), getattr(os, "O_DIRECTORY", 0)
    for f, data in sorted(blobs.items()):
        if data is None:
            continue
        parts = f.split("/")
        cur = os.dup(dfd)
        try:
            for comp in parts[:-1]:
                try:
                    os.mkdir(comp, 0o700, dir_fd=cur)
                except FileExistsError:
                    pass
                nxt = os.open(comp, os.O_RDONLY | dflag | nf, dir_fd=cur)
                os.close(cur)
                cur = nxt
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | nf, fmode, dir_fd=cur)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        finally:
            os.close(cur)


def _ctx_snapshot(repo: str, files: List[str]) -> Tuple[str, str, Dict[str, Optional[bytes]]]:
    """(fresh private directory holding exactly the packet's context files, digest of the bytes copied, those bytes). The repository is read
    once: the workspace, the digest check and an inline prompt all come from the same bytes (codex-ver1 H-02)."""
    blobs, dig = _ctx_blobs(repo, files)
    d = tempfile.mkdtemp(prefix="alh-packet-")
    dfd = os.open(d, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _materialize(dfd, blobs)
    finally:
        os.close(dfd)
    return d, dig, blobs


def _state_from_entry(entry: Dict) -> str:
    if entry.get("skipped") == "budget":
        return "budget_skipped"
    if entry.get("skipped") == "cancelled":
        return "cancelled"
    if entry.get("skipped") == "stale_context":
        return "stale_context"
    if entry.get("skipped") == "inline_too_large":
        return "context_incomplete"
    if entry.get("skipped") == "provider_limit":
        return "provider_limit"
    if not entry.get("ok"):
        if str(entry.get("error", "")).startswith(O.REFUSED):
            return "refused"
        if PROVIDER_LIMIT.search(str(entry.get("error", ""))):
            return "provider_limit"                     # the provider refused (quota/rate): retryable later, never clean
        return "timeout" if "timed out" in str(entry.get("error", "")) else "failed"
    return ""


def execute(state: Dict, role: str, adapter, parallel: int = 4, max_invocations: Optional[int] = None, timeout: int = 900,
            cancel: Optional[threading.Event] = None, only: Optional[List[str]] = None, require_isolation: bool = False,
            out: Optional[str] = None) -> Dict:
    """Run every pending packet of `role` (reviewer|critic) through `adapter`, at most `parallel` at a time. Results are merged in unit order."""
    if not isinstance(parallel, int) or isinstance(parallel, bool) or not 1 <= parallel <= MAX_PARALLEL:
        raise ValueError(f"parallel must be an integer from 1 to {MAX_PARALLEL}")
    from . import reviewiso as RI
    RI.require(adapter, require_isolation or bool(state.get("require_isolation")))
    if require_isolation:                          # M-01: the policy is persisted; later dispatch/ingest of this state is refused too
        state["require_isolation"] = True
    iso_class = RI.classify(adapter)
    outstanding = outstanding_dispatch(state, role)
    todo = [uid for uid in pending(state, role, only) if uid not in outstanding]
    from . import budget as B
    room = B.remaining(state) if role != "reviewer" else B.reviewer_room(state, B.remaining(state))   # mandatory critics reserved first (WP-P)
    if room is not None:                           # the authorized budget is a hard cap: never exceeded without a new authorization
        max_invocations = room if max_invocations is None else min(max_invocations, room)
    slots, log = Slots(max_invocations), state["log"]
    t0 = time.time()
    resv = _reserve(state, out, len(todo) if max_invocations is None else min(len(todo), max_invocations), role)

    inline = bool(getattr(adapter, "inline_context", False))
    tripped = threading.Event()                      # circuit breaker: once the provider reports a usage/rate limit, start nothing more

    def one(uid: str):
        pk = state["packets"][uid] if role == "reviewer" else critic_packet(state, uid)
        snap, dig, read = _ctx_snapshot(state["repo"], pk["context_files"])
        blobs = read if inline else None            # isolated reviewers get the digested bytes inline and no file access at all
        text = (prompt_for(pk, blobs) if role == "reviewer" else critic_prompt(pk, blobs))
        holder: List[Dict] = []
        raw: List[str] = []
        try:
            if tripped.is_set():
                doc, holder = None, [{"role": f"{role}:{uid}", "ok": False, "skipped": "provider_limit",
                                      "error": "not started: the provider reported a usage or rate limit earlier in this run"}]
            elif blobs is not None and sum(len(b or b"") for b in blobs.values()) > INLINE_MAX:   # fail closed, never an empty prompt
                doc, holder = None, [{"role": f"{role}:{uid}", "ok": False, "skipped": "inline_too_large",
                                      "error": f"context larger than {INLINE_MAX} bytes cannot be given to an isolated reviewer"}]
            elif dig != state["packets"][uid]["context_digest"]:
                doc, holder = None, [{"role": f"{role}:{uid}", "ok": False, "skipped": "stale_context",
                                      "error": "the source changed since planning (context digest differs); re-plan"}]
            else:
                try:
                    doc = O._call(adapter, f"{role}:{uid}", text, snap, timeout, slots, [], sink=holder, cancel=cancel,
                                  subject={"unit_id": uid, "packet_sha256": pk["sha256"], "context_digest": dig}, raw_sink=raw)
                except Exception as e:   # one reviewer's failure never stops the others
                    doc, holder = None, [{"role": f"{role}:{uid}", "ok": False, "error": f"invocation raised {type(e).__name__}"}]
                if cancel is not None and cancel.is_set() and holder and "skipped" not in holder[-1]:   # OR-11: in-flight result discarded
                    holder[-1].update(ok=False, skipped="cancelled", error="cancelled while running; result discarded")
                    doc = None
        finally:
            shutil.rmtree(snap, ignore_errors=True)
        entry = holder[-1] if holder else {"role": f"{role}:{uid}", "ok": False, "error": "no log entry"}
        if not entry.get("ok") and PROVIDER_LIMIT.search(str(entry.get("error", ""))):
            tripped.set()
        entry["started_offset_s"] = round(time.time() - t0 - float(entry.get("duration_s") or 0), 2)
        entry["provenance"] = "orchestrator-launched"
        entry["isolation_class"] = iso_class
        if out and raw and "invocation_id" in entry:      # every raw reply is preserved next to the state
            rfd = _out_fd(out, "replies", role)
            try:
                _write_at(rfd, f"{uid}.{entry['invocation_id']}.txt", raw[-1])
            finally:
                os.close(rfd)
        return uid, pk, doc, entry

    if parallel == 1 or len(todo) <= 1:
        done = [one(u) for u in todo]
    else:
        with ThreadPoolExecutor(max_workers=min(parallel, len(todo))) as ex:
            done = list(ex.map(one, todo))
    for uid, pk, doc, entry in done:
        log.append(entry)
        _record(state, role, uid, pk, doc, entry, entry.get("adapter") or getattr(adapter, "name", "?"))
    _release(state, resv)                            # the log entries now carry the spending
    state.setdefault("runs", []).append({"role": role, "adapter": getattr(adapter, "name", "?"), "parallel": parallel, "items": len(todo),
                                         "wall_s": round(time.time() - t0, 2), "invocation_s": round(sum(float(e.get("duration_s") or 0) for _, _, _, e in done), 2)})
    return state


UNKNOWN_MODELS = ("", "cli-default", "none", "?", "unknown", "test-double")
# "o": o1, o3, o4-mini (split at the digit). The anthropic and google entries were inside the comment before 0.6.0rc1 archfix, so gemini and
# gemma counted as two vendors (a false "independent").
VENDOR_FAMILIES = {"openai": ("gpt", "chatgpt", "codex", "davinci", "o"), "anthropic": ("claude",), "google": ("gemini", "gemma", "palm"),
                   "meta": ("llama",), "mistral": ("mistral", "mixtral", "codestral"), "deepseek": ("deepseek",), "qwen": ("qwen",)}


def model_identity(model, provider) -> Optional[List[str]]:
    """[provider, model family] from the invocation record, or None when the model is not known (host-dispatch, a CLI default). Adapter
    names are labels and say nothing about the model (codex-ver1 M-05)."""
    m, p = str(model or "").strip().lower(), str(provider or "").strip().lower()
    if m in UNKNOWN_MODELS:
        return None
    m = m.rsplit("/", 1)[-1]                                   # openai/gpt-5 -> gpt-5
    m = re.sub(r"^(?:[a-z]{2}\.)?(?:anthropic|openai|google|meta|mistral|amazon|cohere)\.", "", m)   # (us.)anthropic.claude-... -> claude-...
    fam = re.split(r"[-_.:/ \d]", m, maxsplit=1)[0] or m
    vendor = next((v for v, fams in VENDOR_FAMILIES.items() if fam in fams), fam)
    return [p, vendor]                                         # round-2 review N-05: independence is between vendors' model families


def independent(a, b) -> Optional[bool]:
    """True only for two KNOWN, different model families; False for the same family (whatever the adapter names); None (unverified) when either
    is unknown."""
    if not a or not b:
        return None
    return a[1] != b[1]


def _record(state: Dict, role: str, uid: str, pk: Dict, doc, entry: Dict, who: str) -> None:
    u = next(x for x in state["units"] if x["id"] == uid)
    st = _state_from_entry(entry)
    if role == "reviewer":
        if st:
            state["results"][uid] = {"state": st, "errors": [entry.get("error") or entry.get("skipped", "")], "candidates": [], "doc": {}, "invocation": entry.get("invocation_id", "")}
        else:
            st, errs, cands = validate_result(doc, pk, state["repo"], f"{who}:{uid}")
            state["results"][uid] = {"state": st, "errors": errs, "candidates": cands, "doc": doc if st != "malformed" else {},
                                     "invocation": entry.get("invocation_id", ""), "packet_sha256": pk["sha256"], "provenance": entry.get("provenance")}
        state["results"][uid]["model_identity"] = model_identity(entry.get("model"), entry.get("provider"))
        u["state"] = state["results"][uid]["state"]
        u["candidate_ids"] = [c["id"] for c in state["results"][uid]["candidates"]]
        u["reviewer"] = who
    else:
        rv = state["results"][uid]
        if st:
            state["criticism"][uid] = {"verdict": st, "errors": [entry.get("error") or entry.get("skipped", "")], "missed": [], "by": who}
            return
        verdict, errs, missed = validate_critic(doc, pk, state["repo"], f"critic:{who}:{uid}")
        state["criticism"][uid] = {"verdict": verdict, "errors": errs, "missed": missed, "by": who, "packet_sha256": pk["sha256"],
                                   "disputed": list(doc.get("disputed_candidate_ids", [])) if verdict != "malformed" else [],
                                   "reason": str(doc.get("reason", ""))[:1000] if isinstance(doc, dict) else "", "provenance": entry.get("provenance"),
                                   "model_identity": model_identity(entry.get("model"), entry.get("provider")),
                                   "independent_of_reviewer": independent(rv.get("model_identity"), model_identity(entry.get("model"), entry.get("provider")))}
        if rv["state"] == CLEAN and (verdict == "disagree" or missed):
            u["state"], u["state_reason"] = "disputed", "the critic (a separate model review) disagreed with the clean claim or found a missed weakness"


def pending(state: Dict, role: str, only: Optional[List[str]] = None) -> List[str]:
    ids = [u["id"] for u in state["units"] if u["id"] in state["packets"] and (not only or u["id"] in only)]
    if role == "reviewer":
        return [i for i in ids if next(u for u in state["units"] if u["id"] == i)["state"] != "context_incomplete"
                and (i not in state["results"] or state["results"][i]["state"] in RETRY_STATES)]
    scope = PROFILES[state["profile"]]["critic"]
    return [i for i in ids if i in state["results"] and state["results"][i]["state"] in (CLEAN, "reviewed_candidate")
            and (i not in state["criticism"] or state["criticism"][i]["verdict"] in RETRY_STATES)
            and (scope == "all" or state["results"][i]["state"] == "reviewed_candidate")]


# ------------------------------------------------------------------------------------------------------------------------- host dispatch
def outstanding_dispatch(state: Dict, role: str) -> set:
    batch = (state.get("dispatched") or {}).get(role) or {}
    return set(batch.get("units") or ()) if not batch.get("ingested") else set()


def dispatch(state: Dict, out: str, role: str, require_isolation: bool = False) -> List[str]:
    """Write prompt and read-only context per pending packet for the host agent's own reviewers. Every path below the output directory is
    created, written and removed through descriptors (codex-orch2 OR-02). Returns the unit ids dispatched."""
    from . import reviewiso as RI
    RI.require("trusted-host", require_isolation or bool(state.get("require_isolation")))   # host-dispatch is not independently enforced
    prior = (state.get("dispatched") or {}).get(role) or {}
    if prior.get("units") and not prior.get("ingested"):
        return list(prior["units"])  # an outstanding batch is idempotent; do not charge or overwrite it
    todo = pending(state, role)
    from . import budget as B
    room = B.remaining(state) if role != "reviewer" else B.reviewer_room(state, B.remaining(state))   # mandatory critics reserved first (WP-P)
    capped = []
    if room is not None and len(todo) > room:      # host-dispatched reviews consume the authorized budget too
        todo, capped = todo[:room], todo[room:]
    resv = _reserve(state, out, len(todo), role + "-dispatch")
    bfd = _out_fd(out, "dispatch", role)
    sent = []
    try:
        for uid in todo:
            _check_id(uid)
            pk = state["packets"][uid] if role == "reviewer" else critic_packet(state, uid)
            blobs, dig = _ctx_blobs(state["repo"], pk["context_files"])
            if dig != state["packets"][uid]["context_digest"]:
                if role == "reviewer":
                    _record(state, role, uid, pk, None, {"ok": False, "skipped": "stale_context", "error": "the source changed since planning; re-plan"}, "dispatch")
                continue
            _rmtree_at(bfd, uid)
            os.mkdir(uid, 0o700, dir_fd=bfd)
            ufd = os.open(uid, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=bfd)
            try:
                os.mkdir("context", 0o700, dir_fd=ufd)
                cfd = os.open("context", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=ufd)
                try:
                    _materialize(cfd, blobs, 0o400)
                    _seal(cfd)                                   # read-only, owner-only tree (OR-07)
                finally:
                    os.close(cfd)
                _write_at(ufd, "prompt.txt", prompt_for(pk) if role == "reviewer" else critic_prompt(pk))
                _write_at(ufd, "packet.json", json.dumps(dict(pk, dispatched_context_digest=dig), indent=1))
            finally:
                os.close(ufd)
            sent.append(uid)
    finally:
        os.close(bfd)
    state.setdefault("dispatched", {})[role] = {"units": sent, "dir": os.path.join(out, "dispatch", role), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                "not_dispatched_budget": capped}
    state.setdefault("dispatch_history", []).append({"role": role, "units": sent})
    _release(state, resv)
    return sent


def _seal(dfd: int) -> None:
    for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, topdown=False):
        for f in files:
            os.chmod(f, 0o400, dir_fd=rfd)          # files were created here by _materialize: regular files, never links
        for d in dirs:
            os.chmod(d, 0o500, dir_fd=rfd)
    os.fchmod(dfd, 0o500)


def _rmtree_at(pfd: int, name: str) -> None:
    """Remove `name` below the descriptor `pfd` bottom-up through descriptors; symlinks are unlinked, never followed."""
    try:
        st = os.lstat(name, dir_fd=pfd)
    except FileNotFoundError:
        return
    import stat as _st
    if not _st.S_ISDIR(st.st_mode):
        os.unlink(name, dir_fd=pfd)
        return
    dfd = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=pfd)
    try:
        os.fchmod(dfd, 0o700)
        for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, topdown=True):
            os.fchmod(rfd, 0o700)
        for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, topdown=False):
            for f in files:
                os.unlink(f, dir_fd=rfd)
            for d in dirs:
                if _st.S_ISLNK(os.lstat(d, dir_fd=rfd).st_mode):
                    os.unlink(d, dir_fd=rfd)
                else:
                    os.rmdir(d, dir_fd=rfd)
    finally:
        os.close(dfd)
    os.rmdir(name, dir_fd=pfd)


def ingest(state: Dict, out: str, role: str, adapter_name: str = "host-dispatch") -> Dict:
    """Read raw replies saved as dispatch/<role>/<unit>/reply.txt. A missing reply leaves the unit not_run; a bad one is malformed."""
    from . import reviewiso as RI
    RI.require("trusted-host", bool(state.get("require_isolation")))      # M-01: host replies cannot enter an isolation-required run
    try:
        bfd = _io_open_dir(os.path.join(out, "dispatch", role))
    except OSError as e:
        raise ValueError(f"dispatch directory missing or unsafe: {e}")
    try:
        _ingest_at(state, bfd, role, adapter_name)
        (state.get("dispatched") or {}).get(role, {})["ingested"] = True
    finally:
        os.close(bfd)
    return state


def _ingest_at(state: Dict, bfd: int, role: str, adapter_name: str) -> None:
    for uid in list(state.get("dispatched", {}).get(role, {}).get("units", [])):
        if role == "reviewer" and uid in state["results"] and state["results"][uid]["state"] not in RETRY_STATES:
            continue
        if role == "critic" and uid in state["criticism"] and state["criticism"][uid]["verdict"] not in RETRY_STATES:
            continue
        _check_id(uid)
        pk = state["packets"][uid] if role == "reviewer" else critic_packet(state, uid)
        try:
            ufd = os.open(uid, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=bfd)
        except OSError:
            ufd = -1
        entry = {"role": f"{role}:{uid}", "adapter": adapter_name, "provenance": "host-reported (the orchestrator did not launch this invocation)",
                 "isolation_class": "trusted-host",
                 "subject": {"unit_id": uid, "packet_sha256": pk["sha256"]}}
        data = _read_beneath(ufd, "reply.txt", O.MAX_OUTPUT + 1) if ufd >= 0 else None
        if data is None and (ufd < 0 or not _exists_at(ufd, "reply.txt")):
            if ufd >= 0:
                os.close(ufd)
            entry.update(ok=False, error="no reply was saved for this packet")
            state["log"].append(entry)
            if role == "reviewer":
                state["results"][uid] = {"state": "not_run", "errors": ["no reply saved"], "candidates": [], "doc": {}}
            continue
        try:
            cfd = os.open("context", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=ufd)
        except OSError:
            cfd = -1
        seen = {f: (_read_beneath(cfd, f, CTX_BYTES + 1) if cfd >= 0 else None) for f in state["packets"][uid]["context_files"]}
        if cfd >= 0:
            os.close(cfd)
        os.close(ufd)
        if data is None or len(data) > O.MAX_OUTPUT:       # OR-08: an oversized or unreadable reply is never truncated into a valid one
            entry.update(ok=True, output_sha256="", rejected="reply unreadable, linked or larger than the output limit")
            state["log"].append(entry)
            _record(state, role, uid, pk, None, entry, adapter_name)
            continue
        if _digest_files(seen) != state["packets"][uid]["context_digest"]:   # OR-04: the reviewed context must be the planned bytes
            entry.update(ok=False, skipped="stale_context", error="the dispatched context differs from the planned packet")
            state["log"].append(entry)
            _record(state, role, uid, pk, None, entry, adapter_name)
            continue
        text, why = reply_text(data.decode("utf-8", "replace"))   # plain text, a JSON envelope or a CLI event stream (row 12)
        if text is not None and O.OPEN not in text and O.REFUSAL.search(text):
            text, why = None, O.REFUSED + " (the model or the provider's safety classifier declined the task; not retried, not rephrased)"
        entry.update(ok=text is not None, output_sha256=hashlib.sha256(data).hexdigest()[:16], **({} if text is not None else {"error": why}))
        state["log"].append(entry)
        _record(state, role, uid, pk, O.extract_json(text) if text is not None else None, entry, adapter_name)


def _exists_at(dfd: int, name: str) -> bool:
    try:
        os.lstat(name, dir_fd=dfd)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------------------------------------------------------------- passes
def build_passes(state: Dict, which=None, second_limit: Optional[int] = None, dep_sources=None) -> List[str]:
    """Derive pass units from facts and results so far, add packets. Idempotent (deterministic ids). The ranked second pass is limited to
    `second_limit` units and never beyond the remaining authorized budget (budget.py). `dep_sources`: approved dep-source output
    directories whose library source the parser-misuse pass may pair with call sites (read only, never executed)."""
    which = tuple(which) if which else PROFILES[state["profile"]]["passes"]
    arch = A.recon(state["repo"])
    cands = all_candidates(state)
    made: List[Dict] = []
    for name in which:
        if name == "entry-inconsistency":
            made += P.entry_inconsistency(arch)
        elif name == "lifecycle":
            made += P.lifecycle(state["repo"], arch)
        elif name == "cross-unit":
            made += P.cross_unit(state["units"], state["packets"],
                                 {uid for uid, c in state["criticism"].items() if c.get("missed")})
        elif name == "chain":
            made += P.chains(correlate(cands))
        elif name == "variant":
            made += P.variant(state["repo"], correlate(cands))
        elif name == "parser-misuse":
            made += P.parser_misuse(state["repo"], arch, dep_sources)
        elif name == "second-pass":
            from . import budget as B
            room = B.remaining(state)
            lim = second_limit if second_limit is not None else max(1, len([u for u in state["units"] if u.get("pass") == "unit"]) // 4)
            if room is not None:
                lim = min(lim, room // 2)          # a second-pass unit costs a reviewer and a critic
            made += P.rank_second(state, max(0, lim))
        else:
            raise ValueError(f"unknown pass {name!r}")
    ok, outside = admit(state, made)
    if outside:
        state.setdefault("pass_units_outside_selection", []).extend(outside)
    added = []
    for u in ok:
        u["state"] = "not_run"
        state["units"].append(u)
        make_packet(state, u, arch)
        added.append(u["id"])
    state["passes_built"] = sorted(set(state.get("passes_built", [])) | set(which))
    for name in which:                               # round-2 review N-02: what a result-dependent pass was built from
        state.setdefault("passes_inputs", {})[name] = _pass_inputs(state, name)
    return added


RESULT_DEPENDENT_PASSES = ("chain", "variant", "cross-unit")


def _pass_inputs(state: Dict, name: str) -> str:
    """Digest of the results a pass is derived from: a chain/variant/cross-unit pass built before (or without) the current results is stale
    and counts as not built (round-2 review N-02)."""
    if name in ("chain", "variant"):
        basis = sorted(g["group_id"] for g in correlate(all_candidates(state)))
    elif name == "cross-unit":
        basis = sorted([[u["id"], u["state"]] for u in state["units"] if u.get("pass", "unit") == "unit"] +
                       [["missed", uid] for uid, c in state["criticism"].items() if c.get("missed")])
    else:
        return ""
    return _sha(basis)


def admit(state: Dict, made: List[Dict]) -> Tuple[List[Dict], List[str]]:
    """(pass units the user's selection admits and that do not exist yet, ids left outside the selection). One rule for build_passes and for
    the estimator, so the estimate counts what would really be built (codex-ver1 M-03)."""
    have = {u["id"] for u in state["units"]}
    allowed = selected_files(state)
    fc = state["selection"].get("focus_classes") or []
    ok, outside, seen = [], [], set()
    for u in made:
        if u["id"] in have or u["id"] in seen:
            continue
        seen.add(u["id"])
        if allowed is not None and not set(u["files"]) <= allowed:
            outside.append(u["id"])
            continue
        if fc and u["attack_class"] not in fc and not (u["pass"] == "chain" and "vulnerability-chain" in fc) and not (u["pass"] == "variant" and "variant" in fc):
            outside.append(u["id"])
            continue
        ok.append(u)
    return ok, outside


def selected_files(state: Dict) -> Optional[set]:
    """Files the user's selection allows (focus paths, differential scope), or None when the whole repository is in scope."""
    sel = state.get("selection") or {}
    out = None
    if sel.get("differential"):
        out = set(sel["differential"].get("scope_files") or sel["differential"].get("changed") or [])
    if sel.get("focus_paths"):
        allf = {f for u in state["units"] for f in u.get("files", [])} | set(A.recon(state["repo"]).get("source_paths") or [])
        fp = {f for f in allf if f.startswith(tuple(sel["focus_paths"]))}
        out = fp if out is None else out & fp
    return out


# ------------------------------------------------------------------------------------------------------------------------- accounting
def all_candidates(state: Dict) -> List[Dict]:
    out = []
    for uid, r in sorted(state["results"].items()):
        cr = state["criticism"].get(uid) or {}
        for c in r["candidates"]:
            c = dict(c, unit_id=uid)
            if c["id"] in cr.get("disputed", []):
                c["critic_disputed"] = True
            out.append(c)
        for m in cr.get("missed", []):
            out.append(dict(m, unit_id=uid, found_by_critic=True))
    return out


SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def correlate(cands: List[Dict], window: int = 3) -> List[Dict]:
    """Merge reports of the same weakness (same file and CWE, lines within `window`). Every reporter, original id and member kind is kept.
    Same rules as variants.correlate: rejected records are excluded. A group's kind is its members' common kind or `mixed`, its severity the
    highest member's, so input order never changes the classification (codex-ver1 M-25)."""
    groups: List[Dict] = []
    for c in sorted((c for c in cands if c.get("verdict") != "rejected"), key=lambda x: (x["file"], x["cwe"], x["line"], x["id"])):
        g = next((g for g in groups if g["file"] == c["file"] and g["cwe"] == c["cwe"] and abs(g["line"] - c["line"]) <= window), None)
        if g is None:
            g = {"group_id": "grp-" + hashlib.sha256(f"{c['file']}|{c['cwe']}|{c['line']}".encode()).hexdigest()[:10], "file": c["file"],
                 "line": c["line"], "cwe": c["cwe"], "title": c.get("title", ""), "severity": "", "kind": "",
                 "verdict": "needs_validation", "members": [], "reporters": [], "units": [], "critic_disputed": False}
            groups.append(g)
        g["members"].append({k: c.get(k) for k in ("id", "line", "title", "discovered_by", "unit_id", "source_trace", "found_by_critic", "kind", "severity")})
        g["members"][-1]["kind"] = c.get("kind") or "vulnerability"
        g["reporters"] = sorted(set(g["reporters"]) | {str(c.get("discovered_by"))})
        g["units"] = sorted(set(g["units"]) | {c["unit_id"]})
        g["critic_disputed"] = g["critic_disputed"] or bool(c.get("critic_disputed"))
    for g in groups:
        kinds = {m["kind"] for m in g["members"]}
        g["kind"] = kinds.pop() if len(kinds) == 1 else "mixed"
        g["severity"] = max((str(m.get("severity") or "") for m in g["members"]), key=lambda v: SEV_ORDER.get(v.upper(), -1))
    return groups


LINK_WINDOW = 10


def _in_context_ref(ev: str, ctx: set, repo: str, link: Optional[Dict] = None) -> bool:
    """True when `ev` names file:line for a file in `ctx` and a line that exists in it, and, when `link` is given, the reference is to the
    link's own file within LINK_WINDOW lines of the link (round-2 review N-12: any existing line of any context file supported every link)."""
    for f, ln in re.findall(r"([\w./-]+\.\w+):(\d+)", ev):
        if f in ctx and (link is None or (f == link.get("file") and isinstance(link.get("line"), int)
                                          and abs(int(ln) - link["line"]) <= LINK_WINDOW)):
            data = _read_beneath(repo, f)
            if data is not None and 1 <= int(ln) <= data.count(b"\n") + 1:
                return True
    return False


def account(state: Dict) -> Dict:
    units = state["units"]
    counts = {s: sum(1 for u in units if u["state"] == s) for s in STATES}
    selected = [u for u in units if u["state"] != "not_selected"]
    clean = [u for u in selected if u["state"] == CLEAN]
    uncrit = [u["id"] for u in clean if (state["criticism"].get(u["id"]) or {}).get("verdict") != "agree"
              or (state["criticism"].get(u["id"]) or {}).get("independent_of_reviewer") is not True]
    open_ = [u["id"] for u in selected if u["state"] not in (CLEAN, "reviewed_candidate")]
    by_pass: Dict[str, Dict[str, int]] = {}
    for u in units:
        by_pass.setdefault(u.get("pass", "unit"), {}).setdefault(u["state"], 0)
        by_pass[u.get("pass", "unit")][u["state"]] += 1
    groups = correlate(all_candidates(state))
    chains = []
    for u in units:
        if u.get("pass") == "chain" and u["id"] in state["results"]:
            r = state["results"][u["id"]]
            le = (r.get("doc") or {}).get("link_evidence") or [] if r["state"] in (CLEAN, "reviewed_candidate") else []
            links = (u.get("pass_context") or {}).get("links", [])
            ctx = set((state["packets"].get(u["id"]) or {}).get("context_files", []))
            asserted = {x.get("candidate_id") for x in le if isinstance(x, dict) and x.get("holds") is True and str(x.get("evidence", "")).strip()}
            # codex-ver1 M-26: support needs a file:line inside the chain unit's context in each link's evidence; anything else is only asserted
            by_id = {l["id"]: l for l in links}
            # N-12: the reference must point at the link's own file:line window, and the context must still be the reviewed bytes
            same_bytes = _ctx_blobs(state["repo"], sorted(ctx))[1] == (state["packets"].get(u["id"]) or {}).get("context_digest")
            held = {x.get("candidate_id") for x in le if isinstance(x, dict) and x.get("holds") is True and same_bytes
                    and _in_context_ref(str(x.get("evidence", "")), ctx, state["repo"], by_id.get(x.get("candidate_id")))}
            reviewed = links and state["results"][u["id"]]["state"] == "reviewed_candidate"
            status = ("supported-links (not confirmed)" if reviewed and all(l["id"] in held for l in links) else
                      "reviewer-asserted (no in-context reference; not confirmed)" if reviewed and all(l["id"] in asserted for l in links) else "speculative")
            chains.append({"unit_id": u["id"], "links": [l["id"] for l in links], "status": status})
    # codex-ver1 H-06: coverage is complete only when the authorized profile's mandatory stages ran: its passes were built and every unit it
    # criticises has a critique (critic scope "all": every reviewed unit; "candidates": every unit with candidates)
    prof = PROFILES.get(state.get("profile"), {})
    scope = prof.get("critic")
    need_crit = [u["id"] for u in selected if u["state"] in (CLEAN, "reviewed_candidate", "disputed")
                 and (scope == "all" or (scope == "candidates" and u["state"] != CLEAN))
                 and not (state["criticism"].get(u["id"]) or {}).get("verdict") in ("agree", "disagree")]
    built = set(state.get("passes_built", []))
    stale = {n for n in built & set(RESULT_DEPENDENT_PASSES) if (state.get("passes_inputs") or {}).get(n) != _pass_inputs(state, n)}
    pending_stages = {"critics": need_crit, "passes": sorted(set(prof.get("passes", ())) - (built - stale)),
                      "stale_passes": sorted(stale & set(prof.get("passes", ()))),
                      "variant_search": [] if "variant" in built - stale else variant_needed(state, groups)}
    return {"unit_counts": counts, "selected": len(selected), "by_pass": by_pass, "open_units": open_,
            "clean_without_independent_agreement": uncrit, "mandatory_pending": pending_stages,
            "coverage_status": "complete" if not open_ and selected and not need_crit and not pending_stages["passes"]
                               and not pending_stages["variant_search"] else "incomplete",
            "candidate_groups": groups, "candidates_total": sum(len(g["members"]) for g in groups), "chains": chains,
            "invocations": {"logged": len(state["log"]), "orchestrator_launched": sum(1 for e in state["log"] if e.get("provenance") == "orchestrator-launched" and (e.get("invocation_id") or "skipped" not in e)),   # same predicate as budget.used (N-11)
                            "host_reported": sum(1 for e in state["log"] if str(e.get("provenance", "")).startswith("host-reported")),
                            "simulated": sum(1 for e in state["log"] if e.get("simulated"))}}


def variant_needed(state: Dict, groups: List[Dict]) -> List[str]:
    """Candidate groups that need a variant search (cloudflare/security-audit-skill ff8913c, commit 2808c7c, our own rule set): a group of
    severity HIGH or CRITICAL the critic did not dispute, or MEDIUM where a critic agreed on every unit that reported it. When one exists and
    no current variant pass was built, the variant search is a gap and coverage is incomplete (never a silent "not run")."""
    out = []
    for g in groups:
        if g["kind"] == "hardening" or g["critic_disputed"]:
            continue
        sev = SEV_ORDER.get(str(g["severity"]).upper(), -1)
        agreed = all((state["criticism"].get(u) or {}).get("verdict") == "agree" for u in g["units"])
        if sev >= SEV_ORDER["HIGH"] or (sev == SEV_ORDER["MEDIUM"] and agreed):
            out.append(g["group_id"])
    return out


# ------------------------------------------------------------------------------------------------------------------------- estimate
def estimate(state: Dict, parallel: int = 4, avg_invocation_s: float = 0, out_tokens: int = 0, usd_per_mtok_in: Optional[float] = None,
             usd_per_mtok_out: Optional[float] = None, second_limit: Optional[int] = None, cap: Optional[int] = None) -> Dict:
    """Stage-based estimate (budget.estimate). The unit-count estimator of the previous cycle under-counted 36 vs 74 and is gone."""
    from . import budget as B
    return B.estimate(state, parallel, second_limit, usd_per_mtok_in, usd_per_mtok_out, cap=cap)


def measured(state: Dict) -> Dict:
    e = [x for x in state["log"] if "duration_s" in x]
    return {"kind": "measured", "invocations": len(state["log"]), "timed_invocations": len(e),
            "host_reported_untimed": sum(1 for x in state["log"] if str(x.get("provenance", "")).startswith("host-reported")),
            "invocation_seconds_total": round(sum(float(x["duration_s"]) for x in e), 1),
            "wall_seconds_by_run": [r["wall_s"] for r in state.get("runs", [])], "runs": state.get("runs", [])}


# ------------------------------------------------------------------------------------------------------------------------- persistence / report
def _check_id(uid) -> str:
    if not isinstance(uid, str) or not UNIT_ID.fullmatch(uid):
        raise ValueError(f"refusing unit id {uid!r}: not an id the planner makes")
    return uid


def _out_fd(out: str, *parts: str) -> int:
    """Descriptor for out/parts..., creating what is missing. The output directory is opened component by component from "/" (symlinked
    ancestors only when root-owned, e.g. macOS /var); every part below it is created and opened relative to a descriptor with O_NOFOLLOW
    (codex-orch2 OR-02). Raises on any user-owned symlink in the path."""
    ap = os.path.abspath(out)
    if not os.path.lexists(ap):
        parent = _out_fd(os.path.dirname(ap)) if os.path.dirname(ap) != ap else None
        try:
            os.mkdir(os.path.basename(ap), 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        finally:
            if parent is not None:
                os.close(parent)
    try:
        fd = _io_open_dir(ap)
    except (OSError, PermissionError) as e:
        raise ValueError(f"refusing output directory {ap}: {e}")
    nf, dflag = getattr(os, "O_NOFOLLOW", 0), getattr(os, "O_DIRECTORY", 0)
    for comp in parts:
        try:
            os.mkdir(comp, 0o700, dir_fd=fd)
        except FileExistsError:
            pass
        try:
            nfd = os.open(comp, os.O_RDONLY | dflag | nf, dir_fd=fd)
        except OSError as e:
            os.close(fd)
            raise ValueError(f"refusing {comp} below {ap}: {e}")
        os.close(fd)
        fd = nfd
    return fd


def _write_at(dfd: int, name: str, text: str) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dfd)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def write_output(out: str, name: str, text: str) -> str:
    """Atomic, symlink-safe publication: exclusive temp file and rename, both relative to the output directory's descriptor."""
    dfd = _out_fd(out)
    try:
        tmp = f".{name}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
        _write_at(dfd, tmp, text)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)
    return os.path.join(out, name)


def lock(out: str) -> int:
    """Exclusive, non-blocking lock on the orchestration directory for one whole command (load, work, save): a second orchestration process on
    the same output is refused instead of spending the same authorized budget twice (codex-ver1 H-04). Returns the descriptor to unlock()."""
    dfd = _out_fd(out)
    try:
        fd = os.open(".orch.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise RuntimeError(f"another orchestration command is running on {out}; refused (the authorized budget is spent by one process at a time)")
    except ImportError:                                  # Windows
        import msvcrt
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            os.close(fd)
            raise RuntimeError(f"another orchestration command is running on {out}; refused")
    return fd


def unlock(fd: int) -> None:
    os.close(fd)                                         # closing the descriptor releases the lock


def _reserve(state: Dict, out: Optional[str], n: int, role: str) -> Optional[Dict]:
    """Durable reservation written to disk BEFORE anything is launched or handed out: if the controller dies before it saves, the reservation
    stays counted as used (conservative; codex-ver1 H-04). Released once the real log/dispatch records are in the state."""
    if not out or n <= 0:
        return None
    r = {"id": secrets.token_hex(6), "n": n, "role": role, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
         "note": "reserved before launch; counted as used until this run's records are saved (a crashed run keeps it)"}
    b = state.get("budget") or {"authorized_invocations": None, "history": []}
    state["budget"] = b
    b.setdefault("reservations", []).append(r)
    save(state, out)
    return r


def _release(state: Dict, r: Optional[Dict]) -> None:
    if r is not None:
        state["budget"]["reservations"] = [x for x in state["budget"].get("reservations", []) if x["id"] != r["id"]]


def save(state: Dict, out: str) -> str:
    return write_output(out, "orchestration.json", json.dumps(state, indent=1, sort_keys=True, default=str))


def load(out: str) -> Dict:
    try:
        dfd = _io_open_dir(out)
    except OSError as e:
        raise ValueError(f"orchestration directory missing or unsafe: {e}")
    try:
        data = _read_beneath(dfd, "orchestration.json", 256 << 20)
    finally:
        os.close(dfd)
    if data is None:
        raise ValueError("orchestration.json missing, linked or unreadable")
    st = json.loads(data)
    if not isinstance(st, dict) or st.get("schema") != SCHEMA:
        raise ValueError("not an orchestration state file")
    for u in st.get("units", []):                # OR-01: every id that can become a path must be a planner id
        _check_id(u.get("id"))
    for k in ("packets", "results", "criticism"):
        for uid in (st.get(k) or {}):
            _check_id(uid)
    for role in (st.get("dispatched") or {}).values():
        for uid in role.get("units", []):
            _check_id(uid)
    return st


def class_coverage(state: Dict) -> Dict:
    """Run-level attack-class coverage from the packets of selected units: which catalog domains reached a reviewer, which did not."""
    try:
        doms = list(A.load_class_catalog().get("domains", {}))
    except (OSError, ValueError):
        doms = []
    sel = {u["id"] for u in state["units"] if u.get("state") != "not_selected"}
    covered, unknown = set(), 0
    for uid, pk in state.get("packets", {}).items():
        if uid in sel:
            covered |= {g.get("domain") for g in pk.get("attack_class_guidance") or []}
            unknown += ((pk.get("attack_class_guidance_basis") or {}).get("coverage_limits") or {}).get("stack") == "unknown"
    return {"total": len(doms), "covered": [d for d in doms if d in covered], "not_covered": [d for d in doms if d not in covered],
            "stack_unknown_units": unknown}


def report(state: Dict) -> str:
    a = account(state)
    L = [f"# Orchestrated audit ({state['profile']})", "",
         f"Source revision `{state['source_revision']}`. Coverage: **{a['coverage_status']}** "
         f"({a['selected']} selected unit(s); unit basis: {state['unit_basis']}).", "",
         "Agents never confirm: every candidate below is `needs_validation` until the evidence gate says otherwise.", "",
         "## Units by state", "", "| state | count |", "|---|---|"]
    L += [f"| {s} | {n} |" for s, n in a["unit_counts"].items() if n]
    L += ["", "## Units by pass", "", "| pass | states |", "|---|---|"]
    L += [f"| {p} | " + ", ".join(f"{s} {n}" for s, n in sorted(d.items())) + " |" for p, d in sorted(a["by_pass"].items())]
    if a["open_units"]:
        L += ["", f"## Not clean and not reviewed ({len(a['open_units'])})", ""]
        for uid in a["open_units"]:                   # codex-ver1 M-09: every open unit, never a silent first-200
            u = next(x for x in state["units"] if x["id"] == uid)
            err = "; ".join((state["results"].get(uid) or {}).get("errors", []))[:200]
            L.append(f"- `{uid}` {u.get('pass')} {u['attack_class']} at {u['entry_point']}: **{u['state']}** {err}")
    if a["mandatory_pending"]["variant_search"]:
        L += ["", f"Variant search needed and not run for {len(a['mandatory_pending']['variant_search'])} candidate group(s) "
              f"({', '.join(a['mandatory_pending']['variant_search'][:10])}): a gap; build it with `orchestrate passes --pass variant` and review it."]
    if a["clean_without_independent_agreement"]:
        L += ["", f"Clean units without an independent critic's agreement: {len(a['clean_without_independent_agreement'])} "
              "(critic not run, failed, malformed or not applicable to this profile)."]
    L += ["", f"## Candidates ({len(a['candidate_groups'])} group(s), {a['candidates_total']} report(s); grouping keeps every report)", ""]
    for g in a["candidate_groups"]:
        L.append(f"- **{g['title']}** `{g['file']}:{g['line']}` {g['cwe']} {g['severity']} {g['kind']}: needs_validation; reported by "
                 f"{', '.join(g['reporters'])}" + (" ; **disputed by the critic**" if g["critic_disputed"] else ""))
    if a["chains"]:
        L += ["", "## Chains", ""] + [f"- {c['unit_id']}: {' -> '.join(c['links'])}: {c['status']}" for c in a["chains"]]
    inv = a["invocations"]
    L += ["", "## Invocations", "", f"{inv['logged']} logged: {inv['orchestrator_launched']} launched by the orchestrator, "
          f"{inv['host_reported']} host-reported, {inv['simulated']} simulated.", ""]
    from . import budget as B
    est, mea, by = state.get("estimate") or {}, measured(state), B.measured_by_stage(state)
    L += ["## Estimate vs measured (estimate made before the run; quota separate)", "", f"Estimate: {B.EXPERIMENTAL_LABEL}.", "", "| stage | min | expected | max | measured |", "|---|---|---|---|---|"]
    for name, v in (est.get("stages") or {}).items():
        L.append(f"| {name} | {v['min']} | {v['expected']} | {v['max']} | {by.get(name, 0)} |")
    tot = est.get("invocations") or {}
    L += [f"| **total** | {tot.get('min')} | {tot.get('expected')} | {tot.get('max')} | {sum(by.values())} |", "",
          f"Authorized budget: {(state.get('budget') or {}).get('authorized_invocations')} invocation(s); used {B.used(state)}. "
          f"Wall seconds per orchestrator run: {mea['wall_seconds_by_run']}. {est.get('quota', '')}", ""]
    cov = class_coverage(state)
    L += ["## Attack-class domains", "", f"Domains whose classes reached at least one selected unit's packet: {len(cov['covered'])} of {cov['total']}; "
          f"units with no recognisable stack (baseline classes only): {cov['stack_unknown_units']}.",
          "Domains not covered in this run (no unit had a signal for them, or the size cap cut them): " + (", ".join(cov["not_covered"]) or "none") + ".",
          "المجالات غير المغطاة في هذا التشغيل: " + ("، ".join(cov["not_covered"]) or "لا يوجد") + ".", ""]
    tm = state["inventory"]["threat_model"]
    iso: Dict[str, int] = {}
    for e in state["log"]:
        if e.get("invocation_id") or str(e.get("provenance", "")).startswith("host-reported"):
            iso[e.get("isolation_class") or "trusted-host"] = iso.get(e.get("isolation_class") or "trusted-host", 0) + 1
    from . import reviewiso as RI
    words = {"os-sandbox": "os-sandbox, RESTRICTED (macOS Seatbelt, deny-by-default files, kernel-enforced; not complete isolation: " + "; ".join(RI.RESTRICTIONS) + ")",
             "container": "container (pinned image, read-only mount, no network)",
             "trusted-host": "TRUSTED-HOST (the controller's user, the user's HOME and login state, the CLI's own sandbox): not OS isolation"}
    iso_line = ("- reviewer isolation, from the invocation records (codex-ver1 M-09): " +
                ("; ".join(f"{n} {words.get(k, k)}" for k, n in sorted(iso.items())) if iso else "no invocation recorded yet") +
                ". Every reviewer is given only its packet's context files; a weakness that needs other files is reported only if a pass unit or the "
                "critic reaches it")
    si = (state["inventory"].get("stated_invariants") or {}).get("coverage") or {}
    su = [u for u in state["units"] if u.get("attack_class") == "stated-invariant"]
    si_line = ("- stated invariants: none found in the repository documents" if not si.get("statements") and not si.get("assertions") else
               f"- stated invariants: {si.get('statements', 0)} statement(s) from {si.get('documents', 0)} document(s); assertions "
               f"{si.get('violated', 0)} violated (candidates), {si.get('no_violation_found', 0)} with no violation found (not a proof), "
               f"{si.get('not_checkable', 0)} not checkable; {sum(1 for u in su if u['state'] in (CLEAN, 'reviewed_candidate'))} of {len(su)} "
               f"statement unit(s) reviewed; {si.get('gaps', 0)} gap(s) (see inventory.stated_invariants.gaps)")
    from . import threatmodel as TMOD
    L += ["## Limits", "", "- " + TMOD.summary_line(tm), si_line, iso_line,
          "- pass units come from names and decorators (heuristics); their absence is not evidence of safety"]
    L += [f"- {x}" for x in state["inventory"]["limitations"][:6]]
    return "\n".join(L) + "\n"


def advice_text(state: Dict) -> str:
    """Plain-language advice before anything runs (guidance mode): what would be reviewed, what it would cost, what is needed."""
    e = state["estimate"]
    inv, wall = e["invocations"], e["wall_minutes"]
    n_sel = sum(1 for u in state["units"] if u["state"] not in ("not_selected",))
    inc = sum(1 for u in state["units"] if u["state"] == "context_incomplete")
    langs = ", ".join(sorted(state["inventory"].get("languages") or {})) or "none recognised"
    lines = [f"I would review {n_sel} part(s) of this project ({e['profile']} depth; languages: {langs}).",
             (f"That takes about {inv['p50']} agent run(s)" if inv.get("p50") is not None else
              f"A typical count cannot be given yet (insufficient measured runs for some stages); plan for up to {inv['expected']} agent run(s)") +
             f" (between {inv['min']} and {inv['max']}), roughly {wall['expected']} minutes with {e['parallel']} at a time (between {wall['min']} "
             f"and {wall['max']})."]
    from . import budget as B
    lines.append(f"Estimate status: {B.EXPERIMENTAL_LABEL}.")
    if not e["calibration"]["validated"]:
        lines.append("These are estimates; the estimator is not yet validated on independent projects.")
    if inc:
        lines.append(f"{inc} part(s) are too large or unreadable to review whole and would stay open.")
    lines += ["Nothing has run. To go ahead I need your yes and a limit on agent runs (I will never go past it without asking again).",
              "Needed: an agent (the Codex CLI, or this assistant's own helpers). Docker is only needed later, to confirm a finding."]
    return "\n".join(lines)


def comparability(before: Dict, after: Dict) -> List[str]:
    """Why two orchestrated runs do not measure the same thing (architecture review A6; core.comparability does this for SDI): profile,
    unit set definition (focus, differential selection, passes built), reviewer model identities or engine version differ. A value a run
    did not record (a state from before 0.6.0rc1 archfix) is a difference: equality cannot be shown. Empty when comparable."""
    def unit_def(st):
        sel = st.get("selection") or {}
        return {"focus_classes": sorted(sel.get("focus_classes") or []), "focus_paths": sorted(sel.get("focus_paths") or []),
                "differential": sel.get("differential") is not None, "passes_built": sorted(st.get("passes_built") or [])}

    def models(st):
        return sorted({"/".join(r["model_identity"]) if r.get("model_identity") else "unknown" for r in (st.get("results") or {}).values()}
                      | {"/".join(c["model_identity"]) if c.get("model_identity") else "unknown" for c in (st.get("criticism") or {}).values()
                         if isinstance(c, dict) and "model_identity" in c})
    why = []
    for name, get in (("profile", lambda st: st.get("profile")), ("unit set definition", unit_def), ("reviewer model identity", models),
                      ("engine version", lambda st: st.get("engine_version") or "not recorded")):
        a, b = get(before), get(after)
        if a != b or a == "not recorded":
            why.append(f"{name} differs ({json.dumps(a, sort_keys=True)[:200]} -> {json.dumps(b, sort_keys=True)[:200]})")
    return why


def drift(before: Dict, after: Dict, window: int = 3) -> Dict:
    """Security drift between two orchestrated runs (for example base and head). Matching is by file, CWE and nearby line, so moved code can
    look introduced/resolved. A group missing from the later run is `not_seen_after`, not fixed, unless its unit was reviewed clean there."""
    a, b = correlate(all_candidates(before)), correlate(all_candidates(after))

    def match(g, gs):
        return next((x for x in gs if x["file"] == g["file"] and x["cwe"] == g["cwe"] and abs(x["line"] - g["line"]) <= window), None)
    clean_after = {f for u in after["units"] if u["state"] == CLEAN for f in u.get("files", [])}
    gone = [g for g in a if not match(g, b)]
    return {"before": before["source_revision"], "after": after["source_revision"],
            "introduced": [g for g in b if not match(g, a)], "persisting": [g for g in b if match(g, a)],
            "not_seen_after": [dict(g, file_reviewed_clean_after=g["file"] in clean_after) for g in gone],
            "coverage": {"before": account(before)["coverage_status"], "after": account(after)["coverage_status"]},
            "note": "matching is approximate (file, CWE, line window); an incomplete run on either side weakens every conclusion"}
