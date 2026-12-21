"""Independently enforced isolation for orchestrator reviewers (verification cycle, ORCH-1, release-critical). Stdlib only.

The reviewer CLI's own sandbox (Codex `-s read-only`) still lets it READ the whole disk and reach any network. This module adds a layer
the reviewer cannot switch off, enforced by the operating system, and classifies every invocation:

  os-sandbox    macOS Seatbelt (sandbox-exec) profile generated per invocation: file reads only under the packet workspace, the CLI's
                install and its own config/login directory, and system locations; every other path under /Users, /Volumes and the home
                directory is denied (the user's other projects, SSH keys, the evidence store, the repository itself); writes only to the
                workspace's scratch area and the CLI's config directory; network only outbound TCP 443 and DNS (the model provider; the
                host name cannot be restricted by Seatbelt, so this is recorded as a limitation); CPU time, file size, open files and
                process count limited with setrlimit before exec; path metadata hidden under /Users, /Volumes and the home directory
                except the allowed roots; instruction/config/rules files never writable (WP-S2). The CLI's own sandbox stays ON; because Codex's command sandbox cannot start under an
                outer Seatbelt profile (measured: CreateProcess "Operation not permitted" even under (allow default)), the reviewer gets the
                authorized context files INLINE and needs no file access; units whose context is too large to inline are never reviewed
                in this mode (they stay open).
  container     Linux/any Docker: agentiso.ContainerAgentAdapter (read-only source mount of the packet copy, pinned image, no
                capabilities, non-root, network none or an operator-approved internal network).
  trusted-host  everything else, including host-dispatch (the host agent's own permission system decides; not enforced here).
`require_isolation` makes execute() and dispatch() refuse any reviewer that is not os-sandbox or container (fail closed).
Repository instruction files (AGENTS.md, CLAUDE.md, .cursorrules, .github/copilot-instructions.md, .codex/, .claude/) and agent CLI
configuration (opencode.json, .opencode/, .mcp.json, .gemini/, .agent/) never enter a packet or a reviewer workspace (unit packets,
diff-review, orchestrate.make_workspace), so a reviewed repository cannot instruct its reviewer or make the reviewer CLI start its own MCP
server or hook on the host (architecture review A1). A change to such a file still reaches the reviewer as fenced diff data.
"""
import os
import shutil
import sys
from typing import Dict, List, Optional

ENFORCED = ("os-sandbox", "container")
INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md",
                     "AGENTS.override.md", "CLAUDE.local.md", "opencode.json", "opencode.jsonc", ".mcp.json")
INSTRUCTION_DIRS = (".codex", ".claude", ".cursor", ".agents", ".gemini", ".opencode", ".agent")
SYSTEM_READ = ("/usr", "/bin", "/sbin", "/System", "/Library", "/private/etc", "/private/var/db", "/private/var/run", "/dev", "/etc",
               "/opt/homebrew", "/Applications", "/private/var/select", "/var/select")
LIMITS = {"cpu_s": 1800, "fsize_bytes": 256 << 20, "nofile": 1024, "nproc_extra": 128}
# WP-S2: path metadata is hidden under these user-data locations (and the home directory), except for the allowed roots and their ancestors
HIDDEN_METADATA = ("/Users", "/Volumes")
# WP-S2: names the reviewer may never write, even where writes are allowed: a file that would steer a later session of the CLI on the host
# (instructions, configuration, rules, prompts, skills, hooks) is a persistence path for an injected reviewer
PERSISTENT_NAMES = INSTRUCTION_FILES + ("config.toml", "config.json", "settings.json", "settings.local.json")
PERSISTENT_DIRS = ("rules", "prompts", "skills", "hooks", "agents", "commands")
# What the macOS os-sandbox class does NOT enforce (owner decision 2026-12-14 item 7). It is therefore "os-sandbox (restricted)", never a
# complete-isolation claim; use the container class where these matter.
RESTRICTIONS = (
    "path metadata (existence, size, times) is visible outside the users folder, the mounted volumes and the home directory (system and "
    "temporary locations); inside them only for the allowed roots and their parent folders; contents and listings are not visible",
    "network is limited by port (TCP 443, DNS), not by destination host",
    "the CLI's own config/credential directory (CODEX_HOME) is readable and writable: its login token is exposed to the reviewer process "
    "(its configuration, instruction, rules, prompts, skills and hooks files are not writable)",
    "repository content is given inline as untrusted data; prompt injection is mitigated by fencing and instruction-file exclusion only",
    "resource limits: CPU time, file size, open files and process count (the user's processes at start plus a fixed margin, counted "
    "per user by macOS); no memory limit (macOS refuses an address-space or data limit)",
    "cancellation: a descendant that calls setsid() survives the timeout (no subreaper on macOS); the run is then failed and reported, "
    "but the process may keep running, still under the same sandbox profile and limits",
)


def is_instruction_file(rel: str) -> bool:
    """An agent instruction or agent CLI configuration path (a file of INSTRUCTION_FILES, or anything in or named as INSTRUCTION_DIRS)."""
    parts = rel.replace("\\", "/").split("/")
    return parts[-1] in INSTRUCTION_FILES or any(p in INSTRUCTION_DIRS for p in parts)


def _q(p: str) -> str:
    return '"' + os.path.realpath(p).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _check_root(p: str, home: str) -> str:
    """A read/write root given to the reviewer must not cover user data: not /, /Users, /Volumes, the home directory or any of their
    ancestors, and nothing that contains the home directory (codex-ver1 H-01: a home-local tool's grandparent can be the whole home)."""
    r = os.path.realpath(p)
    h = os.path.realpath(home)
    for broad in ("/", "/Users", "/Volumes", "/private", "/private/var", h):
        if r == broad or broad.startswith(r.rstrip("/") + "/"):
            raise ValueError(f"refusing reviewer root {r}: it covers user data ({broad})")
    if r == h or h.startswith(r + "/"):
        raise ValueError(f"refusing reviewer root {r}: it contains the home directory")
    # round-2 review N-01: also shared, temporary and whole-volume locations, and the user's own top-level folders; a tool under the
    # home directory must live in a dot-directory (~/.codex, ~/.local, ...). A CLI installed elsewhere is refused (fail closed), not exposed.
    for shared in ("/Users/Shared", "/tmp", "/private/tmp", "/var/folders", "/private/var/folders", "/var/tmp", "/private/var/tmp"):  # nosec B108 - a denylist of temporary locations, never used as a path
        if r == shared or r.startswith(shared + "/"):
            raise ValueError(f"refusing reviewer root {r}: shared or temporary location")
    if r.startswith("/Volumes/") and r.count("/") <= 2:
        raise ValueError(f"refusing reviewer root {r}: a whole volume")
    if r.startswith(h + "/") and not r[len(h) + 1:].startswith("."):
        raise ValueError(f"refusing reviewer root {r}: a user folder (a tool under the home directory must be in a dot-directory)")
    return r


def _ancestors(p: str) -> List[str]:
    out = []
    while p not in ("/", ""):
        p = os.path.dirname(p)
        out.append(p)
    return out


def _re(s: str) -> str:
    """A literal for a Seatbelt regex (#"..."): regex metacharacters and the quote escaped."""
    return "".join("\\" + c if c in '.^$*+?()[]{}|\\"' else c for c in s)


def seatbelt_profile(workspace: str, tool_dirs: List[str], config_dir: Optional[str], home: str) -> str:
    """Deny-by-default for every file read and write (codex-ver1 H-01): reads only under the system locations in SYSTEM_READ, the workspace,
    its scratch area, the tool and its config; writes only to scratch and the tool's config; network outbound TCP 443, DNS (TCP/UDP 53 and the
    local resolver socket) only. Path metadata (stat, not contents or listings) stays allowed outside the user-data locations (name
    resolution needs it); under /Users, /Volumes and the home directory (WP-S2) it is denied except for the allowed roots, their parent
    folders and the home directory itself. Seatbelt lets a rule for the exact operation (file-read-metadata) win over a file-read* rule, so
    the allowed roots are named again for metadata. Writes of files that would steer a later host session of the CLI (PERSISTENT_NAMES,
    PERSISTENT_DIRS) are denied even inside the writable roots. Process, IPC and Mach operations are not restricted (the CLI needs them)."""
    ws = os.path.realpath(workspace)
    scratch = os.path.join(os.path.dirname(ws), "scratch")
    roots = [_check_root(d, home) for d in tool_dirs if d]
    cfg = [_check_root(config_dir, home)] if config_dir else []
    reads = [ws, scratch] + roots + cfg
    writes = [scratch] + cfg
    h = os.path.realpath(home)
    hidden = sorted({os.path.realpath(p) for p in HIDDEN_METADATA if os.path.exists(p)} | {h})
    seen = sorted({a for p in reads + [h] for a in _ancestors(os.path.realpath(p))} | {h})
    names = "|".join(_re(n) for n in PERSISTENT_NAMES)
    lines = ["(version 1)", "(allow default)",
             ";; files: nothing is readable or writable unless listed below",
             "(deny file-read* file-write*)",
             "(allow file-read-metadata)",
             ";; path metadata under user-data locations: only the allowed roots, their parent folders and the home directory itself",
             "(deny file-read-metadata " + " ".join(f"(subpath {_q(p)})" for p in hidden) + ")",
             "(allow file-read-metadata " + " ".join(f"(literal {_q(p)})" for p in seen) + " "
             + " ".join(f"(subpath {_q(p)})" for p in reads) + ")",
             "(allow file-read* (literal \"/\") " + " ".join(f"(subpath {_q(p)})" for p in SYSTEM_READ if os.path.exists(p)) + ")",
             "(allow file-read* file-write* file-ioctl (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") "
             "(regex #\"^/dev/fd/\") (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))",
             ";; reviewer workspace, scratch, tool install and the tool's own login state",
             "(allow file-read* " + " ".join(f"(subpath {_q(p)})" for p in reads) + ")",
             "(allow file-write* " + " ".join(f"(subpath {_q(p)})" for p in writes) + ")",
             ";; never writable: files and folders that would steer a later host session of the CLI (instructions, config, rules, hooks)",
             f'(deny file-write* (regex #"/({names})$") '
             + " ".join(f'(regex #"^{_re(os.path.realpath(c))}/({"|".join(PERSISTENT_DIRS)})(/|$)")' for c in cfg) + ")",
             ";; network: provider over TLS and DNS only (Seatbelt cannot restrict by host name)",
             "(deny network*)",
             '(allow network-outbound (remote tcp "*:443") (remote udp "*:53") (remote tcp "*:53"))',
             '(allow network-outbound (literal "/private/var/run/mDNSResponder"))',
             "(allow network-bind (local udp \"*:*\"))"]
    return "\n".join(l for l in lines if l) + "\n"


def nproc_limit() -> int:
    """RLIMIT_NPROC for one reviewer (WP-S2). macOS counts it per real user, over all of the user's processes, so the limit is the user's
    process count now plus LIMITS["nproc_extra"], never above the hard limit: a fork bomb in the reviewer stops there instead of at the
    system's per-user maximum. Raises OSError when the count cannot be taken (the caller refuses the run)."""
    import resource
    import subprocess
    try:
        out = subprocess.run(["/bin/ps", "-U", str(os.getuid()), "-o", "pid="], capture_output=True, text=True, timeout=30, check=True).stdout
    except (subprocess.SubprocessError, OSError) as e:
        raise OSError(f"the user's process count could not be taken: {type(e).__name__}")
    n = len(out.split()) + LIMITS["nproc_extra"]
    hard = resource.getrlimit(resource.RLIMIT_NPROC)[1]
    return n if hard == resource.RLIM_INFINITY else min(n, hard)


class SeatbeltAdapter:
    """Wraps an adapter whose argv runs a CLI: the CLI runs under sandbox-exec with a per-invocation profile and setrlimit limits."""
    isolation_class = "os-sandbox"
    inline_context = True      # the CLI's own command sandbox cannot nest under Seatbelt on macOS: the reviewer gets the authorized bytes
                               # inline and needs no file access; its own sandbox stays ON (nothing it runs can succeed in here)

    def __init__(self, inner, tool_dirs: List[str], config_dir: Optional[str], config_env: Optional[str] = None):
        if sys.platform != "darwin" or not shutil.which("sandbox-exec"):
            raise RuntimeError("os-sandbox needs macOS sandbox-exec")
        home = os.path.expanduser("~")
        self.tool_dirs = [_check_root(d, home) for d in tool_dirs if d]          # refused at construction, before anything runs
        self.config_dir = _check_root(config_dir, home) if config_dir else None
        self.inner, self.config_env = inner, config_env      # M-02: the CLI is told the exact config directory the profile allows
        for k in ("name", "model", "provider", "simulated", "world_readable_workspace", "keep_home"):
            setattr(self, k, getattr(inner, k, None))
        self.isolation = ("os-sandbox, RESTRICTED (macOS Seatbelt, enforced by the kernel; not complete isolation: " + "; ".join(RESTRICTIONS) + "): "
                          "file reads deny-by-default, allowed only for the workspace, scratch, "
                          "tool, its config and system paths (path metadata hidden under the users folder, mounted volumes and home except those roots); "
                          "writes only scratch and tool config, never instruction/config/rules files; "
                          "network TCP 443 and DNS (TCP/UDP 53, local resolver) only, any host; "
                          f"limits {LIMITS} (process count: the user's processes at start plus nproc_extra); "
                          "the CLI's own sandbox stays on; context is given inline (the CLI cannot run commands in here)")

    def invoke(self, role, prompt, cwd, timeout):
        root = os.path.dirname(cwd.rstrip(os.sep))
        os.makedirs(os.path.join(root, "scratch"), mode=0o700, exist_ok=True)
        prof = os.path.join(root, "seatbelt.sb")
        with open(prof, "w", encoding="utf-8") as fh:
            fh.write(seatbelt_profile(cwd, self.tool_dirs, self.config_dir, os.path.expanduser("~")))
        try:
            nproc = nproc_limit()
        except OSError as e:
            from .orchestrate import AgentResult
            return AgentResult(False, error=f"os-sandbox refused: process-count limit not set ({e})", adapter=self.name or "os-sandbox")
        lim = (f"ulimit -t {LIMITS['cpu_s']} && ulimit -f {LIMITS['fsize_bytes'] // 512} && ulimit -n {LIMITS['nofile']} "   # M-02: a limit
               f"&& ulimit -u {nproc} "
               "|| { echo 'alharazin: resource limits could not be set; refused' >&2; exit 125; }; "                     # that fails refuses
               "export TMPDIR=\"$ALH_SCRATCH\"; exec \"$@\"")
        exe = shutil.which(self.inner.argv[0]) or self.inner.argv[0]
        extra = [f"{self.config_env}={self.config_dir}"] if self.config_env and self.config_dir else []
        wrapped = ["/usr/bin/env", f"ALH_SCRATCH={os.path.join(os.path.realpath(root), 'scratch')}", *extra, "/usr/bin/sandbox-exec", "-f", prof,
                   "/bin/sh", "-c", lim, "alh-limits", exe] + self.inner.argv[1:]
        from .orchestrate import CommandAdapter
        one = CommandAdapter(wrapped, list(getattr(self.inner, "pass_env", []) or []), model=self.model or "", provider=self.provider or "",
                             name=self.name or "os-sandbox")      # a fresh adapter per invocation: nothing shared between parallel reviewers
        one.keep_home = getattr(self.inner, "keep_home", False)
        one.set_env, one.parse_reply = dict(getattr(self.inner, "set_env", None) or {}), getattr(self.inner, "parse_reply", None)
        return one.invoke(role, prompt, cwd, timeout)


def classify(adapter) -> str:
    """By construction, never by self-description (codex-ver1 M-01): os-sandbox only for this module's SeatbeltAdapter (its profile is
    generated here and checked at construction), container only for agentiso's ContainerAgentAdapter (pinned image, no network or an
    approved one, read-only mount). An adapter that merely sets isolation_class is trusted-host."""
    if type(adapter) is SeatbeltAdapter:
        return "os-sandbox"
    try:
        from .agentiso import ContainerAgentAdapter
    except ImportError:                       # pragma: no cover
        ContainerAgentAdapter = None
    if ContainerAgentAdapter is not None and type(adapter) is ContainerAgentAdapter:
        return "container"
    return "trusted-host"


def require(adapter_or_mode, required: bool) -> None:
    """Fail closed: with isolation required, anything not independently enforced is refused before it starts."""
    cls = adapter_or_mode if isinstance(adapter_or_mode, str) else classify(adapter_or_mode)
    if required and cls not in ENFORCED:
        raise PermissionError(f"reviewer isolation is required but this reviewer is '{cls}' (not independently enforced); "
                              "use the os-sandbox (macOS) or container (Docker) adapter")
