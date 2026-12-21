"""git on an untrusted target repository, and the environment of child processes that may start git there (D-Q2).

The configuration of a target (.git/config, config.worktree and the files they include) can name programs that git starts even during a
read: core.fsmonitor, hooks (hooks/ and, since git 2.54, `hook.<name>.command`, which core.hooksPath does not stop), filter drivers
(clean/smudge/process) and diff drivers (textconv/command) named by attributes, merge drivers, diff.external. Every git process the engine
starts outside the repair trusted context (repair.run_git, which never reads the repository configuration), and every scanner, test or
agent child that may start git itself (semgrep lists files with git), gets its environment from `env()`:
  - fixed overrides through GIT_CONFIG_COUNT/GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n (git >= 2.31). That is the command scope, above every
    configuration file and include, and it is inherited by child processes, which `-c` is not. Key and value stay apart, so a driver
    name containing "=" cannot escape the override as it can with `-c`.
  - the drivers and config hooks the repository or worktree scope names, listed with `git config --list --show-scope` (includes
    followed), each turned off: driver command "" (an empty filter does not run; an empty diff/merge command makes git fail, never run
    anything), filter.<name>.required=false, hook.<name>.enabled=false. Drivers of the global and system configuration are the user's.
`argv()` adds --no-ext-diff --no-textconv --no-color to diff, log and show, so the engine's own diffs neither run nor need a driver.
An older git ignores GIT_CONFIG_COUNT, so `env()` refuses below 2.31 (GitRefused); `run()` has a default timeout.
Not covered: a child boxed in Docker (repair `--sandbox`) gets only the docker client environment; a git inside the image reads the
repository configuration of the mounted tree. That run is contained by the box (no network, scanner tree read-only, non-root user), not by
these overrides.
Approach adapted from cloudflare/security-audit-skill@15939b9 safe-git.cjs (MIT)."""
from __future__ import annotations

import functools
import os
import re
import subprocess
from typing import Dict, List, Mapping, Optional

FIXED = (("core.fsmonitor", "false"), ("core.hooksPath", os.devnull), ("core.untrackedCache", "false"), ("log.showSignature", "false"),
         ("commit.gpgSign", "false"), ("tag.gpgSign", "false"), ("submodule.recurse", "false"), ("protocol.ext.allow", "never"),
         ("credential.helper", ""), ("core.pager", "cat"), ("advice.graftFileDeprecated", "false"))
# A5 (architecture review 0.6.0): refs/replace/* and info/grafts swap the content git reads for an object id, so a review could record one
# commit and read another's tree. Neither is followed: GIT_NO_REPLACE_OBJECTS (replace refs) and GIT_GRAFT_FILE pointing at the empty
# device (git >= 2.31 still reads info/grafts with replace refs off; a shallow clone's boundary comes from .git/shallow and is kept).
FIXED_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": "cat", "GIT_NO_REPLACE_OBJECTS": "1",
             "GIT_GRAFT_FILE": os.devnull}
_DROP_ENV = ("GIT_EXTERNAL_DIFF",)
_DRIVER = re.compile(r"(filter|diff|merge|hook)\.(.*)\.(clean|smudge|process|required|textconv|command|driver|event|enabled)", re.S)
_OFF = {"filter": (("clean", ""), ("smudge", ""), ("process", ""), ("required", "false")), "diff": (("textconv", ""), ("command", "")),
        "merge": (("driver", ""),), "hook": (("enabled", "false"),)}
_NO_DRIVERS = ["--no-ext-diff", "--no-textconv", "--no-color"]
LIST_TIMEOUT = 30                                       # an include.path naming a FIFO blocks git: refuse instead of hanging
RUN_TIMEOUT = 600                                       # default for run(): a git call never waits forever
MIN_GIT = (2, 31)                                       # GIT_CONFIG_COUNT


class GitRefused(subprocess.SubprocessError):
    """The repository configuration could not be listed in time, so its programs could not be turned off; git is not run."""


def _add(env: Dict[str, str], pairs) -> None:
    n = env.get("GIT_CONFIG_COUNT", "")
    n = int(n) if n.isdigit() else 0
    for k, v in pairs:
        env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"] = k, v
        n += 1
    env["GIT_CONFIG_COUNT"] = str(n)


def _repo_overrides(cwd: str, env: Dict[str, str]) -> List[tuple]:
    try:
        r = subprocess.run(["git", "config", "--list", "-z", "--show-scope"], cwd=cwd, env=env, capture_output=True,
                           stdin=subprocess.DEVNULL, timeout=LIST_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise GitRefused(f"git did not list the configuration of {cwd} within {LIST_TIMEOUT}s (an include.path can name a FIFO); "
                         "not running git there") from None
    except OSError:
        return []                                       # no git: nothing that reads the repository configuration can start either
    if r.returncode != 0:
        return []                                       # an unreadable configuration makes every git command there fail as well
    items = r.stdout.decode("utf-8", "surrogateescape").split("\0")
    names, out = set(), []
    for scope, item in zip(items[0::2], items[1::2]):
        if scope in ("global", "system", "command"):
            continue
        key = item.split("\n", 1)[0]
        m = _DRIVER.fullmatch(key)
        if m:
            names.add((m.group(1), m.group(2)))
        elif key == "diff.external":                    # only when the repository sets it: "" would break every plain `git diff`
            out.append(("diff.external", ""))
    for sec, name in sorted(names):
        out += [(f"{sec}.{name}.{k}", v) for k, v in _OFF[sec]]
    return out


@functools.lru_cache(maxsize=None)
def _git_version() -> Optional[tuple]:
    """(major, minor) of the git on PATH; None when there is no git (then nothing can read a repository configuration); (0, 0) when git
    runs but its version cannot be read."""
    try:
        r = subprocess.run(["git", "--version"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=LIST_TIMEOUT)
    except OSError:
        return None
    except subprocess.SubprocessError:
        return (0, 0)
    m = re.search(r"(\d+)\.(\d+)", r.stdout or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def env(cwd: Optional[str] = None, base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Environment for git, or for a child that may run git, in `cwd` (base: os.environ). Without `cwd` only the fixed overrides apply.
    Raises GitRefused when the git on PATH is older than 2.31: it would ignore every override below."""
    v = _git_version()
    if v is not None and v < MIN_GIT:
        raise GitRefused(f"git {'.'.join(map(str, v)) if v != (0, 0) else '(version unreadable)'} is older than 2.31: it ignores "
                         "GIT_CONFIG_COUNT, so the programs a repository configuration names (hooks, fsmonitor, filter and diff drivers) "
                         "cannot be turned off; refusing to run git or a child that may run git. Install git 2.31 or newer")
    e = {k: v for k, v in (os.environ if base is None else base).items() if k not in _DROP_ENV}
    e.update(FIXED_ENV)
    _add(e, FIXED)
    if cwd and os.path.isdir(cwd):
        _add(e, _repo_overrides(cwd, e))
    return e


def argv(args: List[str]) -> List[str]:
    """["git", *args], with the driver flags after the subcommand when it is diff, log or show (leading -c/-C pairs are skipped)."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-c", "-C") else 1
    if i < len(args) and args[i] in ("diff", "log", "show"):
        return ["git"] + args[:i + 1] + _NO_DRIVERS + args[i + 1:]
    return ["git"] + list(args)


def run(args: List[str], cwd: str, base_env: Optional[Mapping[str, str]] = None, **kw) -> subprocess.CompletedProcess:
    """subprocess.run of git `args` in `cwd` with the overrides above (stdin defaults to /dev/null, timeout to RUN_TIMEOUT)."""
    kw.setdefault("stdin", subprocess.DEVNULL)
    kw.setdefault("timeout", RUN_TIMEOUT)
    return subprocess.run(argv(args), cwd=cwd, env=env(cwd, base_env), **kw)
