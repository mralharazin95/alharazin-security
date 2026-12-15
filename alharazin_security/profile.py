"""`alharazin-security profile`: read-only project profile (languages, frameworks, package managers, scanners, test commands, Git state)
and a proposed `fix` configuration with every assumption stated. It reads files and asks git and `docker info`; it never runs the
project's code, installs anything, uses the network or writes a file. The proposal is not applied: a person approves it first."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from typing import Callable, Dict, List, Optional

from .doctor import SCANNERS
from .provenance import git_head
from . import sandbox, safegit

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", "dist", "build", "sdi-drift-out", "vendor", "target", ".mypy_cache"}
MAX_FILES = 20000  # ponytail: hard cap on the walk; a monorepo past it is profiled from a sample and says so
EXT = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript",
       ".tsx": "typescript", ".go": "go", ".rb": "ruby", ".java": "java", ".kt": "kotlin", ".rs": "rust", ".php": "php", ".cs": "csharp",
       ".swift": "swift", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp"}
# root marker file -> package manager (checked in order; a lock file wins over the generic manifest)
MANAGERS = [("poetry.lock", "poetry"), ("uv.lock", "uv"), ("Pipfile", "pipenv"), ("requirements.txt", "pip"), ("pyproject.toml", "pip"),
            ("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("package-lock.json", "npm"), ("package.json", "npm"), ("go.mod", "go"),
            ("Cargo.toml", "cargo"), ("Gemfile", "bundler"), ("pom.xml", "maven"), ("build.gradle", "gradle"), ("build.gradle.kts", "gradle"),
            ("composer.json", "composer")]
FRAMEWORKS = {"django", "flask", "fastapi", "starlette", "tornado", "aiohttp", "pyramid",
              "express", "next", "react", "vue", "@angular/core", "koa", "fastify", "@nestjs/core", "svelte"}
LOCAL_RULESETS = (".semgrep.yml", ".semgrep.yaml", ".semgrep")


def _read(path: str, limit: int = 1 << 20) -> str:
    from .adapters import _read_manifest              # O_NOFOLLOW, regular files only (a FIFO never blocks, D-Q3), 1 MiB cap
    return (_read_manifest(path) or "")[:limit]


def _walk(repo: str):
    counts: Dict[str, int] = {}
    n, truncated = 0, False
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d)))
        for fn in files:
            n += 1
            if n > MAX_FILES:
                return counts, True
            lang = EXT.get(os.path.splitext(fn)[1].lower())
            if lang:
                counts[lang] = counts.get(lang, 0) + 1
    return counts, truncated


def _deps(repo: str) -> set:
    names = set()
    pkg = _read(os.path.join(repo, "package.json"))
    if pkg:
        try:
            d = json.loads(pkg)
            for k in ("dependencies", "devDependencies"):
                names |= {x.lower() for x in (d.get(k) or {})}
        except ValueError:
            pass
    text = " ".join(_read(os.path.join(repo, f)) for f in ("pyproject.toml", "requirements.txt", "Pipfile")).lower()
    names |= {w for w in re.findall(r"[a-z0-9_.@/-]+", text)}
    return names


def _branch(repo: str) -> str:
    try:
        r = safegit.run(["symbolic-ref", "--short", "-q", "HEAD"], repo, capture_output=True, text=True, timeout=20)
        return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _test_commands(repo: str, langs: Dict[str, int], deps: set) -> List[Dict[str, str]]:
    out = []
    if "python" in langs:
        pyproject = _read(os.path.join(repo, "pyproject.toml"))
        if "pytest" in deps or os.path.exists(os.path.join(repo, "pytest.ini")) or os.path.exists(os.path.join(repo, "conftest.py")) \
                or "[tool.pytest" in pyproject:
            out.append({"cmd": "python3 -m pytest -q", "why": "pytest is declared or configured"})
        else:
            for d in ("tests", "test"):
                td = os.path.join(repo, d)
                if os.path.isdir(td) and any(f.startswith("test") and f.endswith(".py") for f in os.listdir(td)):
                    out.append({"cmd": f"python3 -m unittest discover -s {d} -q", "why": f"{d}/test*.py exists and no pytest is declared"})
                    break
    pkg = _read(os.path.join(repo, "package.json"))
    if pkg:
        try:
            t = ((json.loads(pkg).get("scripts") or {}).get("test") or "")
        except ValueError:
            t = ""
        if t and "no test specified" not in t:
            out.append({"cmd": "npm test", "why": f"package.json scripts.test is {t!r}"})
    if os.path.exists(os.path.join(repo, "go.mod")):
        out.append({"cmd": "go test ./...", "why": "go.mod exists"})
    if os.path.exists(os.path.join(repo, "Cargo.toml")):
        out.append({"cmd": "cargo test", "why": "Cargo.toml exists"})
    return out


def profile(repo: str, which: Callable[[str], Optional[str]] = shutil.which, docker: Callable[[], Optional[str]] = sandbox.docker_works) -> Dict:
    repo = os.path.realpath(repo)
    langs, truncated = _walk(repo)
    langs = dict(sorted(langs.items(), key=lambda kv: -kv[1]))
    managers = []
    for marker, mgr in MANAGERS:
        if os.path.exists(os.path.join(repo, marker)) and mgr not in managers:
            if mgr == "pip" and any(m in managers for m in ("poetry", "uv", "pipenv")):
                continue
            if mgr == "npm" and any(m in managers for m in ("pnpm", "yarn")):
                continue
            managers.append(mgr)
    if "pip" in managers and "[tool.poetry" in _read(os.path.join(repo, "pyproject.toml")):
        managers[managers.index("pip")] = "poetry"
    deps = _deps(repo)
    frameworks = sorted(FRAMEWORKS & deps)
    scanners = {exe: bool(which(exe)) for exe, _ in SCANNERS}
    tests = _test_commands(repo, langs, deps)
    head, dirty = git_head(repo)
    git = {"is_repo": bool(head), "head": head or None, "branch": _branch(repo) or None if head else None, "dirty": dirty}
    docker_why = docker()

    assumptions = ["Detection reads marker files at the project root and file extensions only; nothing was executed.",
                   "Dependency and framework names come from manifest text; versions and transitive dependencies are not resolved."]
    blockers = []
    ruleset = next((r for r in LOCAL_RULESETS if os.path.exists(os.path.join(repo, r))), None)
    scan_cmd = None
    if scanners.get("semgrep") and ruleset:
        scan_cmd = f"semgrep scan --config {ruleset} --sarif --metrics=off --disable-version-check -o {{out}} {{src}}"
        assumptions.append(f"Scanner: Semgrep with the project's local ruleset {ruleset}; registry rulesets (auto, p/..., r/...) need the network and are never proposed.")
    elif scanners.get("semgrep"):
        assumptions.append("Semgrep is installed but the project has no local ruleset (.semgrep.yml or .semgrep/); a registry ruleset needs the network, so no scan command is proposed.")
        blockers.append("no scanner command: add a pinned local Semgrep ruleset")
    else:
        blockers.append("no scanner command: Semgrep is not installed")
    if tests:
        assumptions.append(f"Test command: {tests[0]['cmd']} ({tests[0]['why']}). It will run inside the container, never on the host.")
    else:
        blockers.append("no test command detected")
    if docker_why is not None:
        blockers.append(f"Docker is not usable ({docker_why}); the proposal keeps sandbox=docker and fails closed rather than running unsandboxed")
    if not git["is_repo"]:
        blockers.append("not a git repository: repairs need a commit to branch from")
    elif dirty:
        assumptions.append("The working tree has uncommitted changes; a repair branches from HEAD and does not include them.")
    if truncated:
        assumptions.append(f"More than {MAX_FILES} files: languages were counted from the first {MAX_FILES} only.")
    cfg = {"repo": repo, "scan_cmd": scan_cmd, "test_cmd": tests[0]["cmd"] if tests else None, "agent_cmd": None,
           "sandbox": "docker", "sandbox_scope": "all", "agent_network": "none", "max_rounds": 1}
    assumptions.append("agent_cmd is left empty: the repair agent is the owner's choice and is never guessed.")
    return {"schema": "sdi-profile/1", "read_only": True, "repo": repo, "languages": langs, "frameworks": frameworks, "package_managers": managers,
            "scanners": scanners, "test_commands": tests, "git": git, "docker": {"usable": docker_why is None, "reason": docker_why or ""},
            "proposed_config": cfg, "assumptions": assumptions, "blockers": blockers, "ready": not blockers, "approval_required": True}


def render_text(p: Dict) -> str:
    g = p["git"]
    out = [f"Alharazin Security project profile: {p['repo']}", "",
           "languages: " + (", ".join(f"{k} ({v})" for k, v in p["languages"].items()) or "none detected"),
           "frameworks: " + (", ".join(p["frameworks"]) or "none detected"),
           "package managers: " + (", ".join(p["package_managers"]) or "none detected"),
           "scanners installed: " + (", ".join(k for k, v in p["scanners"].items() if v) or "none"),
           "tests: " + ("; ".join(c["cmd"] for c in p["test_commands"]) or "none detected"),
           "git: " + (f"{g['branch'] or '(detached)'} @ {g['head'][:12]}" + (" (dirty)" if g["dirty"] else "") if g["is_repo"] else "not a repository"),
           "docker: " + ("usable" if p["docker"]["usable"] else "not usable: " + p["docker"]["reason"]), "",
           "Proposed configuration (NOT applied; needs your approval):"]
    out += [f"  {k}: {v}" for k, v in p["proposed_config"].items()]
    out += ["", "Assumptions:"] + [f"  - {a}" for a in p["assumptions"]]
    out += ["", "Blockers:"] + ([f"  - {b}" for b in p["blockers"]] or ["  - none"])
    out += ["", "This report only looked. Nothing was run, installed or changed."]
    return "\n".join(out) + "\n"


def run(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="alharazin-security profile", description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default="."); ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    p = profile(a.repo)
    sys.stdout.write(json.dumps(p, indent=1) + "\n" if a.json else render_text(p))
    return 0
