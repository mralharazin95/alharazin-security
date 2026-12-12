"""`alharazin-security doctor`: a read-only readiness report for people (and host agents) who should not need to know what Docker, SARIF or a
scanner is. It inspects; it never installs, edits settings, starts a container with project data, or uses the network.
Every missing piece comes with a plain-language reason and the exact step that needs the USER'S approval; nothing is run for them."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from typing import Dict, List, Optional

from . import __version__, sandbox

SKILL_NAMES = ("alharazin-security", "alharazin-security-engine", "alharazin-security-audit", "alharazin-security-workflows")
# Former (SDI-Drift) skill folder names: an old install is reported as such, never silently ignored.
LEGACY_SKILL_NAMES = ("sdi-security", "sdi-drift", "sdi-drift-audit", "sdi-drift-workflows")
TARGETS = {"claude": ".claude/skills", "codex": ".agents/skills"}
SCANNERS = (("semgrep", "pattern scanner for code (recommended)"), ("bandit", "Python security scanner"),
            ("gitleaks", "secret scanner"), ("osv-scanner", "dependency vulnerability scanner"), ("pip-audit", "Python dependency scanner"))


def _tree_hash(path: str) -> str:
    h = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in sorted(files):
            if fn.endswith(".pyc"):
                continue
            fp = os.path.join(root, fn)
            h.update(os.path.relpath(fp, path).encode() + b"\0")
            with open(fp, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


def _version(exe: str, args=("--version",)) -> str:
    try:
        p = subprocess.run([exe, *args], capture_output=True, text=True, timeout=20)
        return (p.stdout or p.stderr).strip().splitlines()[0][:80] if (p.stdout or p.stderr).strip() else "version unknown"
    except (OSError, subprocess.SubprocessError):
        return "version could not be read"


def packaged_skills_dir() -> Optional[str]:
    """Skills that ship next to the source tree (repo or plugin checkout). A pip install carries none: reported, not guessed."""
    here = os.path.dirname(os.path.abspath(__file__))
    cand = os.path.join(os.path.dirname(here), "skills")
    return cand if os.path.isdir(os.path.join(cand, "alharazin-security")) else None


def check(home: Optional[str] = None, repo: Optional[str] = None, docker_binary: str = "docker", system: Optional[str] = None) -> Dict:
    home = home or os.path.expanduser("~")
    repo = repo or os.getcwd()
    system = system or platform.system()
    items: List[Dict] = []

    def add(name, status, detail, needs_approval=None, required=False):
        items.append({"name": name, "status": status, "detail": detail, "required": required,
                      **({"needs_your_approval": needs_approval} if needs_approval else {})})

    ok = sys.version_info >= (3, 9)
    add("python", "ok" if ok else "missing", f"Python {platform.python_version()} (3.9 or newer is needed)", required=True)
    add("alharazin-security", "ok", f"engine version {__version__}", required=True)
    add("git", "ok" if shutil.which("git") else "missing",
        _version("git") if shutil.which("git") else "git is needed to compare code before and after a change", required=True)
    why = sandbox.docker_works(docker_binary)
    if why is None:
        add("docker", "ok", "Docker answers. Test commands, scanners and a repair agent can run in a locked-down container.")
    else:
        add("docker", "missing",
            "Docker is not usable (%s). Without it nothing can be CONFIRMED as a vulnerability and repairs cannot be isolated: audits still "
            "run, findings stay 'needs validation', and repairs are refused or labelled unsandboxed." % why,
            needs_approval="installing and starting Docker Desktop (macOS) or Docker Engine (Linux) is a system change that only you can approve")
    found = []
    for exe, what in SCANNERS:
        if shutil.which(exe):
            found.append(exe); add(exe, "ok", f"{what}: {_version(exe)}")
        else:
            add(exe, "optional-missing", f"{what}: not installed. The audit still works from code reading; scanner coverage will be marked as absent.",
                needs_approval=f"installing {exe} (for example with your package manager)" if exe == "semgrep" else None)
    # installed skills (both hosts, both scopes) and their integrity against the packaged copy
    src = packaged_skills_dir()
    for host, rel in TARGETS.items():
        for scope, base in (("user", home), ("project", repo)):
            d = os.path.join(base, rel)
            for n in LEGACY_SKILL_NAMES:
                if os.path.isdir(os.path.join(d, n)):
                    add(f"skill:{host}:{scope}:{n}", "legacy",
                        "installed under the former SDI-Drift name; it still works through the deprecated `sdi-drift` command. "
                        "Install the Alharazin Security skills and remove this folder when you are ready")
            present = [n for n in SKILL_NAMES if os.path.isdir(os.path.join(d, n))]
            if not present:
                continue
            for n in present:
                if src and os.path.isdir(os.path.join(src, n)):
                    same = _tree_hash(os.path.join(d, n)) == _tree_hash(os.path.join(src, n))
                    add(f"skill:{host}:{scope}:{n}", "ok" if same else "modified",
                        "matches the packaged copy" if same else "differs from the packaged copy (edited or out of date); re-install only if you did not change it on purpose")
                else:
                    add(f"skill:{host}:{scope}:{n}", "present", "installed (no packaged copy here to compare with)")
    if not any(i["name"].startswith("skill:") for i in items):
        add("skills", "missing", "no Alharazin Security skills are installed for Claude Code or Codex. Installing them copies a few text files into the skills folder of your choice.",
            needs_approval="copying the skill files into ~/.claude/skills or ~/.agents/skills (or the project's equivalent)")
    blockers = [i["name"] for i in items if i["required"] and i["status"] != "ok"]
    caps = {
        "audit_read_only": not blockers,
        "confirm_vulnerabilities": why is None,
        "isolated_repair": why is None,
        "scanner_assisted": bool(found),
    }
    summary = ("Ready for audits." if caps["audit_read_only"] else "Not ready: required tools are missing.") + \
        (" Findings can be confirmed and repairs isolated." if why is None else " Findings cannot be confirmed and repairs cannot be isolated until Docker works.") + \
        ("" if found else " No scanner is installed, so scanner coverage will be reported as absent.")
    return {"schema": "sdi-doctor/1", "system": system, "engine_version": __version__, "read_only": True, "capabilities": caps,
            "items": items, "summary": summary, "release_status": "NO-GO (this tool is under development; a readiness report is not a security assessment)"}


def render_text(rep: Dict) -> str:
    sym = {"ok": "[ok]", "present": "[ok]", "missing": "[MISSING]", "optional-missing": "[optional]", "modified": "[CHECK]", "legacy": "[CHECK]"}
    out = [f"Alharazin Security readiness ({rep['system']}, engine {rep['engine_version']})", ""]
    for i in rep["items"]:
        out.append(f"{sym.get(i['status'], '[?]'):10} {i['name']}: {i['detail']}")
        if i.get("needs_your_approval"):
            out.append(f"{'':10} needs your approval: {i['needs_your_approval']}")
    out += ["", rep["summary"], "This report only looked. Nothing was installed or changed.", "Status: " + rep["release_status"]]
    return "\n".join(out) + "\n"


def run(argv=None) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="alharazin-security doctor", description=__doc__.split("\n")[0])
    p.add_argument("--json", action="store_true"); p.add_argument("--home"); p.add_argument("--repo")
    a = p.parse_args(argv)
    rep = check(home=a.home, repo=a.repo)
    sys.stdout.write(json.dumps(rep, indent=1) + "\n" if a.json else render_text(rep))
    return 0 if rep["capabilities"]["audit_read_only"] else 1
