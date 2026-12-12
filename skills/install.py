#!/usr/bin/env python3
"""Install (or remove) the Alharazin Security agent skills in an agent host's skill folder. Stdlib only; no network; no API key; touches
nothing outside the four skill folders of the chosen target. One canonical copy of each skill is shipped; every host gets that same copy.

Locations (vendors' documentation; Claude Code/Codex fetched 2026-12-03, the others 2026-12-12, see acceptance/hardening/08-platforms/PLATFORM_SPECS.md):
  claude      .claude/skills                ~/.claude/skills
  codex       .agents/skills                ~/.agents/skills        (the shared folder; also read by Cursor, Copilot CLI, Gemini CLI,
  agents      .agents/skills                ~/.agents/skills         OpenCode, Devin Desktop, Junie and Antigravity at project scope)
  cursor      .cursor/skills                ~/.cursor/skills
  copilot     .github/skills                ~/.copilot/skills
  gemini      .gemini/skills                ~/.gemini/skills
  antigravity .agents/skills                ~/.gemini/config/skills
  opencode    .opencode/skills              ~/.config/opencode/skills
  devin       .devin/skills                 ~/.config/devin/skills  (Windsurf is now Devin Desktop)
  cline       .cline/skills                 ~/.cline/skills
  junie       .junie/skills                 ~/.junie/skills
Usage: install.py --agent <host>|all --scope user|project [--home DIR] [--repo DIR] [--force] [--dry-run] [--uninstall]
Existing skills are never overwritten without --force. --uninstall removes only folders identical to the packaged copy (a folder the user
edited is kept unless --force). `all` means claude + codex, as before."""
import argparse, os, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILLS = ("alharazin-security", "alharazin-security-engine", "alharazin-security-audit", "alharazin-security-workflows")
HOSTS = {"claude": (".claude/skills", ".claude/skills"), "codex": (".agents/skills", ".agents/skills"), "agents": (".agents/skills", ".agents/skills"),
         "cursor": (".cursor/skills", ".cursor/skills"), "copilot": (".github/skills", ".copilot/skills"), "gemini": (".gemini/skills", ".gemini/skills"),
         "antigravity": (".agents/skills", ".gemini/config/skills"), "opencode": (".opencode/skills", ".config/opencode/skills"),
         "devin": (".devin/skills", ".config/devin/skills"), "cline": (".cline/skills", ".cline/skills"), "junie": (".junie/skills", ".junie/skills")}
TARGETS = {k: v[0] for k, v in HOSTS.items()}          # project-scope paths (kept for callers of the old name)


def _no_link_between(base, dst):
    """Independent review: a symlinked ancestor such as `.agents/skills` would redirect writes and deletions to another installation."""
    cur = os.path.abspath(base)
    for comp in os.path.relpath(os.path.abspath(dst), cur).split(os.sep)[:-1]:
        cur = os.path.join(cur, comp)
        if os.path.islink(cur):
            raise SystemExit("refusing to work through a symlinked folder (resolve it yourself): " + cur)


def plan(agent, scope, home, repo):
    base = home if scope == "user" else repo
    out = []
    for a in (("claude", "codex") if agent == "all" else (agent,)):
        rel = HOSTS[a][1 if scope == "user" else 0]
        for s in SKILLS:
            dst = os.path.join(base, rel, s)
            _no_link_between(base, dst)
            out.append((os.path.join(HERE, s), dst))
    return out


def _same(a, b):
    def snap(root):
        out = {}
        for r, ds, fs in os.walk(root):
            ds[:] = [d for d in ds if d != "__pycache__"]
            for f in fs:
                if not f.endswith(".pyc"):
                    fp = os.path.join(r, f)
                    with open(fp, "rb") as fh:
                        out[os.path.relpath(fp, root)] = fh.read()
        return out
    return os.path.isdir(a) and os.path.isdir(b) and not os.path.islink(b) and snap(a) == snap(b)


def install(agent, scope, home, repo, force=False, dry=False):
    """Idempotent: a skill that is already installed and identical is left untouched; one that differs is never replaced without
    --force (it may be the user's own edit). Files outside the three skill folders are never read or written."""
    done = []
    for src, dst in plan(agent, scope, home, repo):
        if os.path.lexists(dst):
            if _same(src, dst):
                continue
            if not force:
                raise SystemExit("exists and differs from the packaged copy (use --force to replace): " + dst)
        if dry:
            done.append(dst); continue
        if os.path.lexists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst, symlinks=False, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        done.append(dst)
    return done


def uninstall(agent, scope, home, repo, force=False, dry=False):
    """Removes only the four skill folders, and only when they are identical to the packaged copy (or with --force)."""
    done = []
    for src, dst in plan(agent, scope, home, repo):
        if not os.path.lexists(dst):
            continue
        if os.path.islink(dst):
            raise SystemExit("refusing to remove a symlink (remove it yourself): " + dst)
        if not _same(src, dst) and not force:
            raise SystemExit("differs from the packaged copy, kept (use --force to remove anyway): " + dst)
        if not dry:
            shutil.rmtree(dst)
        done.append(dst)
    return done


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--agent", choices=tuple(HOSTS) + ("all",), required=True)
    p.add_argument("--scope", choices=("user", "project"), required=True)
    p.add_argument("--home", default=os.path.expanduser("~"))
    p.add_argument("--repo", default=os.getcwd())
    p.add_argument("--force", action="store_true"); p.add_argument("--dry-run", action="store_true"); p.add_argument("--uninstall", action="store_true")
    a = p.parse_args(argv)
    if a.uninstall:
        for d in uninstall(a.agent, a.scope, a.home, a.repo, a.force, a.dry_run):
            print(("would remove " if a.dry_run else "removed ") + d)
        return
    for d in install(a.agent, a.scope, a.home, a.repo, a.force, a.dry_run):
        print(("would install " if a.dry_run else "installed ") + d)


if __name__ == "__main__":
    main()
