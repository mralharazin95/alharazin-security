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


_NF = getattr(os, "O_NOFOLLOW", 0)
_DIR = getattr(os, "O_DIRECTORY", 0)


def _open_parent(base, dst, create):
    """RR-12: a descriptor for dst's parent, opened one component at a time from `base` with O_NOFOLLOW, so a folder swapped for a symlink
    after the plan was checked makes the operation fail instead of redirecting it. Missing folders are created (install) through the fd."""
    if create:
        os.makedirs(os.path.abspath(base), exist_ok=True)      # the home or repository the operator named
    fd = os.open(os.path.abspath(base), os.O_RDONLY | _DIR)
    try:
        for comp in os.path.relpath(os.path.abspath(dst), os.path.abspath(base)).split(os.sep)[:-1]:
            try:
                nfd = os.open(comp, os.O_RDONLY | _DIR | _NF, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(comp, 0o755, dir_fd=fd)
                nfd = os.open(comp, os.O_RDONLY | _DIR | _NF, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _copy_into(src, pfd, name):
    """Copy the packaged skill `src` into a NEW folder `name` under the parent fd. Every create is relative to an fd we opened; nothing is
    followed. Python caches are skipped."""
    os.mkdir(name, 0o755, dir_fd=pfd)
    stack = [(src, os.open(name, os.O_RDONLY | _DIR | _NF, dir_fd=pfd))]
    try:
        while stack:
            sdir, dfd = stack.pop()
            try:
                for e in sorted(os.scandir(sdir), key=lambda x: x.name):
                    if e.name == "__pycache__" or e.name.endswith(".pyc") or e.is_symlink():
                        continue
                    if e.is_dir():
                        os.mkdir(e.name, 0o755, dir_fd=dfd)
                        stack.append((e.path, os.open(e.name, os.O_RDONLY | _DIR | _NF, dir_fd=dfd)))
                    else:
                        with open(e.path, "rb") as fh:
                            data = fh.read()
                        mode = 0o755 if os.stat(e.path).st_mode & 0o111 else 0o644
                        ofd = os.open(e.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NF, mode, dir_fd=dfd)
                        with os.fdopen(ofd, "wb") as out:
                            out.write(data)
            finally:
                os.close(dfd)
    except BaseException:
        for _, fd in stack:
            os.close(fd)
        raise


def _snap_fd(dfd):
    """{relative path: bytes} of the folder held open as `dfd`, read without following any symlink; a symlink or non-regular file maps to
    None (never equal to the package). Reads never block on a FIFO."""
    import stat as _st
    out = {}
    for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for f in files:
            if f.endswith(".pyc"):
                continue
            rel = os.path.normpath(os.path.join(root, f))
            try:
                fd = os.open(f, os.O_RDONLY | _NF | getattr(os, "O_NONBLOCK", 0), dir_fd=rfd)
            except OSError:
                out[rel] = None
                continue
            with os.fdopen(fd, "rb") as fh:
                out[rel] = fh.read() if _st.S_ISREG(os.fstat(fh.fileno()).st_mode) else None
    return out


def _snap_pkg(src):
    out = {}
    for r, ds, fs in os.walk(src):
        ds[:] = [d for d in ds if d != "__pycache__"]
        for f in fs:
            if not f.endswith(".pyc"):
                with open(os.path.join(r, f), "rb") as fh:
                    out[os.path.relpath(os.path.join(r, f), src)] = fh.read()
    return out


def _rm_fd(pfd, name, expect=None):
    """Remove folder `name` under the parent fd bottom-up through descriptors (symlinks are unlinked, never followed). With `expect`
    (st_dev, st_ino), the folder is first opened and checked to be exactly that directory, and its contents are removed through that
    descriptor, so a folder swapped in under the same name is never touched."""
    dfd = os.open(name, os.O_RDONLY | _DIR | _NF, dir_fd=pfd)
    try:
        st = os.fstat(dfd)
        if expect is not None and (st.st_dev, st.st_ino) != expect:
            raise SystemExit("refusing to remove: the folder was replaced: " + name)
        for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, topdown=False):
            for f in files:
                os.unlink(f, dir_fd=rfd)
            for d in dirs:
                try:
                    os.rmdir(d, dir_fd=rfd)
                except NotADirectoryError:
                    os.unlink(d, dir_fd=rfd)
    finally:
        os.close(dfd)
    cur = os.lstat(name, dir_fd=pfd)
    if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
        raise SystemExit("refusing to remove: the folder was replaced: " + name)
    os.rmdir(name, dir_fd=pfd)


def _ino(pfd, name):
    st = os.lstat(name, dir_fd=pfd)
    return (st.st_dev, st.st_ino)


def _tmpname(dst, tag):
    import secrets
    return f".{os.path.basename(dst)}.{tag}-{secrets.token_hex(6)}"


def install(agent, scope, home, repo, force=False, dry=False):
    """Idempotent: a skill that is already installed and identical is left untouched; one that differs is never replaced without
    --force (it may be the user's own edit). Files outside the skill folders are never read or written. RR-12: the new copy is built in a
    fresh hidden folder through descriptors and renamed into place atomically; a replaced copy is renamed aside first and then removed."""
    base = home if scope == "user" else repo
    done = []
    for src, dst in plan(agent, scope, home, repo):
        if os.path.lexists(dst):
            if _same(src, dst):
                continue
            if not force:
                raise SystemExit("exists and differs from the packaged copy (use --force to replace): " + dst)
        if dry:
            done.append(dst); continue
        pfd = _open_parent(base, dst, create=True)
        try:
            name, stage = os.path.basename(dst), _tmpname(dst, "new")
            _copy_into(src, pfd, stage)
            new_id = _ino(pfd, stage)
            old = old_id = None
            try:
                old_id = _ino(pfd, name)
            except FileNotFoundError:
                pass
            if old_id is not None and not force:      # something appeared since the check: never replace it without --force (H2)
                _rm_fd(pfd, stage, new_id)
                raise SystemExit("exists and differs from the packaged copy (appeared during install; use --force): " + dst)
            if old_id is not None:
                old = _tmpname(dst, "old")
                os.rename(name, old, src_dir_fd=pfd, dst_dir_fd=pfd)
            try:
                os.rename(stage, name, src_dir_fd=pfd, dst_dir_fd=pfd)
                if _ino(pfd, name) != new_id:
                    raise SystemExit("refusing: the published folder is not the one just built: " + dst)
            except BaseException:
                if old:                                # put the previous installation back (M8), only if it is still the same folder
                    try:
                        if _ino(pfd, old) == old_id and not os.path.lexists(os.path.join(base, os.path.relpath(dst, base))):
                            os.rename(old, name, src_dir_fd=pfd, dst_dir_fd=pfd)
                    except OSError:
                        pass
                raise
            if old:
                _rm_fd(pfd, old, old_id)
        finally:
            os.close(pfd)
        done.append(dst)
    return done


def uninstall(agent, scope, home, repo, force=False, dry=False):
    """Removes only the four skill folders, and only when they are identical to the packaged copy (or with --force). RR-12: the folder is
    renamed aside under a descriptor-held parent and compared THERE, so what is compared is what is removed; a differing one is put back."""
    base = home if scope == "user" else repo
    done = []
    for src, dst in plan(agent, scope, home, repo):
        if not os.path.lexists(dst):
            continue
        if os.path.islink(dst):
            raise SystemExit("refusing to remove a symlink (remove it yourself): " + dst)
        if not _same(src, dst) and not force:
            raise SystemExit("differs from the packaged copy, kept (use --force to remove anyway): " + dst)
        if not dry:
            pfd = _open_parent(base, dst, create=False)
            try:
                name, aside = os.path.basename(dst), _tmpname(dst, "rm")
                st = os.lstat(name, dir_fd=pfd)
                import stat as _st
                if not _st.S_ISDIR(st.st_mode):
                    raise SystemExit("refusing to remove: no longer a folder: " + dst)
                moved_id = _ino(pfd, name)
                os.rename(name, aside, src_dir_fd=pfd, dst_dir_fd=pfd)
                try:
                    afd = os.open(aside, os.O_RDONLY | _DIR | _NF, dir_fd=pfd)
                    try:
                        aid = (os.fstat(afd).st_dev, os.fstat(afd).st_ino)
                        same = force or _snap_fd(afd) == _snap_pkg(src)   # compare exactly the folder that will be removed (H3)
                    finally:
                        os.close(afd)
                    if not same:
                        raise SystemExit("changed while being removed, kept: " + dst)
                    _rm_fd(pfd, aside, aid)
                except BaseException:
                    try:                               # never strand the installation under a hidden name (M8), and never publish
                        if _ino(pfd, aside) == moved_id:   # a folder swapped in under that name: only the one we moved goes back
                            os.rename(aside, name, src_dir_fd=pfd, dst_dir_fd=pfd)
                    except OSError:
                        pass
                    raise
            finally:
                os.close(pfd)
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
