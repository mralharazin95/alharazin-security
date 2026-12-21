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
  antigravity .agents/skills                ~/.gemini/config/skills  (alias: agy)
  opencode    .opencode/skills              ~/.config/opencode/skills
  devin       .devin/skills                 ~/.config/devin/skills  (Windsurf is now Devin Desktop)
  cline       .cline/skills                 ~/.cline/skills
  junie       .junie/skills                 ~/.junie/skills
  omp         (user scope only)             ~/.omp/agent/skills     (Pi / oh-my-pi; path from cloudflare/security-audit-skill README
                                                                       ff8913c, no vendor page cited: UNVERIFIED; no project path is documented)
Usage: install.py --agent <host>|all --scope user|project [--home DIR] [--repo DIR] [--profile full|lite] [--force] [--dry-run]
                  [--update] [--uninstall] [--check]
--profile lite installs only the entry skill (alharazin-security): a conversational audit needs nothing else and no Python, Docker,
scanner or SARIF knowledge from the user. --update replaces an installed skill only when its content is exactly a version this project
shipped (digests in known-versions.json); a skill the user edited is kept. --check prints what
is ready and what each missing piece limits; it installs nothing.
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
USER_ONLY = {"omp": ".omp/agent/skills"}               # hosts with a documented user folder only
ALIASES = {"agy": "antigravity"}                       # the Antigravity CLI binary name
PROFILES = {"full": SKILLS, "lite": ("alharazin-security",)}


def _rel(agent, scope):
    agent = ALIASES.get(agent, agent)
    if agent in USER_ONLY:
        if scope != "user":
            raise SystemExit(f"{agent}: only --scope user is documented (~/{USER_ONLY[agent]}); no project folder is known")
        return USER_ONLY[agent]
    return HOSTS[agent][1 if scope == "user" else 0]


def _no_link_between(base, dst):
    """Independent review: a symlinked ancestor such as `.agents/skills` would redirect writes and deletions to another installation."""
    cur = os.path.abspath(base)
    for comp in os.path.relpath(os.path.abspath(dst), cur).split(os.sep)[:-1]:
        cur = os.path.join(cur, comp)
        if os.path.islink(cur):
            raise SystemExit("refusing to work through a symlinked folder (resolve it yourself): " + cur)


def plan(agent, scope, home, repo, profile="full"):
    base = home if scope == "user" else repo
    out = []
    for a in (("claude", "codex") if agent == "all" else (agent,)):
        rel = _rel(a, scope)
        for s in PROFILES[profile]:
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
    """{relative path: bytes} of the folder held open as `dfd`, read without following any symlink. A symlink, non-regular or hard-linked
    file, anything unreadable, a stray .pyc, or anything but compiled .pyc files inside __pycache__ maps to None (never equal to the
    package), so such a folder is never removed as "shipped" (codex-ver1 M-27). Reads never block on a FIFO."""
    import stat as _st
    out = {}

    def bad(err):                                        # a traversal error is never silently skipped
        out[os.path.normpath(getattr(err, "filename", None) or "<unreadable>")] = None
    for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, onerror=bad):
        cache = os.path.basename(os.path.normpath(root)) == "__pycache__"
        for d in list(dirs):
            if _st.S_ISLNK(os.lstat(d, dir_fd=rfd).st_mode):      # fwalk lists directory links but never enters them (codex-orch2 IN-03)
                out[os.path.normpath(os.path.join(root, d))] = None
                dirs.remove(d)
            elif cache:
                out[os.path.normpath(os.path.join(root, d))] = None   # nothing but .pyc files belongs in a cache folder
        for f in files:
            rel = os.path.normpath(os.path.join(root, f))
            try:
                fd = os.open(f, os.O_RDONLY | _NF | getattr(os, "O_NONBLOCK", 0), dir_fd=rfd)
            except OSError:
                out[rel] = None
                continue
            with os.fdopen(fd, "rb") as fh:
                st = os.fstat(fh.fileno())
                ok = _st.S_ISREG(st.st_mode) and st.st_nlink == 1
                if cache and f.endswith(".pyc") and ok:
                    continue                             # Python's own compiled cache: not part of the comparison
                if cache or f.endswith(".pyc") or not ok:
                    out[rel] = None
                    continue
                out[rel] = fh.read()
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


def _digest(snap):
    """Unambiguous content digest (IN-02): versioned, every entry length-prefixed (path, type, content length, content hash)."""
    import hashlib
    h = hashlib.sha256(b"alharazin-skill-digest/2\0")
    for k in sorted(snap):
        pb = k.replace(os.sep, "/").encode("utf-8", "surrogateescape")
        v = snap[k]
        h.update(len(pb).to_bytes(8, "big") + pb)
        if v is None:
            h.update(b"N")
        else:
            h.update(b"F" + len(v).to_bytes(8, "big") + hashlib.sha256(v).digest())
    return h.hexdigest()


def known_versions():
    """skill -> digests of every packaged version that was ever shipped (skills/known-versions.json, generated from git history)."""
    import json
    try:
        with open(os.path.join(HERE, "known-versions.json"), encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return {}
    return {k: set(v) for k, v in d.get("skills", {}).items()} if isinstance(d, dict) else {}


def update(agent, scope, home, repo, profile="full", dry=False):
    """Install missing skills; replace an installed one only when its content is exactly a version this project shipped (it was not
    edited). The installed folder is renamed aside through the parent descriptor and THAT folder is checked, so what is checked is what is
    replaced; anything else is put back and reported (IN-01, IN-03). Nothing is written outside the skill folders."""
    import stat as _st
    base = home if scope == "user" else repo
    pkg_cache = {}
    done, kept = [], []
    for src, dst in plan(agent, scope, home, repo, profile):
        known = known_versions().get(os.path.basename(dst), set())
        pkg = pkg_cache.setdefault(src, _snap_pkg(src))
        if not os.path.lexists(dst):
            if not dry:
                _publish(base, src, dst, force=False)      # refuses if something appears meanwhile; never compares by path
            done.append(dst)
            continue
        if os.path.islink(dst):
            kept.append(dst + " (symlink)")
            continue
        pfd = _open_parent(base, dst, create=False)
        try:
            name = os.path.basename(dst)
            if not _st.S_ISDIR(os.lstat(name, dir_fd=pfd).st_mode):
                kept.append(dst + " (not a folder)")
                continue
            if dry:
                dfd = os.open(name, os.O_RDONLY | _DIR | _NF, dir_fd=pfd)
                try:
                    snap = _snap_fd(dfd)
                finally:
                    os.close(dfd)
                if snap != pkg:
                    (done.append(dst) if None not in snap.values() and _digest(snap) in known else kept.append(dst + " (would be kept)"))
                continue
            moved_id = _ino(pfd, name)
            aid = moved_id                                   # codex-ver1 M-27: never a value left over from a previous folder
            aside = _tmpname(dst, "upd")
            os.rename(name, aside, src_dir_fd=pfd, dst_dir_fd=pfd)
            published = False
            try:
                afd = os.open(aside, os.O_RDONLY | _DIR | _NF, dir_fd=pfd)
                try:
                    aid = (os.fstat(afd).st_dev, os.fstat(afd).st_ino)
                    snap = _snap_fd(afd)
                finally:
                    os.close(afd)
                if aid != moved_id or snap == pkg or None in snap.values() or _digest(snap) not in known:
                    _restore(pfd, aside, name, aid, dst)          # put back exactly the folder that was moved (codex-orch2 IN-01)
                    if snap != pkg:
                        kept.append(dst + " (differs from every shipped version: edited or foreign; kept)")
                    continue
                stage = _tmpname(dst, "new")
                _copy_into(src, pfd, stage)
                new_id = _ino(pfd, stage)
                if os.path.lexists(os.path.join(os.path.dirname(dst), name)):
                    _rm_fd(pfd, stage, new_id)
                    raise SystemExit("refusing: something appeared at the destination during update: " + dst)
                os.rename(stage, name, src_dir_fd=pfd, dst_dir_fd=pfd)
                if _ino(pfd, name) != new_id:
                    raise SystemExit("refusing: the published folder is not the one just built: " + dst)
                published = True
                _rm_fd(pfd, aside, aid)
                done.append(dst)
            except BaseException:
                if not published:
                    _restore(pfd, aside, name, aid, dst)
                raise
        finally:
            os.close(pfd)
    return done, kept


def _restore(pfd, aside, name, ident, dst):
    """Put the folder we moved aside back, only if it is still that folder and nothing took its name. Any failure is raised with the
    hidden backup's location; it is never swallowed (codex-orch2 IN-01)."""
    where = os.path.join(os.path.dirname(dst), aside)
    try:
        if _ino(pfd, aside) != ident:
            raise SystemExit(f"could not restore {dst}: the moved folder changed; your copy may be at {where}")
        try:
            os.lstat(name, dir_fd=pfd)
            raise SystemExit(f"could not restore {dst}: something took its name; your copy is at {where}")
        except FileNotFoundError:
            pass
        os.rename(aside, name, src_dir_fd=pfd, dst_dir_fd=pfd)
        if _ino(pfd, name) != ident:
            raise SystemExit(f"could not verify the restored {dst}")
    except OSError as e:
        raise SystemExit(f"could not restore {dst} ({e}); your copy is at {where}")


def install_one(base, src, dst, force, dry):
    if os.path.lexists(dst) and _same(src, dst):
        return []
    if dry:
        return [dst]
    _publish(base, src, dst, force)
    return [dst]


def install(agent, scope, home, repo, force=False, dry=False, profile="full"):
    """Idempotent: a skill that is already installed and identical is left untouched; one that differs is never replaced without
    --force (it may be the user's own edit). Files outside the skill folders are never read or written. RR-12: the new copy is built in a
    fresh hidden folder through descriptors and renamed into place atomically; a replaced copy is renamed aside first and then removed."""
    base = home if scope == "user" else repo
    done = []
    for src, dst in plan(agent, scope, home, repo, profile):
        if os.path.lexists(dst):
            if _same(src, dst):
                continue
            if not force:
                raise SystemExit("exists and differs from the packaged copy (use --force to replace): " + dst)
        if dry:
            done.append(dst); continue
        _publish(base, src, dst, force)
        done.append(dst)
    return done


def _publish(base, src, dst, force):
    if True:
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


def uninstall(agent, scope, home, repo, force=False, dry=False, profile="full"):
    """Removes only the four skill folders, and only when they are identical to the packaged copy (or with --force). RR-12: the folder is
    renamed aside under a descriptor-held parent and compared THERE, so what is compared is what is removed; a differing one is put back."""
    base = home if scope == "user" else repo
    done = []
    for src, dst in plan(agent, scope, home, repo, profile):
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


def readiness():
    """What works now and what a missing piece limits. Looks only (shutil.which); installs and starts nothing."""
    w = lambda n: bool(shutil.which(n))
    return [("conversational audit (skill only)", True, "always available once a skill is installed: the host agent reads the code"),
            ("alharazin-security CLI", w("alharazin-security"), "needed for recorded reports, coverage accounting and the orchestrator; needs Python 3.9+"),
            ("Docker", w("docker"), "needed only to CONFIRM findings with an isolated reproduction and to run repairs isolated"),
            ("scanners (semgrep, gitleaks, osv-scanner)", all(w(x) for x in ("semgrep", "gitleaks", "osv-scanner")), "optional: scanner coverage is absent without them"),
            ("codex CLI", w("codex"), "optional: parallel independent reviewers launched by the orchestrator")]


# Gemini CLI discovers skills in both folders at both scopes (.agents/skills is its documented alias); workspace beats user on a same name.
GEMINI_DIRS = (".gemini/skills", ".agents/skills")
# Antigravity CLI (agy, Gemini CLI's official successor; antigravity.google/docs/skills, 2026-12-14): workspace .agents/skills; user dirs below,
# ~/.gemini/config/skills winning a same-name clash. No per-activation consent prompt is documented there, so GEMINI_NOTICE is not printed.
AGY_WS_DIRS = (".agents/skills",)
AGY_USER_DIRS = (".gemini/config/skills", ".agents/skills", ".gemini/antigravity-cli/skills", ".gemini/skills")
GEMINI_NOTICE = ("Gemini CLI: workspace skills (<project>/.gemini/skills) load only in a trusted folder: run /trust there, restart if asked.",
                 "Gemini CLI: each activation asks for consent (activate_skill); answer y before the skill reads its files or runs scripts.",
                 "Gemini CLI: a same-name skill in the workspace overrides the user copy (~/.gemini/skills).",
                 "Gemini CLI: in a running session use /skills reload, then /skills list to confirm alharazin-security is listed.")


def _path_digest(p):
    """Read-only digest of an installed copy (a `gemini skills link` symlink is followed; nothing is written). None = unreadable."""
    try:
        fd = os.open(p, os.O_RDONLY | _DIR | (0 if os.path.islink(p) else _NF))
    except OSError:
        return None
    try:
        return _digest(_snap_fd(fd))
    finally:
        os.close(fd)


def gemini_report(home, repo, profile="full", host="gemini"):
    """Lines for --check / after a Gemini operation: every copy Gemini CLI would discover, its digest against the package, and a warning
    when copies of one skill differ (the workspace one silently shadows the user one: the ACC-3 stale-version lesson). Looks only."""
    if host == "antigravity":
        g = shutil.which("agy") or next((c for c in (os.path.join(home, ".local/bin/agy"), os.path.join(home, ".gemini/bin/agy")) if os.path.isfile(c)), None)
        out = ["agy (Antigravity CLI): " + (g if g else "NOT FOUND (nothing was verified inside Antigravity CLI)")]
        dirs = (("workspace", repo, AGY_WS_DIRS), ("user", home, AGY_USER_DIRS))
    else:
        g = shutil.which("gemini")
        out = ["gemini CLI on PATH: " + (g if g else "NOT FOUND (nothing was verified inside Gemini CLI)")]
        dirs = (("workspace", repo, GEMINI_DIRS), ("user", home, GEMINI_DIRS))
    for s in PROFILES[profile]:
        pkg = _digest(_snap_pkg(os.path.join(HERE, s)))
        rows, seen = [], set()
        for scope, base, rels in dirs:
            for rel in rels:
                p = os.path.abspath(os.path.join(base, rel, s))
                if p not in seen and os.path.lexists(p):
                    seen.add(p)
                    rows.append((scope, p, _path_digest(p)))
        if not rows:
            out.append(f"{s}: not installed for {'Antigravity CLI' if host == 'antigravity' else 'Gemini CLI'} (package {pkg[:16]})")
        for scope, p, d in rows:
            out.append(f"{s}: {scope} {p}{' (symlink)' if os.path.islink(p) else ''} {(d or 'unreadable')[:16]} "
                       + ("= package" if d == pkg else "DIFFERS from package"))
        if len({d for _, _, d in rows}) > 1:
            out.append(f"WARNING {s}: {'Antigravity CLI' if host == 'antigravity' else 'Gemini CLI'} sees differing copies; one shadows another. Remove or --update the stale copy.")
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=" ".join(__doc__.split("\n\n")[0].split()))   # D-Q11: the whole first paragraph
    p.add_argument("--agent", choices=tuple(HOSTS) + tuple(USER_ONLY) + tuple(ALIASES) + ("all",), required=True)
    p.add_argument("--scope", choices=("user", "project"), required=True)
    p.add_argument("--home", default=os.path.expanduser("~"))
    p.add_argument("--repo", default=os.getcwd())
    p.add_argument("--force", action="store_true"); p.add_argument("--dry-run", action="store_true"); p.add_argument("--uninstall", action="store_true")
    p.add_argument("--profile", choices=tuple(PROFILES), default="full")
    p.add_argument("--update", action="store_true"); p.add_argument("--check", action="store_true")
    a = p.parse_args(argv)
    a.agent = ALIASES.get(a.agent, a.agent)
    if a.check:
        for name, ok, why in readiness():
            print(f"{'ready  ' if ok else 'missing'}  {name}: {why}")
        if a.agent in ("gemini", "antigravity"):
            print("\n".join(gemini_report(a.home, a.repo, a.profile, a.agent)))
        return
    if a.uninstall:
        for d in uninstall(a.agent, a.scope, a.home, a.repo, a.force, a.dry_run, a.profile):
            print(("would remove " if a.dry_run else "removed ") + d)
    elif a.update:
        done, kept = update(a.agent, a.scope, a.home, a.repo, a.profile, a.dry_run)
        for d in done:
            print(("would update " if a.dry_run else "updated ") + d)
        for d in kept:
            print("kept " + d)
    else:
        done = install(a.agent, a.scope, a.home, a.repo, a.force, a.dry_run, a.profile)
        for d in done:
            print(("would install " if a.dry_run else "installed ") + d)
        for _, d in plan(a.agent, a.scope, a.home, a.repo, a.profile):
            if d not in done:                          # D-Q11: identical copy, left unchanged (exit 0: re-running is idempotent)
                print("already installed, identical to the packaged copy; nothing to do (--force replaces only a copy that differs): " + d)
    if a.agent == "gemini":
        print("\n".join(GEMINI_NOTICE + tuple(gemini_report(a.home, a.repo, a.profile))))
    elif a.agent == "antigravity":
        print("\n".join(gemini_report(a.home, a.repo, a.profile, "antigravity")))


if __name__ == "__main__":
    main()
