#!/usr/bin/env python3
"""Install (or remove) the Alharazin Security agent skills in an agent host's skill folder, and the engine with them in the same step.
Stdlib only; no network; no API key; no sudo. Skills: touches nothing outside the four skill folders of the chosen target. One canonical
copy of each skill is shipped; every host gets that same copy. Engine: a single-file engine and a small launcher are placed in the documented
user folders below and recorded in a manifest; shell start-up files are never edited; --no-engine skips the engine.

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
Engine (both scopes, always under the user's home; built from the alharazin_security/ folder next to this one, reproducibly):
  ~/.local/share/alharazin-security/alharazin-security.pyz      the engine: one zip file run by Python 3.9+ (needs no pip, no venv)
  ~/.local/share/alharazin-security/install-manifest.json       sha256, version, interpreter, targets and the folders this installer made
  ~/.local/bin/alharazin-security                               launcher (sh); an existing launcher not written here is left alone
If ~/.local/bin is not on PATH the installer says so and how to add it; the skills then use the absolute launcher path.
Usage: install.py --agent <host>|all --scope user|project [--home DIR] [--repo DIR] [--profile full|lite] [--force] [--dry-run]
                  [--update] [--uninstall] [--check] [--no-engine]
--profile lite installs only the entry skill (alharazin-security): a conversational audit needs nothing else and no Python, Docker,
scanner or SARIF knowledge from the user. --update replaces an installed skill only when its content is exactly a version this project
shipped (digests in known-versions.json); a skill the user edited is kept; the engine is replaced only when it still has the sha256 recorded
at install. --check prints what is ready and what each missing piece limits (skills, engine hash and version, Python >= 3.9, git >= 2.31;
Docker and scanners optional); it changes nothing and never runs an engine whose hash differs from the recorded one.
Existing skills are never overwritten without --force. --uninstall removes only folders identical to the packaged copy (a folder the user
edited is kept unless --force), the empty folders this installer made for them, and, with the last recorded target, the engine, launcher,
manifest and their empty folders (a file whose sha256 changed is kept unless --force). `all` means claude + codex, as before."""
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

# ------------------------------------------------------------------ single-file engine (one-step install)
ENGINE_PKG = os.path.join(os.path.dirname(HERE), "alharazin_security")
SHARE_REL, BIN_REL = os.path.join(".local", "share", "alharazin-security"), os.path.join(".local", "bin")
ENGINE_NAME, LAUNCHER_NAME, MANIFEST_NAME = "alharazin-security.pyz", "alharazin-security", "install-manifest.json"
MANIFEST_SCHEMA = "alharazin-install/1"
MIN_PY, MIN_GIT = (3, 9), (2, 31)
_ENGINE_MAIN = (b"import sys\n"
                b"if sys.version_info < (3, 9):\n"
                b"    sys.exit('Alharazin Security needs Python 3.9 or newer; this is %d.%d' % sys.version_info[:2])\n"
                b"from alharazin_security.cli import main\n"
                b"sys.exit(main())\n")


def source_version(pkg=None):
    """The version of the engine source shipped next to these skills (read, never imported); None when no engine source is here."""
    import re
    pkg = pkg or ENGINE_PKG
    try:
        with open(os.path.join(pkg, "__init__.py"), encoding="utf-8") as fh:
            m = re.search(r'^__version__\s*=\s*"([^"]+)"', fh.read(), re.M)
    except OSError:
        return None
    return m.group(1) if m else None


def build_engine(pkg=None):
    """Bytes of a reproducible single-file engine (a zipapp): a `python3` shebang, then a stored zip of every *.py file and data/*.json of
    the package plus a __main__, entries sorted, dated 1980-01-01 and given fixed modes: one source tree always gives the same sha256."""
    import io, zipfile
    pkg, entries = pkg or ENGINE_PKG, {"__main__.py": _ENGINE_MAIN}
    for r, ds, fs in os.walk(pkg):
        ds[:] = [d for d in ds if d != "__pycache__" and not os.path.islink(os.path.join(r, d))]
        for f in fs:
            p = os.path.join(r, f)
            rel = os.path.relpath(p, os.path.dirname(pkg)).replace(os.sep, "/")
            if os.path.islink(p) or not (f.endswith(".py") or (f.endswith(".json") and rel.startswith("alharazin_security/data/"))):
                continue
            with open(p, "rb") as fh:
                entries[rel] = fh.read()
    if "alharazin_security/cli.py" not in entries:
        raise SystemExit("no engine source found at " + pkg)
    buf = io.BytesIO(b"#!/usr/bin/env python3\n")
    buf.seek(0, 2)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name in sorted(entries):
            zi = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            zi.create_system, zi.external_attr = 3, 0o644 << 16
            z.writestr(zi, entries[name])
    return buf.getvalue()


def _sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def engine_paths(home):
    share = os.path.join(os.path.abspath(home), SHARE_REL)
    return {"engine": os.path.join(share, ENGINE_NAME), "manifest": os.path.join(share, MANIFEST_NAME),
            "launcher": os.path.join(os.path.abspath(home), BIN_REL, LAUNCHER_NAME)}


def _engine_dirs(home):
    """The only folders the engine part may create or remove (manifest entries outside this set are ignored)."""
    h = os.path.abspath(home)
    return [os.path.join(h, r) for r in (".local", os.path.join(".local", "share"), SHARE_REL, BIN_REL)]


def _peek(path):
    """(exists, bytes or None) without following a symlink; None = a symlink, not a regular file, too big or unreadable: never ours."""
    import stat as _st
    if not os.path.lexists(path):
        return False, None
    try:
        fd = os.open(path, os.O_RDONLY | _NF | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return True, None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not _st.S_ISREG(st.st_mode) or st.st_size > 64 << 20:
            return True, None
        return True, fh.read()


def _write(home, path, data, mode):
    """Atomic write under `home`: a fresh hidden file created through descriptors opened without following links, renamed over the name."""
    try:
        pfd = _open_parent(home, path, create=True)
    except OSError as e:
        raise SystemExit(f"refusing to work through a symlinked or unusable folder on the way to {path} ({e.strerror}); nothing was written")
    try:
        tmp = _tmpname(path, "new")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NF, mode, dir_fd=pfd)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                os.fchmod(fh.fileno(), mode)
            os.rename(tmp, os.path.basename(path), src_dir_fd=pfd, dst_dir_fd=pfd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=pfd)
            except OSError:
                pass
            raise
    finally:
        os.close(pfd)


def _unlink(home, path):
    pfd = _open_parent(home, path, create=False)
    try:
        os.unlink(os.path.basename(path), dir_fd=pfd)
    finally:
        os.close(pfd)


def _chain(base, path):
    """Folders from `base` (exclusive) down to `path` (inclusive)."""
    out, cur = [], os.path.abspath(base)
    for comp in os.path.relpath(os.path.abspath(path), cur).split(os.sep):
        cur = os.path.join(cur, comp)
        out.append(cur)
    return out


def _missing_dirs(base, path):
    """The folders an install will create on the way to `path`."""
    return [d for d in _chain(base, path) if not os.path.lexists(d)]


def _rmdirs(dirs, allowed):
    """Remove recorded folders deepest first, only if empty, only if in `allowed`, and only when no part of the path is a symlink."""
    gone = []
    for d in sorted(set(dirs) & set(allowed), key=len, reverse=True):
        try:
            if os.path.realpath(d) == os.path.abspath(d):
                os.rmdir(d)
                gone.append(d)
        except OSError:
            pass
    return gone


def read_manifest(home):
    exists, raw = _peek(engine_paths(home)["manifest"])
    if not exists:
        return None
    import json
    try:
        m = json.loads(raw or b"")
    except ValueError:
        m = None
    if not isinstance(m, dict) or m.get("schema") != MANIFEST_SCHEMA or not isinstance(m.get("targets"), dict):
        raise SystemExit("the install manifest is not readable; nothing was changed: " + engine_paths(home)["manifest"])
    return m


def _write_manifest(home, m):
    import json
    _write(home, engine_paths(home)["manifest"], (json.dumps(m, indent=1, sort_keys=True) + "\n").encode(), 0o644)


def launcher_text(engine, py=None):
    import shlex
    py = py or sys.executable or "python3"
    return ("#!/bin/sh\n# Alharazin Security engine launcher, written by skills/install.py; its --uninstall removes it.\n"
            f"PY={shlex.quote(py)}\n[ -x \"$PY\" ] || PY=python3\nexec \"$PY\" -I {shlex.quote(engine)} \"$@\"\n").encode()


def target_key(agent, scope, home, repo):
    return f"{agent}:{scope}:{os.path.abspath(home if scope == 'user' else repo)}"


def place_engine(home, mode="install", force=False, dry=False, targets=()):
    """Place (or, mode "update", refresh) the engine and its launcher, and record `targets` [(key, folders created for its skills)].
    install: an engine that differs from this build is refused unless --force. update: replaced only when it still has the recorded sha256.
    A launcher not written by this installer is never touched. Returns lines for the user."""
    ver = source_version()
    if ver is None:
        return ["engine: no engine source next to this installer (alharazin_security/); only the skills were handled"]
    data, P = build_engine(), engine_paths(home)
    sha, man = _sha(data), read_manifest(home) or {"schema": MANIFEST_SCHEMA, "targets": {}, "created_dirs": []}
    rec = man.get("engine") or {}
    made = _missing_dirs(home, os.path.dirname(P["engine"])) + _missing_dirs(home, os.path.dirname(P["launcher"]))
    out = []
    ex, cur = _peek(P["engine"])
    if not ex or cur == data:
        write = not ex
    elif (mode == "update" and cur is not None and _sha(cur) == rec.get("sha256")) or (force and mode == "install"):
        write = True
    elif mode == "update":
        return [f"engine kept: {P['engine']} differs from the copy this installer recorded (edited or foreign); --force replaces it"]
    else:
        raise SystemExit(f"engine exists and differs from this build: {P['engine']} (--update replaces a copy this installer recorded; "
                         "--force replaces it anyway)")
    lt = launcher_text(P["engine"])
    lex, lcur = _peek(P["launcher"])
    ours = lex and lcur is not None and (lcur == lt or (rec.get("launcher_sha256") and _sha(lcur) == rec.get("launcher_sha256")))
    if dry:
        return [f"would place engine {P['engine']} (version {ver}, sha256 {sha})" if write else f"engine unchanged: {P['engine']}"] + \
            ([f"would write launcher {P['launcher']}"] if not lex or (ours and lcur != lt) else [])
    if write:
        _write(home, P["engine"], data, 0o644)
        out.append(f"engine placed: {P['engine']} (version {ver}, sha256 {sha})")
    else:
        out.append(f"engine unchanged, identical to this build: {P['engine']} (sha256 {sha})")
    if not lex or (ours and lcur != lt):
        _write(home, P["launcher"], lt, 0o755)
        out.append("launcher written: " + P["launcher"])
    elif not ours:
        out.append(f"note: {P['launcher']} was not written by this installer and was left alone; the engine itself runs with "
                   f"python3 {P['engine']}")
    man["engine"] = {"path": P["engine"], "sha256": sha, "version": ver, "python": sys.executable,
                     "launcher": P["launcher"] if (not lex or ours) else None, "launcher_sha256": _sha(lt) if (not lex or ours) else None}
    man["created_dirs"] = sorted(set(man.get("created_dirs", [])) | set(made))
    for key, created in targets:
        old = man["targets"].get(key, {}).get("created_dirs", [])
        man["targets"][key] = {"created_dirs": sorted(set(old) | set(created))}
    _write_manifest(home, man)
    b = os.path.dirname(P["launcher"])
    if b not in os.environ.get("PATH", "").split(os.pathsep):
        out.append(f"note: {b} is not on your PATH, so `alharazin-security` is not found by name yet; the skills use {P['launcher']} "
                   f"meanwhile. This installer never edits shell files. To add it yourself, put the line  export PATH=\"{b}:$PATH\"  "
                   "in ~/.zshrc or ~/.bashrc and open a new terminal.")
    return out


def remove_engine(home, keys, allowed_dirs, force=False, dry=False):
    """Forget `keys`, remove the empty folders recorded for them (only those in allowed_dirs[key]), and when no target is left remove the
    engine, launcher and manifest (each only while it has its recorded sha256, unless --force) and the engine's empty folders."""
    man = read_manifest(home)
    if man is None:
        return ["engine: no install manifest at " + engine_paths(home)["manifest"] + "; nothing else to remove"]
    out = []
    for key in keys:
        t = man["targets"].pop(key, None)
        if t and not dry:
            out += ["removed empty folder " + d for d in _rmdirs(t.get("created_dirs", []), allowed_dirs.get(key, ()))]
    if man["targets"]:
        if not dry:
            _write_manifest(home, man)
        return out + ["engine kept: still recorded for " + ", ".join(sorted(man["targets"]))]
    P, rec = engine_paths(home), man.get("engine") or {}
    kept = []
    for what, path, want in (("engine", P["engine"], rec.get("sha256")), ("launcher", P["launcher"], rec.get("launcher_sha256"))):
        ex, cur = _peek(path)
        if not ex or want is None:
            continue
        if not force and (cur is None or _sha(cur) != want):
            kept.append(f"{what} kept: {path} differs from the recorded sha256 (edited or replaced); --force removes it")
            continue
        if not dry:
            _unlink(home, path)
        out.append(("would remove " if dry else "removed ") + path)
    if kept:
        if not dry:
            _write_manifest(home, man)
        return out + kept
    out.append(("would remove " if dry else "removed ") + P["manifest"])
    if not dry:
        _unlink(home, P["manifest"])
        out += ["removed empty folder " + d for d in _rmdirs(man.get("created_dirs", []), _engine_dirs(home))]
    return out


def _run(argv, timeout=60):
    import subprocess
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or p.stderr).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return None, str(e)


def _ver_tuple(text):
    import re
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def check_install(agent, scope, home, repo, profile="full", engine=True):
    """(lines, ok) for --check: skills against the package, the engine against its recorded sha256 and the skills' version, Python and git.
    Looks only; an engine whose hash differs from the recorded one is never run."""
    lines, ok = [], True
    for src, dst in plan(agent, scope, home, repo, profile):
        if not os.path.lexists(dst):
            lines.append(f"skill absent: {dst}"); ok = False
        elif _same(src, dst):
            lines.append(f"skill ok, same as the packaged copy: {dst}")
        else:
            lines.append(f"skill differs from the packaged copy (edited or another version): {dst}"); ok = False
    want, P = source_version(), engine_paths(home)
    rec = ((read_manifest(home) or {}).get("engine") or {}) if engine else {}
    ex, cur = _peek(P["engine"]) if engine else (False, None)
    py = rec.get("python") if rec.get("python") and os.access(rec.get("python"), os.X_OK) else shutil.which("python3")
    if not engine:
        lines.append("engine not checked (--no-engine)")
    elif not ex:
        lines.append(f"engine absent: {P['engine']} (re-run this installer without --no-engine to place it)"); ok = False
    elif cur is None or _sha(cur) != rec.get("sha256"):
        lines.append(f"engine TAMPERED or unrecorded: sha256 of {P['engine']} is not the one recorded at install; it was not run. "
                     "Remove it with --uninstall --force and place it again"); ok = False
    else:
        lx, lcur = _peek(P["launcher"])
        argv = [P["launcher"]] if rec.get("launcher") and lx and lcur is not None and _sha(lcur) == rec.get("launcher_sha256") \
            else [py or "python3", "-I", P["engine"]]
        rc, got = _run(argv + ["--version"])
        same = rc == 0 and got == want
        lines.append(f"engine ok, sha256 matches the record: {P['engine']}")
        lines.append(f"engine version {got or 'unreadable'} " + ("matches the skills version" if same else f"DOES NOT match the skills version {want}"))
        ok = ok and same
    rc, got = _run([py, "-I", "-c", "import sys; print('%d.%d.%d' % sys.version_info[:3])"]) if py else (None, "")
    v = _ver_tuple(got) if rc == 0 else None
    lines.append(f"python for the engine: {py or 'none found'} {got if v else ''} " + ("ok" if v and v[:2] >= MIN_PY else "NEEDS Python 3.9 or newer"))
    ok = ok and bool(v and v[:2] >= MIN_PY)
    g = shutil.which("git")
    v = _ver_tuple(_run([g, "--version"])[1]) if g else None
    lines.append("git: " + (f"{'.'.join(map(str, v))} ok" if v and v[:2] >= MIN_GIT else f"{'.'.join(map(str, v)) if v else 'not found'}: NEEDS git 2.31 or newer"))
    ok = ok and bool(v and v[:2] >= MIN_GIT)
    b = os.path.dirname(P["launcher"])
    if ex and b not in os.environ.get("PATH", "").split(os.pathsep):
        lines.append(f"note: {b} is not on PATH; the skills use {P['launcher']}")
    return lines, ok


def readiness(home=None):
    """What works now and what a missing piece limits. Looks only (shutil.which); installs and starts nothing."""
    w = lambda n: bool(shutil.which(n))
    return [("conversational audit (skill only)", True, "always available once a skill is installed: the host agent reads the code"),
            ("alharazin-security CLI", w("alharazin-security") or bool(home and os.access(engine_paths(home)["launcher"], os.X_OK)), "needed for recorded reports, coverage accounting and the orchestrator; needs Python 3.9+"),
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
    p.add_argument("--no-engine", action="store_true", help="handle only the skills; leave the engine, launcher and manifest alone")
    a = p.parse_args(argv)
    a.agent = ALIASES.get(a.agent, a.agent)
    base = a.home if a.scope == "user" else a.repo
    roots = {target_key(h, a.scope, a.home, a.repo): os.path.dirname(plan(h, a.scope, a.home, a.repo, a.profile)[0][1])
             for h in (("claude", "codex") if a.agent == "all" else (a.agent,))}
    created = {k: _missing_dirs(base, r) for k, r in roots.items()}
    if a.check:
        for name, ok, why in readiness(a.home):
            print(f"{'ready  ' if ok else 'missing'}  {name}: {why}")
        if a.agent in ("gemini", "antigravity"):
            print("\n".join(gemini_report(a.home, a.repo, a.profile, a.agent)))
        lines, ok = check_install(a.agent, a.scope, a.home, a.repo, a.profile, engine=not a.no_engine)
        print("\n".join(lines))
        print("check: " + ("everything required is in place" if ok else "something required is missing or differs (see above)"))
        return 0 if ok else 1
    if a.uninstall:
        for d in uninstall(a.agent, a.scope, a.home, a.repo, a.force, a.dry_run, a.profile):
            print(("would remove " if a.dry_run else "removed ") + d)
        if not a.no_engine:
            allowed = {k: _chain(base, r) for k, r in roots.items()}
            print("\n".join(remove_engine(a.home, list(roots), allowed, a.force, a.dry_run)))
    elif a.update:
        done, kept = update(a.agent, a.scope, a.home, a.repo, a.profile, a.dry_run)
        for d in done:
            print(("would update " if a.dry_run else "updated ") + d)
        for d in kept:
            print("kept " + d)
        if not a.no_engine:
            print("\n".join(place_engine(a.home, "update", a.force, a.dry_run, () if a.dry_run else created.items())))
    else:
        done = install(a.agent, a.scope, a.home, a.repo, a.force, a.dry_run, a.profile)
        for d in done:
            print(("would install " if a.dry_run else "installed ") + d)
        for _, d in plan(a.agent, a.scope, a.home, a.repo, a.profile):
            if d not in done:                          # D-Q11: identical copy, left unchanged (exit 0: re-running is idempotent)
                print("already installed, identical to the packaged copy; nothing to do (--force replaces only a copy that differs): " + d)
        if not a.no_engine:
            print("\n".join(place_engine(a.home, "install", a.force, a.dry_run, () if a.dry_run else created.items())))
    if a.agent == "gemini":
        print("\n".join(GEMINI_NOTICE + tuple(gemini_report(a.home, a.repo, a.profile))))
    elif a.agent == "antigravity":
        print("\n".join(gemini_report(a.home, a.repo, a.profile, "antigravity")))


if __name__ == "__main__":
    raise SystemExit(main())
