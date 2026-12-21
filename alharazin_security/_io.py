"""Small file helpers that always close the file (no ResourceWarning from `open(...).read()` one-liners)."""
from __future__ import annotations

import json


def is_regular(path) -> bool:
    """True for a regular file that is not a symlink (lstat). Walkers keep only these: opening a FIFO blocks the reader (D-Q3)."""
    import os
    import stat
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def open_regular(path, mode="r", *, encoding=None, errors=None):
    """Open a file of an untrusted tree for reading: O_NOFOLLOW (no final symlink) and O_NONBLOCK (a FIFO swapped in after a walker's
    lstat does not block the open), then fstat on the opened descriptor; anything but a regular file raises OSError (D-Q2/D-Q3)."""
    import os
    import stat
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path}")
        return os.fdopen(fd, mode, encoding=encoding, errors=errors)
    except BaseException:
        os.close(fd)
        raise


def package_json(name: str):
    """A JSON file shipped in alharazin_security/data, read through the package's loader: works from a checkout, a wheel and the
    single-file engine (zipapp) alike, where data files are entries of the archive rather than files on disk."""
    import pkgutil
    return json.loads(pkgutil.get_data("alharazin_security", "data/" + name).decode("utf-8"))


def engine_archive():
    """Path of the single-file engine (zipapp) this code runs from, or None when it runs from a directory (checkout, wheel)."""
    from . import __loader__ as ld   # zipimport sets the archive on the package's loader
    return getattr(ld, "archive", None)


def oread(path, mode="r", *, encoding=None, errors=None):
    with open(path, mode, encoding=encoding, errors=errors) as fh:
        return fh.read()


def oreadline(path, mode="r", *, encoding=None, errors=None):
    with open(path, mode, encoding=encoding, errors=errors) as fh:
        return fh.readline()


def owrite(data, path, mode="w", *, encoding=None, errors=None):
    with open(path, mode, encoding=encoding, errors=errors) as fh:
        return fh.write(data)


def olines(path, mode="r", *, encoding=None, errors=None):
    with open(path, mode, encoding=encoding, errors=errors) as fh:
        for line in fh:
            yield line


def jload(path, mode="r", *, encoding=None):
    with open(path, mode, encoding=encoding) as fh:
        return json.load(fh)


def jdump(obj, path, mode="w", *, encoding=None, **kw):
    with open(path, mode, encoding=encoding) as fh:
        json.dump(obj, fh, **kw)


def nofollow_write(data, path, *, encoding="utf-8"):
    """Create or truncate `path` without following a symlink at the final component (RR-2): a planted link makes this fail (ELOOP) instead of
    redirecting the write. Text is encoded with `encoding`; bytes are written as they are."""
    import os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data if isinstance(data, (bytes, bytearray)) else data.encode(encoding))


def resolve_trusted(path):
    """Canonical form of an operator-supplied path (MR2-5). A symlinked ancestor directory is followed only when the link is owned by root
    (system links such as macOS /var -> private/var); a link owned by anyone else raises PermissionError, so a user-writable redirect cannot
    choose the file. The final component is never followed here (callers open it with O_NOFOLLOW)."""
    import os
    import stat as _st
    path = os.fspath(path)
    ap = path if os.path.isabs(path) else os.path.join(os.getcwd(), path)   # no lexical normalisation: ".." is resolved physically below
    todo = [p for p in ap.split("/") if p]
    if not todo:
        raise PermissionError("empty path")
    last = todo.pop()
    cur, hops = "/", 0
    while todo:
        comp = todo.pop(0)
        if comp in ("", "."):
            continue
        if comp == "..":
            cur = os.path.dirname(cur) or "/"
            continue
        nxt = os.path.join(cur, comp)
        st = os.lstat(nxt)
        if _st.S_ISLNK(st.st_mode):
            if st.st_uid != 0:
                raise PermissionError(f"refusing a path below a symlinked directory not owned by root: {nxt}")
            hops += 1
            if hops > 40:
                raise PermissionError(f"too many symlinks resolving {path}")
            tgt = os.readlink(nxt)
            todo = [p for p in tgt.split("/") if p] + todo
            if tgt.startswith("/"):
                cur = "/"
            continue
        if not _st.S_ISDIR(st.st_mode):
            raise NotADirectoryError(nxt)
        cur = nxt
    return os.path.join(cur, last)


def open_beneath(path, flags=None):
    """Open `path` (resolved by resolve_trusted) one component at a time from "/" with O_NOFOLLOW, so a directory swapped for a symlink after
    resolution makes the open fail instead of redirecting it. Returns a file descriptor."""
    import os
    flags = os.O_RDONLY if flags is None else flags
    real = resolve_trusted(path)
    parts = [p for p in real.split("/") if p]
    nf = getattr(os, "O_NOFOLLOW", 0)
    dfd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        for comp in parts[:-1]:
            nfd = os.open(comp, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nf, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        return os.open(parts[-1], flags | nf, dir_fd=dfd)
    finally:
        os.close(dfd)


HOST_LOCAL_SETTINGS = ".claude/settings.local.json"


def is_host_local_settings(status_entry: str) -> bool:
    """True only for an UNTRACKED `.claude/settings.local.json` (git porcelain v1 entry `?? <path>`, at the root or in a subfolder).
    Claude Code writes this per-user permission file into the project whenever the user picks "always allow"; it is not project
    source, and the trusted git context (no global excludes) would otherwise count it as an uncommitted change, so fix-plan,
    fix-start and the clean-tree checks refused and an after-scan was marked dirty (C7-O1). A tracked or modified copy still counts."""
    if not status_entry.startswith("?? "):
        return False
    p = status_entry[3:].strip()
    return p == HOST_LOCAL_SETTINGS or p.endswith("/" + HOST_LOCAL_SETTINGS)
