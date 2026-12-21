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


def same_file(a, b) -> bool:
    """Whether two stat results name the same file (identity rule of upstream security-audit-skill safe-open.cjs `sameFile`, d6b2b07):
    a file ID (st_ino) of 0 names no file, so it never matches; a device ID of 0 is unknown (some Windows builds report it from lstat
    only), so dev must match only when both are known; a birth time, where both results carry one, must match."""
    if not a.st_ino or a.st_ino != b.st_ino:
        return False
    if a.st_dev and b.st_dev and a.st_dev != b.st_dev:
        return False
    ba, bb = getattr(a, "st_birthtime", None), getattr(b, "st_birthtime", None)
    return ba is None or bb is None or ba == bb


def open_regular(path, mode="r", *, encoding=None, errors=None, dir_fd=None):
    """Open a file of an untrusted tree for reading (D-Q2/D-Q3, WP-S2). lstat first: anything but a regular file (symlink, FIFO,
    device, socket, directory) is refused before any open, and so is a file whose file system reports no file ID (st_ino 0: a swap
    could not be detected, upstream 23adadf). Then open with O_NOFOLLOW (no final symlink) and O_NONBLOCK (a FIFO swapped in after the
    lstat does not block), fstat the descriptor, and require a regular file with the identity the lstat saw (`same_file`): a file
    swapped in between the two raises OSError ("changed while it was opened") instead of being read. `dir_fd` opens relative to a
    directory descriptor."""
    import os
    import stat
    before = os.lstat(path, dir_fd=dir_fd)
    if not stat.S_ISREG(before.st_mode):
        raise OSError(f"not a regular file: {path}")
    if not before.st_ino:
        raise OSError(f"on a file system that reports no file ID, so a swap cannot be detected; refused: {path}")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode):
            raise OSError(f"not a regular file: {path}")
        if not same_file(after, before):
            raise OSError(f"changed while it was opened: {path}")
        return os.fdopen(fd, mode, encoding=encoding, errors=errors)
    except BaseException:
        os.close(fd)
        raise


def read_regular(path, cap, *, dir_fd=None):
    """Bytes of a regular file of an untrusted tree (open_regular), at most `cap`; a larger file raises OSError (EFBIG) instead of
    being read in part. The size is the opened descriptor's, so a file grown after a walker's check is still refused."""
    import errno
    import os
    with open_regular(path, "rb", dir_fd=dir_fd) as fh:
        size = os.fstat(fh.fileno()).st_size
        data = fh.read(cap + 1) if size <= cap else b""
        if size > cap or len(data) > cap:
            raise OSError(errno.EFBIG, f"{max(size, len(data))} bytes exceeds the {cap} byte limit", path)
        return data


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
