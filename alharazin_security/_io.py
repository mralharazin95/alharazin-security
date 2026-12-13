"""Small file helpers that always close the file (no ResourceWarning from `open(...).read()` one-liners)."""
from __future__ import annotations

import json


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
