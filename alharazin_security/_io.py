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
