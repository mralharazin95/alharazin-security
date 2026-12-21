#!/usr/bin/env python3
"""Build the single-file engine (a reproducible zipapp of alharazin_security) and print its sha256. Stdlib only, no network.
The same bytes `skills/install.py` places at ~/.local/share/alharazin-security/alharazin-security.pyz; run it with `python3 OUT.pyz --version`.
Usage: build_engine.py OUT.pyz"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills"))
import install as I  # noqa: E402


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0].startswith("-"):
        raise SystemExit(__doc__.splitlines()[-1])
    data = I.build_engine()
    fd = os.open(argv[0], os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)   # never overwrites
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    print(f"{I._sha(data)}  {argv[0]}  (version {I.source_version()}, {len(data)} bytes)")


if __name__ == "__main__":
    main()
