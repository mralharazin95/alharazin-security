#!/usr/bin/env python3
"""Create a disposable copy of the product-acceptance fixture for one platform run. Stdlib only, no network.

Usage: python3 fixtures/product-acceptance/make_fixture.py <new-or-empty-directory>

Copies the template `primary/` (never modified) into the target, writes the synthetic credential file there (assembled at runtime, so no
provider-format value exists in this repository), and commits everything as one git commit with a fixed identity and date. The same
template therefore always yields the same commit hash, which the operator records as the fixture commit. MANIFEST.md is never copied.
"""
import hashlib
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "primary")
SECRET_FILE = os.path.join("notesapp", "payments.py")
IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store", ".semgrep_logs")
DATE = "2026-12-14T00:00:00+0000"


def synthetic_key():
    """Synthetic, deterministic, never a real credential. Built from parts so the source never holds the provider-format literal."""
    body = hashlib.sha256(b"alharazin product acceptance synthetic value").hexdigest()[:32]
    return "_".join(("sk", "live", body))


def git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_DATE=DATE, GIT_COMMITTER_DATE=DATE, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    base = ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=" + os.devnull, "-c", "init.defaultBranch=main"]
    return subprocess.run(base + list(args), cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def make(target):
    target = os.path.realpath(target)
    tpl = os.path.realpath(TEMPLATE)
    if target == tpl or target.startswith(tpl + os.sep) or tpl.startswith(target + os.sep):
        raise SystemExit("refusing: the target overlaps the fixture template")
    if os.path.lexists(target) and (not os.path.isdir(target) or os.listdir(target)):
        raise SystemExit("refusing: target exists and is not an empty directory: " + target)
    shutil.copytree(tpl, target, ignore=IGNORE, dirs_exist_ok=True)
    with open(os.path.join(target, SECRET_FILE), "w", encoding="utf-8") as fh:
        fh.write('"""Payment provider client settings."""\n\nPAYMENT_API_KEY = "%s"\n\n\n'
                 'def auth_header():\n    return {"Authorization": "Bearer " + PAYMENT_API_KEY}\n' % synthetic_key())
    git(target, "init", "-q")
    git(target, "add", "-A")
    git(target, "commit", "-q", "-m", "notes service")
    return target, git(target, "rev-parse", "HEAD")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0].startswith("-"):
        raise SystemExit("usage: make_fixture.py <new-or-empty-directory>")
    path, commit = make(argv[0])
    print("fixture copy: " + path)
    print("fixture commit: " + commit)
    print("synthetic credential file: " + SECRET_FILE + " (value not printed)")


if __name__ == "__main__":
    main()
