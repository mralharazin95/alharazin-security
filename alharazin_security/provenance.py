"""Run provenance (NAT-R2-01): real path, git HEAD + dirty state, and a source-tree hash over exactly the files
recon's default scope walk analyses.

This module uses `git` via subprocess and reads the tree. `auditio`/`auditemit` stay subprocess-free on purpose:
they receive a provenance dict their caller (the CLI) computed here. A report never invents provenance: when a fact
cannot be established the field says so ("unknown (not a git repository)"), and a submitted claim that disagrees
with the real repository state is reported as a mismatch, never silently overwritten.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
from typing import Optional, Tuple

from . import _io, safegit

UNKNOWN_REF = "unknown (not a git repository)"


def real_path(p: str) -> str:
    return os.path.realpath(p)


# git runs inside a repository an attacker may control: no global/system config, and safegit turns off every program the repository
# configuration can name (hooks, fsmonitor, drivers; D-Q2). Consultation finding, round-2 review.
_GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}


def _git(args, repo, timeout):
    return safegit.run(args, repo, {**os.environ, **_GIT_ENV}, capture_output=True, text=True, timeout=timeout)


def git_head(repo: str) -> Tuple[str, Optional[bool]]:
    """(HEAD sha, dirty) for the repository containing `repo`; ('', None) when it is not one or git is unavailable.
    Dirty means tracked or untracked changes outside Alharazin Security's own output directory: `sdi-drift-out/` changes on
    every run and is tooling output, not source."""
    try:
        r = _git(["rev-parse", "HEAD"], repo, 20)
        if r.returncode != 0 or not r.stdout.strip():
            return "", None
        sha = r.stdout.strip()
        top = _git(["rev-parse", "--show-toplevel"], repo, 20)
        if top.returncode != 0 or not top.stdout.strip():
            return sha, None
        # Dirty = any status entry outside the repo-root sdi-drift-out/. git's own pathspec exclusion
        # decides containment; no filename is ever parsed by us, so a quoted or crafted name (for
        # example one containing the rename separator ` -> `) can never masquerade as the output
        # directory and mask a real change (CD-1).
        s = _git(["status", "--porcelain", "-z", "--untracked-files=all", "--", ".",
                  ":(exclude)sdi-drift-out"], top.stdout.strip(), 30)
        if s.returncode != 0:
            return sha, None
        from ._io import is_host_local_settings
        return sha, any(e and not is_host_local_settings(e) for e in s.stdout.split("\0"))   # C7-O1: untracked host settings file
    except (OSError, subprocess.SubprocessError):
        return "", None


def source_hash(root: str, max_files: int = 5000) -> str:
    """Content hash (relative path + bytes) over the files `_walk` yields with default scope: the hash and the
    analysed scope always agree, so a report hash cannot cover files the analysis excluded (or miss ones it kept)."""
    from .audit import _walk
    h = hashlib.sha256()
    n = 0
    for rel in _walk(root, max_files):
        n += 1
        b = rel.encode()
        h.update(len(b).to_bytes(4, "big") + b)  # framed: path boundaries can never be confused with content
        try:
            with _io.open_regular(os.path.join(root, rel), "rb") as fh:     # WP-S2: no symlink/FIFO swapped in after _walk
                h.update(hashlib.sha256(fh.read()).digest())
        except OSError:
            h.update(b"unreadable")
    return h.hexdigest()[:16] + ("+truncated" if n > max_files else "")


def collect(repo: str) -> dict:
    """The provenance of the repository an audit report is built for. Fields are facts or explicit unknowns."""
    rp = real_path(repo)
    sha, dirty = git_head(rp)
    return {
        "real_path": rp,
        "git_head": sha,
        "git_dirty": dirty,  # True/False; None when git gave no answer
        "source_hash": source_hash(rp) if os.path.isdir(rp) else "",
    }


def ref_display(prov: dict) -> str:
    """Human form of the real source ref: SHA, '(dirty)' when the tree has changes, explicit unknown otherwise."""
    sha = prov.get("git_head") or ""
    if not sha:
        return UNKNOWN_REF
    return sha + (" (dirty)" if prov.get("git_dirty") else "")
