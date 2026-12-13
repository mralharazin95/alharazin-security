#!/usr/bin/env python3
"""Regenerate skills/known-versions.json: the content digest of every version of each skill folder reachable from the PUBLISHED refs the
maintainer names (for example the public main branch or release tags). Unpublished branches and the working copy are never included
(IN-04): only what users could have installed may be replaced by `install.py --update`. Read-only git commands. Digest = install._digest.
Usage: known_versions.py --ref <published ref> [--ref ...]"""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import install as I  # noqa: E402


def git(*a):
    return subprocess.run(["git", "-C", HERE, *a], check=True, capture_output=True).stdout


def snap_at(rev, skill):
    out = {}
    for line in git("ls-tree", "-r", "-z", rev, "--", skill).split(b"\0"):
        if not line:
            continue
        meta, path = line.split(b"\t", 1)
        mode, kind, oid = meta.split()
        p = path.decode()
        rel = os.path.relpath(p, skill)
        if "__pycache__" in rel.split(os.sep) or rel.endswith(".pyc"):
            continue
        out[rel] = git("cat-file", "blob", oid.decode()) if kind == b"blob" and mode != b"120000" else None
    return out


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", action="append", required=True, help="a published ref (repeatable); never a working branch")
    refs = ap.parse_args(argv).ref
    for r in refs:
        if r.startswith("-"):
            raise SystemExit(f"refusing ref {r!r}")
    res = {}
    for s in I.SKILLS:
        revs = sorted({r for ref in refs for r in git("rev-list", ref, "--", s).decode().split() if r})
        ds = {I._digest(snap_at(r, s)) for r in revs}
        ds.discard(I._digest({}))
        res[s] = sorted(ds)
    with open(os.path.join(HERE, "known-versions.json"), "w", encoding="utf-8") as fh:
        json.dump({"note": "content digests of every published version of each skill (install.py --update replaces only these)",
                   "refs": refs, "digest": "alharazin-skill-digest/2", "skills": res}, fh, indent=1, sort_keys=True)
        fh.write("\n")


if __name__ == "__main__":
    main()
