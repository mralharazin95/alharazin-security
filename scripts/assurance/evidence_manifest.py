#!/usr/bin/env python3
"""Deterministic evidence manifest (no AI): hashes every file under the given acceptance folders and maps the key claims to the files that
back them. Usage: evidence_manifest.py <acceptance dir> <out.json> [claims.json]"""
import hashlib, json, os, sys


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main(acc, out, claims_path=None):
    files = {}
    for top in ("gates", "hardening", "generalization", "maturity"):
        root = os.path.join(acc, top)
        for dp, dns, fns in os.walk(root):
            dns.sort()
            for fn in sorted(fns):
                p = os.path.join(dp, fn)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                files[os.path.relpath(p, acc)] = {"sha256": sha(p), "bytes": os.path.getsize(p)}
    claims = json.load(open(claims_path)) if claims_path else []
    for c in claims:
        c["missing_evidence"] = [e for e in c.get("evidence", []) if e not in files and not os.path.exists(os.path.join(acc, e))]
    doc = {"schema": "alharazin-evidence-manifest/1", "root": "acceptance/", "file_count": len(files), "claims": claims, "files": files}
    json.dump(doc, open(out, "w"), indent=1, sort_keys=True)
    bad = [c["claim"] for c in claims if c["missing_evidence"]]
    print(f"{len(files)} files; {len(claims)} claims; claims with missing evidence: {len(bad)}")
    for b in bad:
        print("  MISSING:", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
