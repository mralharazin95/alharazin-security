#!/usr/bin/env python3
"""Provenance of the Cloudflare arm (owner decision D1). Stdlib only; never runs, imports or tests any upstream file.

  python3 bench/compare/provenance.py --out CTX [--write-lock]

1. Fetches the pinned commit BY ID from the official URL into a fresh bare repository (hardened git environment: no global/system
   configuration, no credential helper, no hooks), so no local clone, mirror or rewrite rule can substitute another source.
2. Checks the object is a commit, its id and its tree id against provenance.lock.json.
3. Checks LICENSE is the MIT licence with the Cloudflare copyright line and records/compares its sha256.
4. Records GitHub's signature verification status (read-only `gh api`), when gh is available. Informational: GitHub's view, not ours.
5. Exports ONLY skills/security-audit plus LICENSE into CTX/arm (the image build context) and writes NOTICE.md next to them; the
   exported tree hash is compared with the lock.
A mismatch on any pinned value exits 1 and leaves nothing usable in CTX. `--write-lock` records the values instead (first pin only)."""
import argparse, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "bench"))
from alharazin_security import _io, safegit  # noqa: E402
import freeze  # noqa: E402

URL = "https://github.com/cloudflare/security-audit-skill.git"
REPO = "cloudflare/security-audit-skill"
COMMIT = "ff8913ca900023b4b50b7d0db54fb9c321d7d29f"
SKILL = "skills/security-audit"
LOCK = os.path.join(HERE, "provenance.lock.json")
_GIT_BASE = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}


def license_ok(text):
    """(ok, reason). MIT text with a Cloudflare copyright line; anything else fails closed."""
    head = text.lstrip()[:2000]
    if not head.startswith("MIT License"):
        return False, "first line is not 'MIT License'"
    if not re.search(r"^Copyright \(c\) [0-9 ,-]+Cloudflare, Inc\.", text, re.M):
        return False, "no 'Copyright (c) <years> Cloudflare, Inc.' line"
    for must in ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED \"AS IS\""):
        if must not in text:
            return False, "MIT clause missing: " + must[:30]
    return True, "MIT, Cloudflare copyright"


def _git(args, cwd, **kw):
    return safegit.run(args, cwd=cwd, base_env=_GIT_BASE, capture_output=True, **kw)


def fetch(bare):
    _git(["init", "--bare", "-q", bare], cwd=os.path.dirname(bare), check=True)
    r = _git(["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "fetch", "--depth=1", "--no-tags", "-q", URL, COMMIT],
             cwd=bare, timeout=300)
    if r.returncode:
        raise SystemExit("fetch by commit id failed: " + r.stderr.decode(errors="replace")[-300:])
    typ = _git(["cat-file", "-t", COMMIT], cwd=bare, check=True).stdout.decode().strip()
    tree = _git(["rev-parse", COMMIT + "^{tree}"], cwd=bare, check=True).stdout.decode().strip()
    return typ, tree


def gh_verification():
    try:
        r = subprocess.run(["gh", "api", f"repos/{REPO}/commits/{COMMIT}", "--jq",
                            "{verified: .commit.verification.verified, reason: .commit.verification.reason, "
                            "committer_date: .commit.committer.date, html_url: .html_url}"],
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        return {"status": "unavailable", "why": type(e).__name__}
    if r.returncode:
        return {"status": "unavailable", "why": "gh api exit %d" % r.returncode}
    d = json.loads(r.stdout)
    d["status"] = "recorded"
    d["note"] = "GitHub's signature check as reported by the API; not an independent verification"
    return d


def export(bare, out):
    blob = _git(["archive", "--format=tar", COMMIT, SKILL, "LICENSE"], cwd=bare, check=True).stdout
    arm = os.path.join(out, "arm")
    if os.path.exists(arm):
        shutil.rmtree(arm)
    os.makedirs(os.path.join(arm, "skills"))
    with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
        for m in tf.getmembers():
            if not (m.isfile() or m.isdir()) or m.name.startswith("/") or ".." in m.name.split("/"):
                raise SystemExit("refusing archive member " + m.name)
        tf.extractall(os.path.join(out, "_x"), filter="data") if hasattr(tarfile, "data_filter") else tf.extractall(os.path.join(out, "_x"))
    shutil.move(os.path.join(out, "_x", SKILL), os.path.join(arm, "skills", "security-audit"))
    shutil.move(os.path.join(out, "_x", "LICENSE"), os.path.join(arm, "LICENSE.cloudflare-security-audit-skill"))
    shutil.rmtree(os.path.join(out, "_x"))
    return freeze.manifest(os.path.join(arm, "skills", "security-audit"))["tree_sha256"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="build context directory for the cloudflare arm")
    ap.add_argument("--write-lock", action="store_true")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        bare = os.path.join(td, "upstream.git")
        typ, tree = fetch(bare)
        lic = _git(["show", COMMIT + ":LICENSE"], cwd=bare, check=True).stdout
        ok, why = license_ok(lic.decode("utf-8", "replace"))
        rec = {"repository": "https://github.com/" + REPO, "commit": COMMIT, "object_type": typ, "tree": tree,
               "license": {"ok": ok, "check": why, "sha256": hashlib.sha256(lic).hexdigest()},
               "exported": [SKILL, "LICENSE"], "skill_tree_sha256": export(bare, a.out), "github_verification": gh_verification()}
    fails = [] if typ == "commit" else ["object is a %s, not a commit" % typ]
    if not ok:
        fails.append("licence: " + why)
    if a.write_lock:
        if os.path.exists(LOCK):
            fails.append("lock exists: refusing to overwrite a pin (delete it deliberately to re-pin)")
        elif not fails:
            _io.jdump({k: rec[k] for k in ("repository", "commit", "tree", "license", "exported", "skill_tree_sha256")}, LOCK, indent=1)
    else:
        want = _io.jload(LOCK)
        for k in ("repository", "commit", "tree", "exported", "skill_tree_sha256"):
            if want.get(k) != rec[k]:
                fails.append("%s differs from the lock" % k)
        if want["license"]["sha256"] != rec["license"]["sha256"]:
            fails.append("LICENSE sha256 differs from the lock")
    if fails:
        shutil.rmtree(os.path.join(a.out, "arm"), ignore_errors=True)
        print(json.dumps({"status": "FAIL", "failures": fails}, indent=1))
        return 1
    _io.owrite("# Third-party notice\n\n`skills/security-audit/` is an unmodified copy of %s at commit %s (tree %s),\n"
               "used only for a controlled defensive comparison run inside an isolated container (owner decision D1).\n"
               "Licence: MIT, Copyright (c) Cloudflare, Inc. Full text: `LICENSE.cloudflare-security-audit-skill` (sha256 %s).\n"
               "Not part of Alharazin Security and not redistributed by it.\n" % (rec["repository"], COMMIT, tree, rec["license"]["sha256"]),
               os.path.join(a.out, "arm", "NOTICE.md"))
    _io.jdump(rec, os.path.join(a.out, "provenance.json"), indent=1)
    print(json.dumps({"status": "OK", **rec}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
