#!/usr/bin/env python3
"""Verify a prepared native smoke-test directory BEFORE you start Claude Code. Read-only: no agent is started, no network is used, no credentials are read,
nothing inside the throwaway directory is modified. Usage:
  native_smoke_verify.py --dest ~/sdi-smoke --expect-commit <full sha> [--alharazin-security /path/to/alharazin-security]
Checks: (1) the Alharazin Security checkout is at the expected commit with a clean tree; (2) the `alharazin-security` command resolves and WORKS from the throwaway
directory with PYTHONPATH removed, and the module it imports is not the checkout's source tree (no accidental PYTHONPATH or in-tree import);
(3) the fixture files are byte-identical to the frozen manifest; (4) both skills are installed and identical to the repository copies; (5) the throwaway
git repo is clean. Prints PASS or FAIL per check; exit status 0 only if every check passes."""
import argparse, json, os, shutil, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "bench"))
from alharazin_security import _io
import freeze  # noqa: E402

SKIP_DIRS = {"__pycache__", ".git", ".claude"}


def _git(*a, cwd):
    r = subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True)
    return r.returncode, r.stdout.strip()


def check_commit(expect):
    rc, head = _git("rev-parse", "HEAD", cwd=ROOT)
    if rc:
        return False, "the Alharazin Security checkout is not a git repository"
    _, dirty = _git("status", "--porcelain", "--untracked-files=no", cwd=ROOT)
    if expect and head != expect:
        return False, f"checkout is at {head}, expected {expect}"
    if dirty:
        return False, "the Alharazin Security checkout has uncommitted changes to tracked files"
    return True, "checkout at " + head + (" (matches the expected commit)" if expect else " (no expected commit given)")


def check_cli(dest, exe):
    exe = exe or shutil.which("alharazin-security", path=os.environ.get("PATH", ""))
    if not exe:
        return False, "the `alharazin-security` command is not on PATH (install it first: see the procedure; PYTHONPATH is not a supported way to run it)"
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    out = tempfile.mkdtemp()
    try:
        r = subprocess.run([exe, "recon", "--repo", dest, "--out", os.path.join(out, "recon")], cwd=dest, env=env, capture_output=True, text=True, timeout=120)
        if r.returncode != 0 or not os.path.isfile(os.path.join(out, "recon", "architecture.json")):
            return False, "`alharazin-security recon` failed from the fixture directory without PYTHONPATH: " + (r.stderr.strip().splitlines() or ["no error text"])[-1][:200]
    finally:
        shutil.rmtree(out, True)
    try:
        shebang = _io.oreadline(exe, "rb").decode("utf-8", "replace").strip()
    except OSError:
        shebang = ""
    py = shebang[2:].strip().split()[0] if shebang.startswith("#!") else sys.executable
    r = subprocess.run([py, "-c", "import alharazin_security,alharazin_security.lang,alharazin_security.interop;print(alharazin_security.__file__)"], cwd=dest, env=env, capture_output=True, text=True)
    where = r.stdout.strip()
    if r.returncode != 0 or not where:
        return False, "the interpreter behind `alharazin-security` cannot import the alharazin_security packages"
    if os.path.realpath(where).startswith(os.path.join(ROOT, "alharazin_security")):
        return False, "alharazin_security is imported from the source checkout (editable install or PYTHONPATH-like), not from a normal install: " + where
    return True, "`alharazin-security recon` ran from the fixture directory without PYTHONPATH; module loaded from " + where


def check_fixture(dest):
    man = _io.jload(os.path.join(ROOT, "bench", "fixtures", "ledgerlite.MANIFEST.json"))
    got = {}
    for d, dirs, files in os.walk(dest):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            if f.endswith(".pyc"):
                continue
            p = os.path.join(d, f)
            got[os.path.relpath(p, dest)] = freeze.hashlib.sha256(_io.oread(p, "rb")).hexdigest()
    if got != man["files"]:
        diff = sorted(set(got) ^ set(man["files"])) or sorted(k for k in got if got[k] != man["files"].get(k))
        return False, "fixture differs from the frozen manifest: " + ", ".join(diff[:5])
    return True, "fixture matches the frozen manifest, tree sha256 " + man["tree_sha256"]


def check_skills(dest):
    bad = []
    for name in ("alharazin-security-engine", "alharazin-security-audit"):
        a, b = os.path.join(ROOT, "skills", name, "SKILL.md"), os.path.join(dest, ".claude", "skills", name, "SKILL.md")
        if not os.path.isfile(b):
            bad.append(name + " missing")
        elif _io.oread(a, "rb") != _io.oread(b, "rb"):
            bad.append(name + " differs from the repository copy")
    return (not bad), ("both skills installed and identical to the repository copies" if not bad else "; ".join(bad))


def check_clean(dest):
    rc, out = _git("status", "--porcelain", cwd=dest)
    return (rc == 0 and not out), ("throwaway git repo is clean" if rc == 0 and not out else "throwaway git repo is not clean: " + out[:200])


# --- post-run mode (NAT-R2-08) ---------------------------------------------------------------------------------------------------
# After the Claude Code run: the fixture's manifest files must be byte-unchanged and the installed skills must still hash-identically
# match the pristine source checkout. Files the run legitimately produced live under sdi-drift-out/. Anything else new or changed is
# listed as an unexpected artifact whose origin is NOT attributed: listed explicitly, never hidden, and not by itself a failure.
# Alharazin Security writes only under sdi-drift-out/ (the audit io refuses anything else), but the tool cannot prove who created a file,
# so no origin claim is made (round-2 consultation: both panels flagged attributing such files to the environment as unsound).

def _skill_tree(root):
    got = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            if f.endswith(".pyc"):
                continue
            p = os.path.join(d, f)
            got[os.path.relpath(p, root)] = freeze.hashlib.sha256(_io.oread(p, "rb")).hexdigest()
    return got


def check_fixture_post(dest):
    man = _io.jload(os.path.join(ROOT, "bench", "fixtures", "ledgerlite.MANIFEST.json"))
    bad = []
    for rel, sha in man["files"].items():
        p = os.path.join(dest, rel)
        if not os.path.isfile(p):
            bad.append(rel + " missing")
        elif freeze.hashlib.sha256(_io.oread(p, "rb")).hexdigest() != sha:
            bad.append(rel + " MODIFIED during the run")
    return (not bad), ("every fixture manifest file is byte-unchanged after the run" if not bad else "; ".join(bad[:5]))


def check_skills_post(dest):
    bad = []
    for name in ("alharazin-security-engine", "alharazin-security-audit"):
        a, b = os.path.join(ROOT, "skills", name), os.path.join(dest, ".claude", "skills", name)
        if not os.path.isdir(b):
            bad.append(name + " missing")
        elif _skill_tree(a) != _skill_tree(b):
            diff = sorted(set(_skill_tree(a)) ^ set(_skill_tree(b))) or sorted(k for k in _skill_tree(a) if _skill_tree(a)[k] != _skill_tree(b).get(k))
            bad.append(name + " differs from the pristine checkout: " + ", ".join(diff[:5]))
    return (not bad), ("installed skills hash-match the pristine source checkout (all files)" if not bad else "; ".join(bad))


def check_noise(dest):
    rc, out = _git("status", "--porcelain", cwd=dest)
    if rc:
        return False, "throwaway directory is not a git repository; cannot list post-run changes"
    noise, output = [], []
    for line in out.splitlines():
        path = line[3:].split(" -> ")[-1].strip().strip('"')
        (output if path == "sdi-drift-out" or path.startswith("sdi-drift-out/") else noise).append(path)
    msg = []
    if output:
        msg.append("run output under sdi-drift-out/ (expected): " + ", ".join(sorted(output)[:10]))
    if noise:
        msg.append("unexpected artifacts (origin not attributed; listed, not hidden): " + ", ".join(sorted(noise)))
    return True, ("; ".join(msg) if msg else "no changes outside sdi-drift-out/; no unexpected artifacts")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", required=True)
    ap.add_argument("--expect-commit", default="")
    ap.add_argument("--alharazin-security", default="")
    ap.add_argument("--post-run", action="store_true",
                    help="run AFTER the Claude Code session: fixture and skill hashes re-verified from the pristine checkout; "
                         "untracked files outside sdi-drift-out/ are listed as unexpected artifacts (origin not attributed)")
    a = ap.parse_args(argv)
    dest = os.path.abspath(os.path.expanduser(a.dest))
    if a.post_run:
        results = [("source commit", check_commit(a.expect_commit)), ("fixture unchanged after run", check_fixture_post(dest)),
                   ("skills unchanged after run", check_skills_post(dest)), ("post-run change listing", check_noise(dest))]
        tail = "POST-RUN CHECKS PASSED" if all(g for _, (g, _m) in results) else "POST-RUN CHECKS FAILED - the run touched files it should not have"
    else:
        results = [("source commit", check_commit(a.expect_commit)), ("CLI without PYTHONPATH", check_cli(dest, a.alharazin_security)),
                   ("fixture integrity", check_fixture(dest)), ("skills installed", check_skills(dest)), ("clean baseline", check_clean(dest))]
        tail = "ALL CHECKS PASSED" if all(g for _, (g, _m) in results) else "NOT READY - do not start Claude Code"
    ok = True
    for name, (good, msg) in results:
        print(("PASS " if good else "FAIL ") + name + ": " + msg)
        ok = ok and good
    print("RESULT: " + tail)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
