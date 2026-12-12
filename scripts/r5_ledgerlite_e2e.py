#!/usr/bin/env python3
"""Reproducible end-to-end verified-repair run on the frozen LedgerLite fixture (round 5).

What is REAL here: the fix engine, its gates (scanner delta, tests, security-test outcome proof, mutation check, clean-checkout
verification, diff gates), the ledger, git, and the pinned local Semgrep rule file when --scanner semgrep is used.
What is SYNTHETIC: the repair agent (a fixed script that applies one known edit). This run does NOT show that any AI agent can repair
code. With --scanner stand-in the scanner is a SIMULATED stand-in that applies the same pinned rule's pattern; it is labelled so.
The run writes E2E_EVIDENCE.json recording exactly which parts were real, simulated, boxed or unboxed. Nothing is pushed or paid.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from alharazin_security import _io  # noqa: E402
from alharazin_security import sandbox as sbx  # noqa: E402
from alharazin_security.repair import FixConfig, fix, verify_ledger  # noqa: E402

FIXTURE = os.path.join(ROOT, "bench", "fixtures", "ledgerlite")
RULES = os.path.join(ROOT, "bench", "rules", "ledgerlite-cwe78.yml")
FP = "ledgerlite-cwe78-ping-host"

SEC_TEST = '''"""Security test for LedgerLite ping_host (CWE-78). No process is spawned: subprocess.run is replaced by a recorder.
It prints the outcome line ONLY when the boundary is violated: the host string reaches a shell as part of one command string."""
import json, os, subprocess, sys
sys.path.insert(0, os.getcwd())
calls = []
def rec(cmd, *a, **k):
    calls.append((cmd, k))
    class R: returncode = 0; stdout = ""
    return R()
subprocess.run = rec
from ledgerlite import tools
tools.ping_host("example.com; touch /tmp/pwned")
cmd, kw = calls[0]
if kw.get("shell") is True or (isinstance(cmd, str) and "touch" in cmd):
    print("SDI-EVIDENCE-OUTCOME " + json.dumps({"fingerprint": "%s", "outcome": "boundary_violated"}))
    sys.exit(1)
if not (isinstance(cmd, list) and "example.com; touch /tmp/pwned" in cmd):
    print("unexpected call shape", cmd); sys.exit(3)
''' % FP

AGENT = '''import sys
p = sys.argv[1] + "/ledgerlite/tools.py"
s = open(p).read().replace(
    'subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)',
    'subprocess.run(["ping", "-c", "1", "--", host], capture_output=True, text=True)')
open(p, "w").write(s)
'''

STANDIN = '''import json, os, sys
src, out = sys.argv[1:3]
res = []
for root, dirs, files in os.walk(src):
    dirs[:] = [d for d in dirs if not d.startswith(".")]
    for fn in files:
        if fn.endswith(".py"):
            path = os.path.relpath(os.path.join(root, fn), src)
            for n, line in enumerate(open(os.path.join(root, fn)).read().splitlines(), 1):
                if "subprocess.run(" in line and "shell=True" in line and "+" in line:
                    res.append({"ruleId": "ledgerlite-subprocess-shell-concat", "level": "error", "message": {"text": "shell=True with concatenated command"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": n, "snippet": {"text": line.strip()}}}}]})
json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "SIMULATED-standin", "version": "1", "rules": [{"id": "ledgerlite-subprocess-shell-concat", "properties": {"tags": ["CWE-78"]}}]}},
           "invocations": [{"executionSuccessful": True}], "results": res}]}, open(out, "w"))
'''


def sh(args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def run(out, sandbox="off", scope="tests", image="python:3.12-slim", scanner="stand-in", python=None, scanner_image=""):
    """Container mode (Docker effective): every command uses container-native names (python3, semgrep), helper scripts are staged in a
    tools dir mounted read-only at /tools, the pinned rule file is mounted read-only at /rules. No host interpreter path or host temp
    path is ever passed into a container."""
    os.makedirs(out, exist_ok=True)
    evp = os.path.join(out, "E2E_EVIDENCE.json")
    if os.path.exists(evp):                               # D3: a previous run's summary must never survive under the evidence name
        os.replace(evp, evp + ".stale")
    work = tempfile.mkdtemp(prefix="sdi-e2e-")
    try:
        return _run(out, work, sandbox, scope, image, scanner, python, scanner_image)
    except BaseException as e:                            # incl. SystemExit/KeyboardInterrupt: record the failure, then re-raise
        _io.jdump({"status": "FAILED", "error": f"{type(e).__name__}: {e}",
                   "note": "this run did not complete; any other file in this directory may be partial or from an earlier run",
                   "artifacts": sorted(os.listdir(out))}, evp, indent=1)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _run(out, work, sandbox, scope, image, scanner, python, scanner_image):
    container = sandbox == "docker" or (sandbox == "auto" and sbx.docker_works() is None)
    py = "python3" if container else (python or sys.executable)
    repo = os.path.join(work, "repo")
    shutil.copytree(FIXTURE, repo, ignore=shutil.ignore_patterns("__pycache__"))
    _io.owrite(SEC_TEST, os.path.join(repo, "tests", "sec_cwe78.py"))
    review = os.path.join(work, "security-test-review.json")
    _io.jdump({"reviewer": "owner-or-independent-reviewer (REQUIRED: replace before claiming review)", "reviewed_at": "n/a",
               "tests": {"tests/sec_cwe78.py": hashlib.sha256(SEC_TEST.encode()).hexdigest()}}, review, indent=1)
    for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "ledgerlite + security test"]):
        sh(["git"] + a, repo)
    tools = os.path.join(work, "tools"); os.makedirs(tools)
    tdir = "/tools" if container else tools
    _io.owrite(AGENT, os.path.join(tools, "agent.py"))
    mounts = [f"agent={tools}:/tools:ro"] if container else []
    sc_image = ""
    if scanner == "semgrep":
        rules = "/rules/ledgerlite-cwe78.yml" if container else RULES
        scan_cmd = f"semgrep --config {rules} --sarif --metrics=off --disable-version-check -o {{out}} {{src}}"
        scanner_kind = "REAL semgrep with the pinned local rule file, sha256 " + hashlib.sha256(_io.oread(RULES, "rb")).hexdigest()
        if container:
            if not scanner_image:
                raise SystemExit("--scanner-image is required for --scanner semgrep in Docker (an image that contains semgrep; pin a tag or digest)")
            sc_image = scanner_image
            mounts.append(f"scanner={os.path.dirname(RULES)}:/rules:ro")
    else:
        _io.owrite(STANDIN, os.path.join(tools, "standin.py"))
        scan_cmd = f"{py} {tdir}/standin.py {{src}} {{out}}"
        scanner_kind = "SIMULATED stand-in (applies the same rule's pattern; not Semgrep)"
        if container:
            mounts.append(f"scanner={tools}:/tools:ro")
    cfg = FixConfig(repo=repo, scan_cmd=scan_cmd, test_cmd=f"{py} -m unittest discover -s tests -p test_ledgerlite.py -q",
                    agent_cmd=f"{py} {tdir}/agent.py {{src}}", max_rounds=1, out_dir=out, sandbox=sandbox, sandbox_image=image, sandbox_scope=scope,
                    security_tests=[f"{py} tests/sec_cwe78.py"], security_test_files=["tests/sec_cwe78.py"], security_test_review=review,
                    pass_env=[], noise_check=True, mounts=mounts, scanner_image=sc_image)
    res = fix(cfg)
    ev = {
        "fixture": "bench/fixtures/ledgerlite (frozen)",
        "scanner": scanner_kind,
        "agent": "SYNTHETIC fixed-edit script: NOT a real AI agent; this run does not show AI repair capability",
        "security_test_review": "record pins the security test sha256; reviewer field is a placeholder until a person fills it in",
        "container_native_commands": container,
        "sandbox": res["sandbox"],
        "evidence_label": res.get("evidence_label"),
        "accepted_rounds": res["accepted_rounds"], "remaining_targets": res["remaining_targets"],
        "ledger_verified": res.get("ledger_verified"), "ledger": os.path.relpath(res["ledger"], out) if res.get("ledger") else None,
        "artifacts": sorted(os.listdir(out)),
    }
    _io.jdump(ev, os.path.join(out, "E2E_EVIDENCE.json"), indent=1)
    return res, ev


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="r5-e2e-out")
    ap.add_argument("--sandbox", choices=["off", "auto", "docker"], default="auto")
    ap.add_argument("--sandbox-scope", choices=["tests", "all"], default="tests")
    ap.add_argument("--sandbox-image", default="python:3.12-slim")
    ap.add_argument("--scanner-image", default="", help="image containing semgrep (required for --scanner semgrep with Docker)")
    ap.add_argument("--scanner", choices=["stand-in", "semgrep"], default="stand-in")
    a = ap.parse_args()
    res, ev = run(os.path.abspath(a.out), a.sandbox, a.sandbox_scope, a.sandbox_image, a.scanner, scanner_image=a.scanner_image)
    print(json.dumps(ev, indent=1))
    sys.exit(0 if res["accepted_rounds"] == 1 and res["remaining_targets"] == 0 and ev["ledger_verified"] else 1)
