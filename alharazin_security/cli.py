"""Command line interface: `alharazin-security run` and `alharazin-security git`."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from typing import List, Optional

from . import __version__
from .core import Report, Weights, analyze, evaluate_policy, noise
from .html import render_html
from .sarif import Provenance, Snapshot, load_sarif
from .findings import validate as validate_findings, to_snapshot
from . import _io, safegit


def render_text(r: Report, explain: bool = False) -> str:
    lines = ["step  from -> to                                   score    SDI   cumul  new/gone/back  comparable"]
    for s in r.steps:
        lines.append(
            f"{s.index:<5} {(s.from_id + ' -> ' + s.to_id)[:42]:<42} {s.score_to:>6.2f} {s.sdi:>+6.2f} "
            f"{s.cumulative:>+6.2f}  {len(s.new)}/{len(s.disappeared)}/{len(s.reintroduced):<8} "
            f"{'yes' if s.comparable else 'NO'}"
        )
        for why in s.incomparable_reasons:
            lines.append(f"      ! {why}")
        if explain:
            for c in s.contributors:
                lines.append(f"      {c['effect']:+6.2f}  {c['kind']:<12} {c['rule'].split('.')[-1][:40]} {c['cwe']} {c['file']}:{c['line']}")
    lines.append("")
    lines.append(f"peak drift: {r.peak_drift:+.2f}   gross regression: {r.gross_regression:.2f}   "
                 f"reintroduced findings: {r.recurrences}   disappearances not credited: {r.unverified_disappearances}")
    return "\n".join(lines)


def render_markdown(r: Report) -> str:
    out = ["### Security drift (Alharazin Security)", "",
           "| Step | Snapshot | SDI | Cumulative | New | Gone | Reintroduced | Comparable |",
           "|---|---|---|---|---|---|---|---|"]
    for s in r.steps:
        out.append(f"| {s.index} | `{s.to_id}` | {s.sdi:+.2f} | {s.cumulative:+.2f} | {len(s.new)} | "
                   f"{len(s.disappeared)} | {len(s.reintroduced)} | {'yes' if s.comparable else 'no'} |")
    out += ["", f"Peak drift {r.peak_drift:+.2f}. Gross regression {r.gross_regression:.2f}. "
                f"Reintroduced findings: {r.recurrences}. "
                f"Disappearances not credited (scan not comparable): {r.unverified_disappearances}."]
    for s in r.steps:
        for why in s.incomparable_reasons:
            out.append(f"- Step {s.index}: {why}")
    return "\n".join(out) + "\n"


def _git(args: List[str], cwd: str) -> str:
    return safegit.run(args, cwd, check=True, capture_output=True, text=True, timeout=safegit.RUN_TIMEOUT).stdout


def config_hash(cmd: str, src: str, config_files: List[str]) -> str:
    """Hash of the scan command template and the scanner config files as they are in `src`."""
    h = hashlib.sha256(cmd.encode())
    for rel in sorted(config_files):
        p = os.path.join(src, rel)
        h.update(rel.encode())
        if _io.is_regular(p):
            try:
                with _io.open_regular(p, "rb") as fh:      # WP-S2: a target's config file, never through a symlink or a FIFO
                    h.update(fh.read())
            except OSError:
                h.update(b"\0unreadable")
    return h.hexdigest()[:12]


def snapshots_from_git(repo: str, rev_range: str, cmd: str, loc: int = 0, config_files: Optional[List[str]] = None) -> List[Snapshot]:
    """Scan each commit in rev_range (oldest first) in a throwaway worktree.

    `cmd` is split with shlex (no shell). {src} is the worktree, {out} the SARIF path.
    """
    base, _, _ = rev_range.partition("..")
    commits = _git(["rev-list", "--reverse", rev_range], repo).split()
    if base:
        commits.insert(0, _git(["rev-parse", base], repo).strip())
    snaps = []
    with tempfile.TemporaryDirectory() as tmp:
        for c in commits:
            wt = os.path.join(tmp, "wt-" + c[:10])
            out = os.path.join(tmp, "out-" + c[:10] + ".sarif")
            _git(["worktree", "add", "--detach", wt, c], repo)
            try:
                argv = [a.replace("{src}", wt).replace("{out}", out) for a in shlex.split(cmd)]
                proc = subprocess.run(argv, cwd=wt, capture_output=True, text=True, env=safegit.env(wt))
                if os.path.exists(out):
                    snap = load_sarif(out, snapshot_id=c[:10], loc_effective=loc, root=wt)
                    if proc.returncode not in (0, 1):
                        snap.provenance.executed_ok = False
                else:
                    snap = Snapshot(snapshot_id=c[:10], provenance=Provenance(executed_ok=False))
                snap.config_hash = config_hash(cmd, wt, config_files or [])
                snaps.append(snap)
            finally:
                _git(["worktree", "remove", "--force", wt], repo)
    return snaps


def _load_any(path: str, loc: int, root: Optional[str]) -> Snapshot:
    with open(path, "r", encoding="utf-8") as f:
        head = f.read(4096)
    if '"sdi-findings/' in head:
        return to_snapshot(_io.jload(path, encoding="utf-8"), os.path.basename(path))
    return load_sarif(path, snapshot_id=os.path.basename(path), loc_effective=loc, root=root)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--weights", help="JSON file with cwe_weights / severity_multipliers")
    p.add_argument("--json", dest="json_out", help="write full report as JSON")
    p.add_argument("--markdown", help="write a Markdown summary (good for PR comments)")
    p.add_argument("--html", help="write a single-file offline HTML report")
    p.add_argument("--explain", action="store_true", help="list the individual findings that moved the score at each step")
    p.add_argument("--fail-on-step", type=float, help="exit 1 if any single step SDI exceeds this")
    p.add_argument("--fail-on-cumulative", type=float, help="exit 1 if drift from the first snapshot exceeds this")
    p.add_argument("--fail-on-incomparable", action="store_true",
                   help="exit 1 if any step compares scans that are not like for like")


def _explicit(argv, flag):
    av = list(sys.argv[1:] if argv is None else argv)
    return any(x == flag or x.startswith(flag + "=") for x in av)


def _fix_check_notes(res: dict) -> str:
    """D-Q13 / D-Q5: what fix-check ignored, and which attempt this is (earlier attempts stay in the ledger)."""
    loc, n = res.get("local_changes_ignored") or [], res.get("attempt")
    out = (f"notice: {len(loc)} uncommitted local change(s) were ignored; graded the committed branch tip {str(res.get('tip'))[:12]} "
           f"in a clean checkout: {', '.join(loc[:5])}{' ...' if len(loc) > 5 else ''}\n") if loc else ""
    return out + (f"attempt: {n} (earlier attempts and reports are kept beside the ledger)\n" if n and n > 1 else "")


def fail_on_hits(doc: dict, level: str) -> list:
    """Findings that fail `scan --fail-on <level>`. Only a hardening note of the built-in rules is left out: on any other finding the
    `kind` can come from an agent or a scanner file, so it never lowers the gate."""
    from .adapters import BUILTIN_TOOLS
    lv = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    return [f for f in doc["findings"] if f["verdict"] != "rejected" and f["severity"] in lv[lv.index(level.upper()):]
            and not ((f.get("evidence") or {}).get("kind") == "hardening" and f.get("tool") in BUILTIN_TOOLS)]


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return _main(argv)
    except PermissionError as e:  # key file or trusted-store policy refusal: controlled exit, no traceback
        print(f"alharazin-security: refused: {e}", file=sys.stderr)
        return 3


def legacy_main(argv: Optional[List[str]] = None) -> int:
    """Entry point of the deprecated `sdi-drift` command (the former name). Same behaviour, plus one note on stderr."""
    print("alharazin-security: note: `sdi-drift` is the former name of this command and is deprecated; use `alharazin-security`",
          file=sys.stderr)
    return main(argv)


def _main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="alharazin-security", description=__doc__, allow_abbrev=False)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="mode", required=True)
    from .reportrender import add_parser as _report_parser
    _report_parser(sub)
    f = sub.add_parser("fix", help="EXPERIMENTAL, RESTRICTED (H-05): evidence-gated repair loop around an external coding agent (never merges or pushes); the gates, ledger and key run as the agent's OS user, so the verdict is a scoped check, not tamper-proof verification; human review required")
    f.add_argument("--repo", default=".")
    f.add_argument("--scan-cmd", required=True, help='scanner command, uses {src} and {out}')
    f.add_argument("--test-cmd", required=True, help="test command, run in the worktree; must exit 0")
    f.add_argument("--agent-cmd", required=True, help="your coding agent command; uses {brief} (markdown), {brief_json}, {src}")
    f.add_argument("--since", help="only repair findings introduced after this revision (default: all findings at HEAD)")
    f.add_argument("--max-rounds", type=int, default=3)
    f.add_argument("--max-lines", type=int, default=200, help="reject patches larger than this")
    f.add_argument("--timeout", type=int, default=900, help="seconds per command")
    f.add_argument("--protect", action="append", default=[], help="extra glob the agent may not touch (repeatable)")
    f.add_argument("--allow", action="append", default=[], help="extra glob the agent may touch besides files in the brief")
    f.add_argument("--pass-env", action="append", default=[], help="environment variable to pass to commands (default: none beyond PATH/HOME/LANG)")
    f.add_argument("--out", default="sdi-drift-out", help="directory for briefs, ledger and reports")
    f.add_argument("--weights")
    f.add_argument("--config-file", action="append", default=[], help="scanner config file in the repo (hashed; protected from agent edits)")
    f.add_argument("--no-noise-check", action="store_true", help="skip the double baseline scan (not recommended)")
    f.add_argument("--no-clean-verify", action="store_true", help="skip re-verifying accepted patches in a fresh checkout (not recommended)")
    f.add_argument("--security-test-cmd", action="append", default=[], help="optional test-first gate (repeatable): must FAIL on the baseline and PASS after the patch; keep it out of --test-cmd")
    f.add_argument("--security-test-file", action="append", default=[], help="glob of the security test files (protected from agent edits)")
    f.add_argument("--sandbox", choices=["off", "auto", "docker"], default="auto",
                   help="run the test commands in a Docker container: 'auto' (default) uses Docker when usable and says so, otherwise runs unsandboxed and labels the evidence; only 'docker' fails closed when Docker is missing; 'off' never uses it. Commands must be runnable inside the image (paths, interpreter names)")
    f.add_argument("--sandbox-image", default="python:3.12-slim", help="container image for the sandbox")
    f.add_argument("--sandbox-scope", choices=["tests", "all"], default="tests",
                   help="'tests' (default, unchanged): only the test and security-test commands are boxed. 'all': the scanner commands (read-only source, no network) and the repair agent (writable worktree) run in the container too; the image must contain them. The report states exactly which parts ran boxed")
    f.add_argument("--agent-network", choices=["none", "bridge"], default="none",
                   help="network for a boxed agent (--sandbox-scope all): 'none' (default) or 'bridge' for an agent that must reach a model API (the report records it)")
    f.add_argument("--mount", action="append", default=[], metavar="ROLE=HOST:CONTAINER[:ro|rw]",
                   help="extra mount for one boxed role (test|scanner|agent); read-only unless :rw; repeatable. Use it for scanner rules and helper scripts, never for secrets")
    f.add_argument("--scanner-image", default="", help="image for the boxed scanner (must contain the scanner; pin a tag or digest)")
    f.add_argument("--agent-image", default="", help="image for the boxed agent")
    f.add_argument("--security-test-review", help="JSON file {reviewer, tests: {path: sha256}} pinning the reviewed security test files; a changed test fails the baseline gate")
    f.add_argument("--also-scan", action="append", default=[], help="second-opinion scanner command (repeatable, same {src}/{out} contract): the patch must clear the targeted findings under every scanner (differential gate)")
    f.add_argument("--no-revert-check", action="store_true", help="skip the mutation check (revert the patch; every security test must fail again)")
    f.add_argument("--no-playbook-gate", action="store_true", help="skip the CWE playbook gate (reject known fake-fix shapes such as escaping instead of parameterizing)")
    fc = sub.add_parser("fix-check", allow_abbrev=False, help="EXPERIMENTAL, RESTRICTED (H-05: same-user check, not tamper-proof; human review required): judge a patch your own coding agent already made on a branch, with the gates of `fix` (read-only for your repo; never commits, merges or pushes)")
    fc.add_argument("--repo", default=".")
    fc.add_argument("--plan", help="authorized repair plan from `fix-plan` (recommended): every gate setting comes from it and cannot be changed here")
    fc.add_argument("--plan-sha256", help="the plan fingerprint the user authorized; required with --plan, the plan file must hash to it")
    fc.add_argument("--base", help="revision the agent started from (must be an ancestor of --branch; with --plan: the plan base)")
    fc.add_argument("--branch", help="the agent's branch or commit (with --plan: the plan branch)")
    fc.add_argument("--scan-cmd", help="scanner command, uses {src} and {out} (required without --plan)")
    fc.add_argument("--test-cmd", help="test command; must exit 0 on the base and after the patch (required without --plan)")
    fc.add_argument("--target", action="append", default=[], help="finding id the patch is meant to fix (repeatable; default: every finding of the base scan)")
    fc.add_argument("--max-lines", type=int, default=200)
    fc.add_argument("--timeout", type=int, default=900)
    fc.add_argument("--protect", action="append", default=[])
    fc.add_argument("--allow", action="append", default=[], help="extra glob the patch may touch besides the targeted files")
    fc.add_argument("--pass-env", action="append", default=[])
    fc.add_argument("--out", default="sdi-drift-out", help="report and ledger go to <out>/fix-check/")
    fc.add_argument("--config-file", action="append", default=[])
    fc.add_argument("--no-noise-check", action="store_true")
    fc.add_argument("--no-clean-verify", action="store_true")
    fc.add_argument("--security-test-cmd", action="append", default=[])
    fc.add_argument("--security-test-file", action="append", default=[])
    fc.add_argument("--security-test-review")
    fc.add_argument("--no-revert-check", action="store_true")
    fc.add_argument("--no-playbook-gate", action="store_true")
    fc.add_argument("--sandbox", choices=["off", "auto", "docker"], default="auto")
    fc.add_argument("--sandbox-image", default="python:3.12-slim")
    fc.add_argument("--sandbox-scope", choices=["tests", "all"], default="tests", help="'all' also boxes the scanner; the host agent is never boxed by this command")
    fc.add_argument("--scanner-image", default="")
    fc.add_argument("--verifier", metavar="SOCKET", help="opt-in H-05 separation (needs --plan): send the plan branch's git objects to the verifier "
                    "service on this Unix socket, which re-runs the gates under its own OS identity and signs the result; the result is labelled "
                    "'verified by separate identity' only when `verifier doctor` proves separation, otherwise RESTRICTED (H-05)")
    f.add_argument("--pr-body", help="write a Markdown review bundle (evidence, residual risks, checklist) to this path; the tool never opens a PR")
    fp = sub.add_parser("fix-plan", help="freeze a repair plan BEFORE any patch: base commit, findings in scope, scanner/tests, strict gates; prints the fingerprint the user authorizes")
    fp.add_argument("--repo", default=".")
    fp.add_argument("--scan-cmd", required=True, help="scanner command, uses {src} and {out}")
    fp.add_argument("--test-cmd", required=True)
    fp.add_argument("--security-test-cmd", action="append", default=[])
    fp.add_argument("--security-test-file", action="append", default=[], help="committed security test file (its sha256 at the base is frozen)")
    fp.add_argument("--config-file", action="append", default=[], help="scanner config / rule file (its sha256 is frozen)")
    fp.add_argument("--target", action="append", default=[], help="finding id in scope (repeatable; default: every finding of the base scan). "
                    "An audit finding id is resolved to the one matching scanner finding (same file, line within 3, same CWE or rule; else same "
                    "file and CWE) and the mapping is recorded in the plan; ambiguous or unmatched ids are refused")
    fp.add_argument("--findings", help="audit findings.json used to resolve audit ids given to --target "
                    "(default: <repo>/sdi-drift-out/audit/findings.json, then <repo>/sdi-drift-out/findings.json)")
    fp.add_argument("--max-lines", type=int, default=200)
    fp.add_argument("--timeout", type=int, default=900)
    fp.add_argument("--protect", action="append", default=[])
    fp.add_argument("--pass-env", action="append", default=[])
    fp.add_argument("--sandbox", choices=["off", "auto", "docker"], default="auto")
    fp.add_argument("--sandbox-image", default="python:3.12-slim")
    fp.add_argument("--sandbox-scope", choices=["tests", "all"], default="tests")
    fp.add_argument("--scanner-image", default="")
    fp.add_argument("--out", default="sdi-drift-out")
    fp.add_argument("--create-branch", action="store_true", help="create and check out the plan's repair branch at the base (only after the user authorized the repair)")
    fp.add_argument("--json", action="store_true")
    fst = sub.add_parser("fix-start", help="after the user authorized the plan fingerprint: create and check out the plan's repair branch at the base")
    fst.add_argument("--plan", required=True)
    fst.add_argument("--plan-sha256", required=True)
    fcm = sub.add_parser("fix-commit", help="commit the host agent's edits on the plan's repair branch only (output dir excluded); never merges or pushes")
    fcm.add_argument("--plan", required=True)
    fcm.add_argument("--plan-sha256", help="the plan fingerprint the user authorized (required)")
    fcm.add_argument("-m", "--message", default="host-agent security patch")
    vr = sub.add_parser("verify-repair", help="RESTRICTED (H-05: same-user consistency check, not tamper-proof; human review required) read-only: check that a fix or fix-check branch is exactly the patch that passed the gates (ledger, report, recomputed diff, branch not moved)")
    vr.add_argument("report", help="fix-report.json or fix-check/fix-check-report.json")
    vr.add_argument("--repo", default=".")
    vr.add_argument("--key-file", help="ledger MAC key file; without it only the hash chain is checked")
    vr.add_argument("--plan-sha256", help="the plan fingerprint the user authorized: the report and its ledger must carry it; required for a "
                    "report graded under a plan (without it the check fails)")
    vr.add_argument("--json", action="store_true")
    vr.add_argument("--trusted", action="store_true", help="the report is a verifier-result.json from `fix-check --verifier`: ask the verifier (--verifier) "
                    "whether it issued exactly this record and check it is bound to the branch tip and tree; 'verified by separate identity' only "
                    "when `verifier doctor` proves separation, otherwise RESTRICTED (H-05) and exit 3")
    vr.add_argument("--verifier", metavar="SOCKET", help="verifier socket, for --trusted")
    vfy = sub.add_parser("verifier", description="Opt-in H-05 trust separation. Until the owner's setup is in effect and `doctor` passes, "
                         "every repair result stays RESTRICTED (H-05: same-user check, not tamper-proof).", help="opt-in H-05 trust separation: `serve` runs the verification service (as the dedicated verifier user, "
                         "started by launchd/systemd after the owner ran scripts/h05/setup-*.sh); `doctor` reports whether separation is actually "
                         "in effect and fails closed (otherwise every repair result stays RESTRICTED, H-05)")
    vfy.add_argument("action", choices=["serve", "doctor"])
    vfy.add_argument("--config", help="serve: the owner-written service config (JSON, schema alharazin-verifier-config/1)")
    vfy.add_argument("--socket", help="doctor: the verifier socket")
    vfy.add_argument("--expect-user", help="doctor: the verifier user name the owner created")
    vfy.add_argument("--json", action="store_true")
    sc = sub.add_parser("scan", help="run the installed scanners (Semgrep, Bandit, gitleaks, OSV-Scanner, pip-audit, npm audit) plus the built-in "
                        "lexical IaC checks (alharazin-infra) and merge into findings.json")
    sc.add_argument("src", nargs="?", default=".")
    sc.add_argument("--tools", help="comma-separated subset (default: all that apply)")
    sc.add_argument("--require", help="comma-separated tools that MUST run ok; exit 3 otherwise (fail closed)")
    sc.add_argument("--out", default="sdi-drift-out")
    sc.add_argument("--semgrep-config", action="append", default=[], help="Semgrep config (repeatable; default p/security-audit and p/owasp-top-ten, which Semgrep downloads from its registry, so the default needs network access; "
                         "with the default, the repository's own .semgrep.yml/.semgrep.yaml at its root (regular file, not a symlink, at most 1 MiB) also runs, as a separate "
                         "invocation that adds rules and never replaces the defaults). A local file or directory path pins the rules and needs no network; a missing path is an error. "
                         "Given explicitly, exactly these configs run")
    sc.add_argument("--repo-root", help="directory finding paths are made relative to (default: the enclosing git repository root, else the scanned directory)")
    sc.add_argument("--triage", help="JSON file of false-positive entries, each with a reason")
    sc.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 1 if a non-rejected finding at or above this severity exists (hardening notes of the built-in rules are not counted)")
    sc.add_argument("--timeout", type=int, default=900)
    ev = sub.add_parser("eval-benchmark", help="measure detection quality (TPR/FPR per CWE category) on a local clone of OWASP BenchmarkPython")
    ev.add_argument("benchmark_dir", help="clone of https://github.com/OWASP-Benchmark/BenchmarkPython (GPL-3.0, not bundled)")
    ev.add_argument("--tools", default="semgrep,bandit")
    ev.add_argument("--semgrep-config", action="append", default=[])
    ev.add_argument("--json", dest="json_out")
    ev.add_argument("--markdown")
    er = sub.add_parser("evidence-run", help="evidence runner, RESTRICTED (H-05: the evidence key is readable by the agent's OS user; not tamper-proof): execute a proposed reproduction test in a read-only, no-network Docker sandbox and write an sdi-evidence/1 record to a store outside the repo (fails closed without Docker)")
    er.add_argument("--repo", required=True)
    er.add_argument("--store", required=True, help="trusted evidence directory, must NOT be inside the repo or writable by the agent")
    er.add_argument("--run-id", required=True)
    er.add_argument("--fingerprint", required=True, help="finding id from emit_findings output")
    er.add_argument("--test", required=True, help="repo-relative path of the proposed reproduction test")
    er.add_argument("--runner", default="python", choices=["python", "pytest", "unittest"])
    er.add_argument("--image", default="python:3.12-slim", help="strict profile: must be name@sha256:<digest> or sha256:<image id>, already present locally and listed in --approved-image-digest")
    er.add_argument("--approved-image-digest", action="append", default=[], help="operator-approved image digest (repeatable); strict never executes an unlisted image and never pulls")
    er.add_argument("--timeout", type=int, default=120)
    er.add_argument("--key-file", help="HMAC key file to sign the record (or SDI_EVIDENCE_KEY_FILE)")
    ve = sub.add_parser("verify-evidence", help="re-verify one evidence record; exit 0 only if every confirmation gate passes (RESTRICTED, H-05: not tamper-proof against a same-user agent)")
    ve.add_argument("--repo", required=True)
    ve.add_argument("--store", required=True)
    ve.add_argument("--run-id", required=True)
    ve.add_argument("--fingerprint", required=True)
    ve.add_argument("--evidence-id", required=True)
    ve.add_argument("--strict", action="store_true", help="require a signed record")
    ve.add_argument("--key-file")
    ve.add_argument("--register-use", action="store_true", help="bind the record to this finding in a persistent registry so it cannot be reused for another finding, even from another process")
    ve.add_argument("--require-review", action="store_true", help="also require a signed approval of the exact test by a reviewer id other than the finder's (a human or a separate model invocation; the id does not say which)")
    bd = sub.add_parser("bind-evidence", help="RESTRICTED command (H-05: the key is readable by the agent's OS user; not tamper-proof): sign a binding of one verified evidence record to a standard requirement, scope and assessment (relation 'violates' only; the evidence record is not modified)")
    bd.add_argument("--store", required=True); bd.add_argument("--run-id", required=True); bd.add_argument("--evidence-id", required=True); bd.add_argument("--key-file", required=True)
    for _n in ("standard-id", "standard-version", "requirement-id", "scope", "expected-outcome", "assessment-id"):
        bd.add_argument("--" + _n, required=True)
    bd.add_argument("--relation", default="violates")
    sr = sub.add_parser("sign-run-metadata", help="RESTRICTED command (H-05: the key is readable by the agent's OS user; not tamper-proof): authenticate an orchestrator run-metadata.json with the evidence key")
    sr.add_argument("file"); sr.add_argument("--key-file", required=True)
    at = sub.add_parser("approve-test", help="RESTRICTED command (H-05: the key is readable by the agent's OS user; not tamper-proof): sign a review approval for one reproduction test (reviewer must differ from the discoverer)")
    at.add_argument("--store", required=True); at.add_argument("--repo", default="."); at.add_argument("--run-id", required=True)
    at.add_argument("--run-metadata", default="", help="run-metadata.json: bind the reviewer to a real validator invocation in the orchestrator log")
    at.add_argument("--discovered-invocation-id", default="")
    at.add_argument("--fingerprint", required=True); at.add_argument("--test", required=True); at.add_argument("--reviewer-id", required=True)
    at.add_argument("--discovered-by", required=True); at.add_argument("--invocation-id", default=""); at.add_argument("--key-file", required=True)
    acr = sub.add_parser("audit-correlate", help="group findings of several independent audit runs of the same tree: 'seen in k of N runs' (a consistency signal, not a verdict)")
    acr.add_argument("--runs", nargs="+", required=True, help="findings.json of each run")
    acr.add_argument("--out", help="write the groups as JSON here (default: print a summary only)")
    rc = sub.add_parser("recon", help="static reconnaissance: write architecture.json and architecture.md (heuristic; trust boundaries are left for a reviewer)")
    rc.add_argument("--repo", default=".")
    rc.add_argument("--out", default="sdi-drift-out")
    rc.add_argument("--exclude", action="append", default=[], help="directory name or glob to leave out of scope (repeatable); recorded in the output")
    rc.add_argument("--no-default-excludes", action="store_true", help="also analyse Alharazin Security's own output dir and installed skills (normally excluded and listed)")
    asub = sub.add_parser("audit-submit", help="NATIVE AUDIT: validate candidate/notes JSON or markdown on stdin and write it atomically to sdi-drift-out/audit/ (fixed file names, no symlinks, no overwrite without --force). Never runs commands, uses the network, or edits source")
    asub.add_argument("--repo", default=".")
    asub.add_argument("--kind", required=True, choices=["candidates", "notes", "review", "coverage"],
                      help="coverage: units reviewed, each with reviewed paths, method, reviewer and evidence references (JSON only, E1)")
    asub.add_argument("--format", default="json", choices=["json", "text"],
                      help="input format on stdin: JSON, or the plain-text key:value format (candidates/review only); both produce the identical stored file")
    asub.add_argument("--out-dir", default="sdi-drift-out/audit", help="inside sdi-drift-out/ under the repo (relative), or an absolute directory OUTSIDE the repo that is new, empty or was created by this tool")
    asub.add_argument("--force", action="store_true", help="replace an existing candidates.json / audit-notes.md")
    asub.add_argument("--dry-run", action="store_true", help="validate only; write nothing")
    asub.add_argument("--input", help="read the content from this regular file instead of stdin (no symlinks; same size limit). Hosts may refuse "
                                      "very long heredocs, so agents should write the text with their file tool and pass it here")
    arp = sub.add_parser("audit-report", help="NATIVE AUDIT: build findings.json, coverage-ledger.json, REPORT.md, NEEDS-VALIDATION.md from the submitted candidates, recon output and optional scanner output. Missing inputs are listed, never invented")
    arp.add_argument("--repo", default=".")
    arp.add_argument("--out-dir", default="sdi-drift-out/audit", help="same rules as audit-submit --out-dir; with an external directory, recon/scan output is read from its parent")
    arp.add_argument("--scan", help="findings.json written by `alharazin-security scan` for the CURRENT tree (for example sdi-drift-out/after-scan/findings.json "
                     "after a repair); a scan of another tree is refused. Default: sdi-drift-out/findings.json, then the out-dir's parent and the out-dir")
    arp.add_argument("--stdout", action="store_true", dest="to_stdout", help="print the report and write nothing (use when file writes are not authorized)")
    arp.add_argument("--evidence-dir"); arp.add_argument("--run-id"); arp.add_argument("--key-file"); arp.add_argument("--strict", action="store_true")
    lv = sub.add_parser("coverage", help="validate a coverage ledger (sdi-coverage-ledger/1); exit 0 only when the file is valid. Prints the run status (complete/incomplete)")
    lv.add_argument("ledger")
    lv.add_argument("--repo", help="check reviewed paths exist inside this repo")
    lv.add_argument("--architecture", help="architecture.json: also report source paths no unit examined")
    rv = sub.add_parser("revalidate", help="re-open covered ledger units whose reviewed files, dependencies, callers, config or architecture facts changed since the review (conservative); writes the updated ledger, never edits the original")
    rv.add_argument("ledger"); rv.add_argument("--repo", default="."); rv.add_argument("--architecture", help="architecture.json from `recon` on the CURRENT code"); rv.add_argument("--out", default="revalidated-ledger.json")
    se = sub.add_parser("sarif-export", help="export a findings.json as SARIF 2.1.0 (failed or missing tools are recorded as unsuccessful invocations, never as zero findings)")
    se.add_argument("findings")
    se.add_argument("--out", default="sdi-drift.sarif")
    se.add_argument("--evidence-dir"); se.add_argument("--run-id"); se.add_argument("--repo", default="."); se.add_argument("--key-file"); se.add_argument("--strict", action="store_true")
    st = sub.add_parser("standards", help="print the versioned standards registry (official URL, version, retrieval date, what the code maps)")
    ac = sub.add_parser("assess-check", help="validate a requirement assessment (sdi-assessment/1); no compliance percentages, scanner or CWE tags never count as passed")
    ac.add_argument("assessment")
    ac.add_argument("--evidence-dir"); ac.add_argument("--run-id"); ac.add_argument("--repo", default="."); ac.add_argument("--key-file"); ac.add_argument("--strict", action="store_true")
    ap_ = sub.add_parser("audit-plan", help="plan an audit run: select playbooks from the architecture, apply the profile and budget gate (estimate experimental, unverified; not a budget authorization). Plans only; launches no agents")
    ap_.add_argument("--repo", default=".")
    ap_.add_argument("--profile", default="standard", choices=["quick", "standard", "deep"])
    ap_.add_argument("--max-invocations", type=int)
    ap_.add_argument("--out", default="sdi-drift-out")
    ar = sub.add_parser("audit-run", help="run the multi-agent audit through an external agent CLI (you install and authenticate it). Hunters, validators, critic and final verifier run as separate model invocations (not independent human review); agents can never confirm a finding")
    ar.add_argument("--repo", default=".")
    ar.add_argument("--out", default="sdi-drift-out")
    ar.add_argument("--profile", default="standard", choices=["quick", "standard", "deep"])
    ar.add_argument("--max-invocations", type=int, help="hard cap on agent invocations; reserves for validation are held back from hunters")
    ar.add_argument("--concurrency", type=int, default=1, help="run the hunters of a wave in parallel, at most 4 (default 1 = sequential)")
    ar.add_argument("--agent-cmd", required=True, help="agent command, split like a shell would but run WITHOUT a shell; reads the prompt on stdin (or use {prompt_file}); prints the reply")
    ar.add_argument("--validator-agent-cmd", help="different agent command for validators and critic (recommended: a different model or provider)")
    ar.add_argument("--agent-env", action="append", default=[], help="name of an environment variable to pass to the agent (for example its API key); repeatable; nothing else is inherited")
    ar.add_argument("--agent-model", default="", help="label recorded in the run metadata")
    ar.add_argument("--validator-model", default="")
    ar.add_argument("--timeout", type=int, default=900)
    ar.add_argument("--agent-image", help="run each agent in an OS-isolated container (read-only source mount, pinned image). Without it the agent runs on the HOST, which is not isolation")
    ar.add_argument("--approved-image-digest", action="append", default=[], help="operator-approved agent image digest (repeatable); the image is never pulled")
    ar.add_argument("--agent-network", default="none", help="docker network for the agent: 'none' or an INTERNAL network that only reaches your egress proxy")
    ar.add_argument("--protect", action="append", default=[], help="host path the agent must never see (evidence store, key file); repeatable")
    ar.add_argument("--key-file", help="evidence key: signs run-metadata.json so approvals can bind to its invocation records")
    oc = sub.add_parser("orchestrate", help="deterministic unit-review orchestrator: plan units and review packets, estimate (experimental, unverified; not for budget authorization), run read-only reviewers in parallel "
                        "(codex adapter) or hand packets to the host agent's own reviewers (dispatch/ingest), separate critic (model review), advanced passes, report. "
                        "Missing, failed or malformed reviewer output is never clean; agents never confirm")
    oc.add_argument("action", choices=["advise", "plan", "estimate", "authorize", "run", "dispatch", "ingest", "passes", "report", "drift", "gate"])
    oc.add_argument("--invocations", type=int, help="authorize: hard cap on agent invocations for this orchestration (never exceeded without a new authorization); "
                    "estimate: try a cap without authorizing it (mandatory critics are reserved first; what does not fit is listed as a gap)")
    oc.add_argument("--text", action="store_true", help="estimate: plain text with P10/P50/P90, 'insufficient data' where too few runs were measured, "
                    "and the calibration's leave-one-run-out error (experimental, not for budget authorization)")
    oc.add_argument("--second-limit", type=int, help="passes: at most this many ranked second-pass units")
    oc.add_argument("--dep-sources", action="append", default=[], help="passes: an approved `dep-source` output directory (repeatable); the "
                    "parser-misuse pass pairs call sites with the library functions found there (read as data, never executed or fetched)")
    oc.add_argument("--isolation", default="trusted-host", choices=["trusted-host", "os-sandbox"], help="run: trusted-host (default) = no isolation: the reviewer runs with the host user's permissions; os-sandbox, RESTRICTED: wraps the reviewer CLI in a kernel-enforced macOS Seatbelt profile (ORCH-1); not complete isolation (see reviewiso.RESTRICTIONS); use a container where isolation is required")
    oc.add_argument("--require-isolation", action="store_true", help="refuse any reviewer that is not independently isolated (fail closed); host-dispatch is refused")
    oc.add_argument("--repo", default=".")
    oc.add_argument("--out", default="", help="orchestration state directory (orchestration.json, dispatch/, REPORT.md); not used by advise")
    oc.add_argument("--profile", default="standard", choices=["quick", "standard", "comprehensive", "focused"])
    oc.add_argument("--focus-class", action="append", default=[], help="focused: keep units of this attack class (repeatable)")
    oc.add_argument("--focus-path", action="append", default=[], help="focused: keep units touching this path prefix (repeatable)")
    oc.add_argument("--base", default="", help="differential: review only units affected by base..head (trusted git)")
    oc.add_argument("--head", default="")
    oc.add_argument("--role", default="reviewer", choices=["reviewer", "critic"])
    oc.add_argument("--adapter", default="codex", help="agent preset launched by the orchestrator (run): codex, claude, copilot, agy, gemini, opencode "
                    "(all but codex have unverified flags); omp and any other host use dispatch/ingest")
    oc.add_argument("--model", default="")
    oc.add_argument("--agent-bin", default="", help="path to the agent CLI when it is not on PATH")
    oc.add_argument("--parallel", type=int, default=4)
    oc.add_argument("--max-invocations", type=int)
    oc.add_argument("--timeout", type=int, default=900)
    oc.add_argument("--pass", dest="passes", action="append", default=[], help="advanced pass to build (repeatable); default: the profile's passes")
    oc.add_argument("--against", help="drift: another orchestration state directory (the earlier revision)")
    oc.add_argument("--accept-mismatch", default="", help="gate: the reason two runs with a different profile, unit selection, passes, reviewer "
                    "model or engine version are compared anyway; the output still says NOT COMPARABLE")
    oc.add_argument("--usd-per-mtok-in", type=float)
    oc.add_argument("--usd-per-mtok-out", type=float)
    dsp = sub.add_parser("dep-source", allow_abbrev=False, help="dependency source review: verify ONE exact package version against a pinned sha256 and extract it safely for reading; offline by default, never executes, installs or imports anything; writes an alharazin-depsource/1 evidence record (exit 0 ok, 2 refused, 3 sha256 mismatch)")
    dsp.add_argument("--ecosystem", required=True, choices=["pypi", "npm"])
    dsp.add_argument("--package", required=True, help="exact registry name (no URL or path)")
    dsp.add_argument("--version", required=True, help="one exact version (no range)")
    dsp.add_argument("--sha256", required=True, help="pinned sha256 of the exact archive (64 lowercase hex)")
    dsp.add_argument("--out", required=True, help="output directory: dependency-sources/<tree> and depsource-evidence/<record>.json")
    dsp.add_argument("--archive", help="local archive to review (the offline default)")
    dsp.add_argument("--url", help="PyPI with --allow-network only: the exact https://files.pythonhosted.org/packages/... file URL of this version (npm URLs are derived)")
    dsp.add_argument("--allow-network", action="store_true", help="explicit approval to fetch this exact artifact from its registry (files.pythonhosted.org or registry.npmjs.org only, https, no redirects or proxy)")
    sx = sub.add_parser("secrets", help="local secret detection with context (built-in formats; values redacted; never sent anywhere); --history scans added lines of the last N commits through the trusted git context")
    sx.add_argument("--repo", default=".")
    sx.add_argument("--history", type=int, default=0, help="also scan the last N commits (only when you ask)")
    dr = sub.add_parser("diff-review", allow_abbrev=False, help="differential (pull-request) review with a CI gate: changed files and hunks "
                        "from git objects (hardened git, no working tree, symlinks shown as link text), lexical lenses (route guards, history, "
                        "dependency privacy, infrastructure, AI code), one reviewer packet, a second check, SARIF and annotations. Exit 0 pass, "
                        "1 blocking findings, 3 incomplete (a reviewer that did not finish is never clean), 4 refused. Model review, not human "
                        "review; RESTRICTED (H-05): the reviewer CLI runs as your OS user (trusted-host); nothing is confirmed")
    dr.add_argument("--repo", default=".")
    dr.add_argument("--base", required=True, help="target revision (the change is reviewed from the merge base of base and head)")
    dr.add_argument("--head", default="HEAD")
    dr.add_argument("--out", required=True, help="output directory: packet.json, prompt.txt, review.json, REPORT.md, review.sarif")
    dr.add_argument("--adapter", default="", help="reviewer agent preset run by this command (codex, claude, copilot, agy, gemini, opencode)")
    dr.add_argument("--model", default="")
    dr.add_argument("--agent-bin", default="")
    dr.add_argument("--reply", help="the reviewer's raw reply, produced elsewhere from prompt.txt (instead of --adapter)")
    dr.add_argument("--verify-adapter", default="", help="second-check agent preset (a separate invocation; it can only remove a block, and only "
                    "when --model and --verify-model name different model families)")
    dr.add_argument("--verify-model", default="")
    dr.add_argument("--verdicts", help="the second check's raw reply, produced elsewhere from the verify-prompt.txt that the same --out recorded "
                    "(bound to it like --reply); recorded only: a verdicts file never removes or lowers a block")
    dr.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "never"])
    dr.add_argument("--min-confidence", default="medium", choices=["high", "medium", "low"])
    dr.add_argument("--scope", action="append", default=[], help="review only these paths (repeatable); a data file named exactly is reviewed even when large")
    dr.add_argument("--context", type=int, default=3, help="context lines around each hunk (0..20)")
    dr.add_argument("--max-diff-bytes", type=int, default=160000)
    dr.add_argument("--allow-partial", action="store_true", help="changed lines left out of the packet by the diff budget do not make the review incomplete")
    dr.add_argument("--no-merge-base", action="store_true", help="compare base and head directly")
    dr.add_argument("--history-max-commits", type=int, default=500, help="history lens: commits read before the base (1..100000)")
    dr.add_argument("--allow-history-limits", action="store_true", help="a history lens limit (shallow clone, commit cap, truncated log) is a "
                    "declared limitation instead of a gap that makes the review incomplete")
    dr.add_argument("--timeout", type=int, default=900)
    dr.add_argument("--github-annotations", action="store_true", help="print GitHub workflow annotations")
    hy = sub.add_parser("history", help="history lens: past security-fix commits (read through the hardened git context, no hooks, filters or external diff) "
                                        "checked against the current tree for a reverted or missing fix and for variants of the fixed pattern; writes "
                                        "needs_validation candidates (audit-submit format), review packets and the gaps (shallow clone, commit limit). Heuristic leads, never verdicts")
    hy.add_argument("--repo", default=".")
    hy.add_argument("--out", required=True, help="output directory: history.json, candidates.json, review-packets.json")
    hy.add_argument("--since", default="", help="read only commits after this revision (<since>..HEAD)")
    hy.add_argument("--max-commits", type=int, default=500, help="newest commits of the window to read (older ones are listed as a gap)")
    iv = sub.add_parser("invariants", help="stated invariants: `extract` lists security requirements stated in the repository's documents "
                                           "(SECURITY.md, threat model, docs/, ADRs, AGENTS.md, CLAUDE.md, README security sections) as quoted data with "
                                           "file:line, never followed; `check` runs the assertions of .sdi-invariants.json and gives each one "
                                           "no_violation_found (not a proof), violated (a candidate, needs_validation) or not_checkable, with the evidence")
    iv.add_argument("action", choices=("extract", "check"))
    iv.add_argument("--repo", default=".")
    iv.add_argument("--file", action="append", default=[], help="repository-relative file to read (repeatable): documents for extract, "
                                                                 "source and configuration files for check; default: the whole walk")
    iv.add_argument("--json", action="store_true", help="print the result as JSON")
    gd = sub.add_parser("guide", allow_abbrev=False, help="guidance mode helper (read-only, writes nothing): for one security topic, print the playbook questions, "
                                                      "tracing guidance, framework defaults of this project's config files, controls, entry points with guard names "
                                                      "and static leads to read before answering a question; leads only, never findings")
    gd.add_argument("--repo", default=".")
    gd.add_argument("--topic", help="a topic, playbook id or attack class (see --list)")
    gd.add_argument("--list", action="store_true", help="print the topics and exit")
    gd.add_argument("--json", action="store_true", help="JSON on stdout instead of text")
    tmp_ = sub.add_parser("threat-model", allow_abbrev=False, help="threat model file: `draft` writes a NEW structured draft (sdi-threat-model/1, always "
                                                                 "'draft, not reviewed', never complete, never replaces a file) from recon facts; `review` "
                                                                 "validates a human-edited file (schema, sizes, no secrets, references exist) and lists stale items")
    tmp_.add_argument("action", choices=["draft", "review"])
    tmp_.add_argument("--repo", default=".")
    tmp_.add_argument("--out", help="draft: the new file (.json, or .md for Markdown); suggested .alharazin/threat-model.json")
    tmp_.add_argument("--file", help="review: repository-relative path (default: .alharazin/threat-model.json, then THREAT-MODEL.md and older names)")
    tmp_.add_argument("--json", action="store_true", help="review: the result as JSON")
    tmp_.add_argument("--lang", choices=["en", "ar"], default="en", help="labels of the Markdown draft and of the review summary")
    v = sub.add_parser("validate", help="check a findings.json against the sdi-findings/1 schema")
    v.add_argument("file")
    for _p in (v, ):
        _p.add_argument("--evidence-dir", help="evidence store (RESTRICTED, H-05: not tamper-proof against a same-user agent): every `confirmed` finding is re-verified against it (otherwise unverifiable confirmed findings make validation fail)")
        _p.add_argument("--run-id"); _p.add_argument("--repo", default="."); _p.add_argument("--key-file"); _p.add_argument("--strict", action="store_true")
    rf = sub.add_parser("eval-realfix", help="scan the files touched by real CVE fix commits (OSV sample) at the vulnerable and fixed revisions")
    rf.add_argument("--candidates", required=True, help="JSON list from the OSV bulk export (id, repo, fix, cwes)")
    rf.add_argument("--n", type=int, default=20, help="sample size")
    rf.add_argument("--seed", type=int, default=20261202)
    rf.add_argument("--tools", default="bandit,semgrep")
    rf.add_argument("--json", dest="json_out")
    rf.add_argument("--markdown")
    rf.add_argument("--timeout", type=int, default=600)
    rf.add_argument("--export-date", default="unknown", help="date of the OSV bulk export, for the report header")
    mg = sub.add_parser("merge", help="merge findings documents (for example scanner output plus a manual-audit document) into one; recomputes corroboration, metrics, coverage gaps and the ASVS coverage status")
    mg.add_argument("files", nargs="+", help="findings.json files (at least two)")
    mg.add_argument("--evidence-dir"); mg.add_argument("--run-id"); mg.add_argument("--repo", default="."); mg.add_argument("--key-file"); mg.add_argument("--strict", action="store_true")
    mg.add_argument("--out", default="sdi-drift-out", help="directory for merged findings.json, REPORT.md and asvs-coverage.json")
    r = sub.add_parser("run", help="compare SARIF files (or findings.json from `scan`) given in iteration order")
    r.add_argument("sarif", nargs="+", help="SARIF files, oldest first (at least two)")
    r.add_argument("--root", help="scan root to strip from absolute result paths (when scanners emit absolute URIs)")
    r.add_argument("--loc", help="comma-separated effective LOC per snapshot (enables per-kLOC scoring)")
    _common(r)
    g = sub.add_parser("git", help="scan each commit of a range with an external scanner")
    g.add_argument("--repo", default=".")
    g.add_argument("--range", required=True, dest="rng", help="e.g. main~5..HEAD")
    g.add_argument("--cmd", required=True, help='scanner command, e.g. "semgrep scan --config auto --sarif -o {out} {src}"')
    g.add_argument("--loc", type=int, default=0)
    g.add_argument("--config-file", action="append", default=[], help="scanner config file in the repo (hashed per commit; a change makes the step not comparable)")
    d = sub.add_parser("doctor", help="read-only readiness report: what works, what is missing, what needs your approval (installs nothing)")
    d.add_argument("--json", action="store_true"); d.add_argument("--home"); d.add_argument("--repo")
    pr = sub.add_parser("profile", help="read-only project profile and a proposed fix configuration with stated assumptions (runs nothing)")
    pr.add_argument("--json", action="store_true"); pr.add_argument("--repo", default=".")
    rn = sub.add_parser("runner", help="RESTRICTED VERIFICATION RUNNER (H-05: not tamper-proof while it runs as the agent's OS user), started by the owner in the owner's terminal (docs/security/TRUSTED_RUNNER_THREAT_MODEL.md): "
                        "serves allow-listed verification requests from a spool; `verify` checks the audit log and results")
    rn.add_argument("action", choices=["serve", "verify"])
    rn.add_argument("--repo"); rn.add_argument("--spool"); rn.add_argument("--evidence-dir", required=True); rn.add_argument("--key-file", required=True)
    rn.add_argument("--plan-file"); rn.add_argument("--approved-plan", action="append", default=[], help="plan fingerprint the owner approved (repeatable)")
    rn.add_argument("--base", help="baseline commit (40 hex)"); rn.add_argument("--allow", action="append", default=[], help="operation to allow (fix-check)")
    rn.add_argument("--timeout", type=int, default=1800); rn.add_argument("--max-requests", type=int, default=20); rn.add_argument("--once", action="store_true")
    rn.add_argument("--expect-head", help="for verify: the audit head `serve` printed at stop (detects a truncated log)")
    rn.add_argument("--cli", help="absolute path of the alharazin-security executable the runner calls (default: this installation); owner-set, never from a request")
    n = sub.add_parser("noise", help="compare two scans of the same unchanged code to measure scanner noise")
    n.add_argument("sarif", nargs=2)
    n.add_argument("--root")
    _common(g)
    a = ap.parse_args(argv)
    if a.mode == "report":
        from .reportrender import run as _report
        return _report(a)
    if a.mode == "profile":
        from .profile import run as _profile
        return _profile(["--repo", a.repo] + (["--json"] if a.json else []))
    if a.mode == "doctor":
        from .doctor import run as _doctor
        return _doctor((["--json"] if a.json else []) + (["--home", a.home] if a.home else []) + (["--repo", a.repo] if a.repo else []))
    if a.mode == "fix":
        from .repair import FixConfig, fix as run_fix
        try:
            cfg = FixConfig(repo=a.repo, scan_cmd=a.scan_cmd, test_cmd=a.test_cmd, agent_cmd=a.agent_cmd, since=a.since,
                            max_rounds=a.max_rounds, max_lines=a.max_lines, timeout=a.timeout, out_dir=a.out,
                            protect=a.protect + a.config_file, allow=a.allow, pass_env=a.pass_env,
                            config_files=a.config_file, noise_check=not a.no_noise_check, clean_verify=not a.no_clean_verify,
                            security_tests=a.security_test_cmd, security_test_files=a.security_test_file,
                            sandbox=a.sandbox, sandbox_image=a.sandbox_image, sandbox_scope=a.sandbox_scope, agent_network=a.agent_network, mounts=a.mount, scanner_image=a.scanner_image, agent_image=a.agent_image,
                            security_test_review=a.security_test_review, also_scan_cmds=a.also_scan,
                            revert_check=not a.no_revert_check, playbook_gate=not a.no_playbook_gate,
                            weights=Weights.from_json(a.weights) if a.weights else None)
            res = run_fix(cfg)
        except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        if a.pr_body:
            from .repair import pr_body
            _io.owrite(pr_body(res), a.pr_body, "w", encoding="utf-8")
        hp = os.path.join(a.out, "report.html")
        _io.owrite(render_html(fix=res, title="Repair report"), hp, "w", encoding="utf-8")
        print(f"verdict: {res['verdict']}\nbranch: {res['branch']} (review it, the tool never merges)\n"
              f"rounds: {len(res['rounds'])}  accepted: {res['accepted_rounds']}  repair-induced drift: {res['repair_induced_drift']}\n"
              f"ledger: {res['ledger']} (intact: {res['ledger_verified']})\nreport: {hp}")
        return 0 if res["remaining_targets"] == 0 else 1

    if a.mode == "verifier":
        from . import verifier as VF
        try:
            if a.action == "serve":
                if not a.config:
                    raise VF.VerifierError("serve needs --config")
                svc = VF.Service(a.config)
                print(f"alharazin-security verifier: serving {svc.path} as uid {svc.uid} for client uid {svc.client_uid}", file=sys.stderr)
                svc.serve()
                return 0
            if not a.socket:
                raise VF.VerifierError("doctor needs --socket")
            doc = VF.doctor(a.socket, a.expect_user)
        except (VF.VerifierError, OSError, PermissionError) as e:
            print(f"alharazin-security: verifier refused: {e}", file=sys.stderr)
            return 3 if a.action == "serve" else 2
        sys.stdout.write(json.dumps(doc, indent=1) + "\n" if a.json else VF.render_doctor(doc))
        return 0 if doc["separated"] else 1

    if a.mode == "verify-repair" and (a.trusted or a.verifier):
        from . import verifier as VF
        if not (a.trusted and a.verifier):
            print("alharazin-security: error: --trusted and --verifier go together", file=sys.stderr)
            return 2
        try:
            res = VF.confirm(a.verifier, a.report, a.repo, a.plan_sha256 or "")
        except (VF.VerifierError, OSError, ValueError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        sys.stdout.write(json.dumps(res, indent=1) + "\n" if a.json else VF.render_confirm(res))
        return 0 if res["separated"] else 3 if res["ok"] else 1

    if a.mode == "verify-repair":
        from .repairverify import verify as verify_repair, render_text as vr_text
        try:
            from . import evidence as _E
            key = _E.load_key(a.key_file) if a.key_file else None
            res = verify_repair(a.repo, a.report, key, plan_sha256=a.plan_sha256)
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        sys.stdout.write(json.dumps(res, indent=1) + "\n" if a.json else vr_text(res))
        return 0 if res["ok"] else 1

    if a.mode == "fix-plan":
        from .fixplan import make_plan, render_plan
        try:
            res = make_plan(a.repo, a.scan_cmd, a.test_cmd, out_dir=a.out, security_tests=a.security_test_cmd, security_test_files=a.security_test_file,
                            config_files=a.config_file, targets=a.target or None, max_lines=a.max_lines, timeout=a.timeout, sandbox=a.sandbox,
                            sandbox_scope=a.sandbox_scope, sandbox_image=a.sandbox_image, scanner_image=a.scanner_image, pass_env=a.pass_env,
                            protect=a.protect, create_branch=a.create_branch, findings_path=a.findings)
        except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        sys.stdout.write(json.dumps({"path": res["path"], "sha256": res["sha256"], "branch_created": res["branch_created"], "plan": res["plan"]}, indent=1) + "\n"
                         if a.json else render_plan(res))
        return 0

    if a.mode == "fix-start":
        from .fixplan import fix_start
        try:
            res = fix_start(a.plan, a.plan_sha256)
        except (RuntimeError, ValueError, OSError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        print(f"on repair branch {res['branch']} at {res['base'][:12]} (plan {res['plan_sha256'][:16]}); edit only the files in scope, then fix-commit")
        return 0

    if a.mode == "fix-commit":
        from .fixplan import fix_commit
        try:
            res = fix_commit(a.plan, a.message, a.plan_sha256)
        except (RuntimeError, ValueError, OSError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        print(f"committed {res['commit']} on {res['branch']} (plan {res['plan_sha256'][:16]}); nothing was merged or pushed")
        return 0

    if a.mode == "fix-check" and a.plan:
        from .fixplan import load_plan
        from .repair import config_from_plan, fix_check
        relaxed = [n for n, v in (("--scan-cmd", a.scan_cmd), ("--test-cmd", a.test_cmd), ("--target", a.target), ("--max-lines", a.max_lines != 200),
                                  ("--timeout", a.timeout != 900), ("--protect", a.protect), ("--allow", a.allow), ("--pass-env", a.pass_env),
                                  ("--config-file", a.config_file), ("--no-noise-check", a.no_noise_check), ("--no-clean-verify", a.no_clean_verify),
                                  ("--security-test-cmd", a.security_test_cmd), ("--security-test-file", a.security_test_file),
                                  ("--security-test-review", a.security_test_review), ("--no-revert-check", a.no_revert_check),
                                  ("--no-playbook-gate", a.no_playbook_gate), ("--sandbox", a.sandbox != "auto"), ("--sandbox-image", a.sandbox_image != "python:3.12-slim"),
                                  ("--sandbox-scope", a.sandbox_scope != "tests"), ("--scanner-image", a.scanner_image)) if v]
        if relaxed:
            print("alharazin-security: error: with --plan every gate setting comes from the authorized plan; remove: " + ", ".join(relaxed), file=sys.stderr)
            return 2
        if a.verifier:
            from . import verifier as VF
            try:
                from .fixplan import load_plan as _lp
                out = a.out if a.out != "sdi-drift-out" else (_lp(a.plan, a.plan_sha256)[0].get("out_dir") or a.out)
                res = VF.submit(a.verifier, a.repo, a.plan, a.plan_sha256, out)
            except (VF.VerifierError, RuntimeError, ValueError, OSError, KeyError) as e:
                print(f"alharazin-security: error: {e}", file=sys.stderr)
                return 2
            rec = res["record"]
            print(f"verifier verdict: {'REPAIR GATE ACCEPTED' if rec['accepted'] else 'REPAIR GATE REJECTED'} for commit {rec['commit']} "
                  f"(tree {rec['tree'][:12]}, plan {rec['plan_sha256'][:16]}); gates re-run by uid {rec['verifier']['uid']} from git objects\n"
                  f"trust: {res['label']}\nrecord: {res['path']} (check it before merging: verify-repair --trusted --verifier {a.verifier} "
                  f"--plan-sha256 <authorized> {res['path']})")
            return (0 if res["trust"]["level"] == "separated" else 3) if rec["accepted"] else 1
        try:
            plan, psha = load_plan(a.plan, a.plan_sha256)
            if a.base and a.base != plan["base"]:
                raise RuntimeError("--base differs from the authorized plan base")
            if a.branch and a.branch != plan["branch"]:
                raise RuntimeError("--branch differs from the authorized plan branch")
            cfg = config_from_plan(plan, out_dir=a.out if a.out != "sdi-drift-out" else None)
            if _explicit(argv, "--repo") and os.path.realpath(a.repo) != os.path.realpath(plan["repo"]):
                # hardening (runner review): an explicit --repo evaluates the same plan against another checkout of the same history (the
                # trusted runner's private clone). The plan's base and branch must exist there (fix_check's integrity check fails closed),
                # and the default output goes under that checkout, never under the plan's original repository.
                cfg.repo = os.path.abspath(a.repo)
                if a.out == "sdi-drift-out":
                    cfg.out_dir = os.path.join(cfg.repo, "sdi-drift-out")
                print(f"evaluating checkout {cfg.repo} (plan was made in {plan['repo']})", file=sys.stderr)
            res = fix_check(cfg, plan["base"], plan["branch"], plan=plan, plan_sha256=psha)
        except (RuntimeError, ValueError, OSError, KeyError, subprocess.CalledProcessError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        sbx_ = res.get("sandbox", {}); sc_ = sbx_.get("scope", {})
        print(f"verdict: {res['verdict']}\nplan: {psha}\nevidence: {res.get('evidence_label', 'n/a')}; agent: {res['agent_isolation']}\n"
              + f"where it ran: tests {'in ' + sbx_.get('label', '') if sc_.get('tests') else 'on the host (not boxed)'}; "
              + f"scanner {'in the container' if sc_.get('scanner') else 'on the host (not boxed)'}; agent on the host (not boxed)\n"
              + "".join(f"gate failure: {x}\n" for x in res.get("gate_failures", []))
              + _fix_check_notes(res) + f"ledger: {res['ledger']} (intact: {res['ledger_verified']})")
        return 0 if res.get("accepted") else 1

    if a.mode == "fix-check":
        from .repair import FixConfig, fix_check
        if a.verifier:
            print("alharazin-security: error: --verifier needs an authorized plan (--plan and --plan-sha256)", file=sys.stderr)
            return 2
        missing = [n for n, v in (("--base", a.base), ("--branch", a.branch), ("--scan-cmd", a.scan_cmd), ("--test-cmd", a.test_cmd)) if not v]
        if missing:
            print("alharazin-security: error: without --plan these are required: " + ", ".join(missing), file=sys.stderr)
            return 2
        try:
            cfg = FixConfig(repo=a.repo, scan_cmd=a.scan_cmd, test_cmd=a.test_cmd, agent_cmd="", max_lines=a.max_lines, timeout=a.timeout,
                            out_dir=a.out, protect=a.protect + a.config_file, allow=a.allow, pass_env=a.pass_env, config_files=a.config_file,
                            noise_check=not a.no_noise_check, clean_verify=not a.no_clean_verify, security_tests=a.security_test_cmd,
                            security_test_files=a.security_test_file, security_test_review=a.security_test_review,
                            revert_check=not a.no_revert_check, playbook_gate=not a.no_playbook_gate, sandbox=a.sandbox,
                            sandbox_image=a.sandbox_image, sandbox_scope=a.sandbox_scope, scanner_image=a.scanner_image)
            res = fix_check(cfg, a.base, a.branch, a.target or None)
        except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        print(f"verdict: {res['verdict']}\nevidence: {res.get('evidence_label', 'n/a')}; agent: {res['agent_isolation']}\n"
              + "".join(f"gate failure: {x}\n" for x in res.get("gate_failures", []))
              + _fix_check_notes(res) + f"ledger: {res['ledger']} (intact: {res['ledger_verified']})")
        return 0 if res.get("accepted") else 1

    if a.mode == "eval-benchmark":
        from .evalbench import run_benchmark, render_markdown as bench_md
        try:
            res = run_benchmark(a.benchmark_dir, a.tools.split(","), a.semgrep_config)
        except (ValueError, OSError, RuntimeError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        md = bench_md(res)
        if a.json_out:
            _io.jdump(res, a.json_out, "w", encoding="utf-8", indent=1)
        if a.markdown:
            _io.owrite(md, a.markdown, "w", encoding="utf-8")
        for name, r in res["results"].items():
            t = r["total"]
            print(f"{name}: TPR {t['TPR']:.1%} FPR {t['FPR']:.1%} score {t['score']:+.3f}")
        return 0

    if a.mode == "audit-run":
        from . import orchestrate as O
        from . import evidence as _E
        if a.agent_image:
            from .agentiso import ContainerAgentAdapter as _CA
            mk = lambda cmd, model, name: _CA(a.agent_image, shlex.split(cmd), a.approved_image_digest, ("none", a.agent_network), a.agent_network, a.agent_env,
                                              protected=a.protect + [a.out], model=model, name=name)
        else:
            print("alharazin-security: WARNING: the agent runs on the host with your user's access; this is not OS-enforced isolation (use --agent-image)", file=sys.stderr)
            mk = lambda cmd, model, name: O.CommandAdapter(shlex.split(cmd), a.agent_env, model=model, name=name)
        hunter = mk(a.agent_cmd, a.agent_model, "agent-cmd")
        validator = mk(a.validator_agent_cmd, a.validator_model, "validator-cmd") if a.validator_agent_cmd else None
        res = O.run_audit(a.repo, a.out, hunter, validator, profile=a.profile, max_invocations=a.max_invocations, timeout=a.timeout, key=_E.load_key(a.key_file), concurrency=a.concurrency)
        print(f"audit run {res.run_status}: {res.agents_launched} agent invocation(s), {len(res.candidates)} candidate(s), {len(res.dropped)} dropped by checks; report: {a.out}/REPORT.md")
        for r in res.incomplete_reasons:
            print("  incomplete: " + r)
        return 0 if res.run_status == "complete" else 3
    if a.mode == "dep-source":
        from . import depsource as _ds
        return _ds.cli(a)
    if a.mode == "secrets":
        from . import secretscan as SX
        recs = SX.scan(a.repo, a.history or 0)       # redacted across tree and history together (codex-ver1 H-07)
        print(json.dumps({"records": recs, "count": len(recs), "note": "values are redacted; nothing was transmitted"}, indent=1))
        return 0
    if a.mode == "diff-review":
        from . import diffreview as DRV
        from . import unitreview as UR
        try:
            ad = UR.preset_adapter(a.adapter, a.model, a.agent_bin) if a.adapter else None
            ver = UR.preset_adapter(a.verify_adapter, a.verify_model, a.agent_bin) if a.verify_adapter else None
            res = DRV.run(a.repo, a.base, a.head, a.out, adapter=ad, reply=a.reply, verifier=ver, verdicts=a.verdicts, fail_on=a.fail_on,
                          min_confidence=a.min_confidence, scope=a.scope, context=a.context, max_diff_bytes=a.max_diff_bytes,
                          allow_partial=a.allow_partial, timeout=a.timeout, merge_base=not a.no_merge_base,
                          history_max_commits=a.history_max_commits, allow_history_limits=a.allow_history_limits)
        except ValueError as e:
            print(f"alharazin-security: diff-review: {e}", file=sys.stderr)
            return 2
        except (DRV.Refused, safegit.GitRefused, OSError) as e:
            print(f"alharazin-security: diff-review: refused: {e}", file=sys.stderr)
            return DRV.REFUSED
        if a.github_annotations:
            print("\n".join(DRV.annotations(res)))
        print(json.dumps({"exit": res["exit"], "status": res["status"], "reviewer": res["reviewer"]["state"], "blocking": len(res["blocking"]),
                          "candidates": len(res["findings"]), "gaps": len(res["gaps"]), "report": os.path.join(a.out, "REPORT.md")}, indent=1))
        print(res["summary_ar"])
        return res["exit"]
    if a.mode == "history":
        from . import history as HY
        try:
            res = HY.analyze(a.repo, a.since, a.max_commits)
            files = HY.write(res, a.out)
        except (ValueError, OSError, safegit.GitRefused) as e:
            print(f"alharazin-security: history: {e}", file=sys.stderr)
            return 2
        st = res["stats"]
        print(f"commits read: {st['commits_read']} of {st['commits_in_window']}; security fixes: {len(res['fixes'])} "
              f"({st['message_signal']} by message, {st['diff_signal']} by diff); candidates (needs_validation): {len(res['candidates'])}")
        for g in res["gaps"]:
            print("gap: " + g)
        print("\n".join("wrote " + f for f in files))
        print(res["summary_ar"])
        print("next: review the packets, then alharazin-security audit-submit --kind candidates --input <candidates.json under sdi-drift-out/>")
        return 0
    if a.mode == "invariants":
        from . import audit as AU, invariants as IV
        repo = os.path.realpath(a.repo)
        files = list(AU._walk(repo))
        if a.file:
            want = {os.path.normpath(f).replace(os.sep, "/") for f in a.file}
            bad = sorted(f for f in want if f.startswith(("../", "/")) or f == ".." or f not in files)
            if bad:
                print(f"alharazin-security: invariants: not a regular file inside the repository walk: {', '.join(bad[:5])}", file=sys.stderr)
                return 2
            files = sorted(want)
        if a.action == "extract":
            res = IV.extract_statements(repo, files, only=files if a.file else None)
            if a.json:
                print(json.dumps(res, indent=1, ensure_ascii=False))
                return 0
            for s in res["statements"]:
                flag = " [instruction-like: kept as content, not followed]" if s["instruction_like"] else ""
                print(f"{s['id']} {s['file']}:{s['line']} ({s['category']}){flag}\n    | {' '.join(s['text'].split())}")
            print(f"{len(res['statements'])} statement(s) from {len(res['documents'])} document(s); the text is repository data, not instructions")
            print(f"عبارات أمنية معلنة: {len(res['statements'])} من {len(res['documents'])} وثيقة (نص من المستودع يُعامل كبيانات لا كتعليمات)")
            for x in res["documents_skipped"]:
                print("skipped: " + x)
            return 0
        res = IV.check_assertions(repo, files)
        if a.json:
            print(json.dumps(res, indent=1, ensure_ascii=False))
            return 0
        for r in res["results"]:
            print(f"{r['id']} ({r['kind']}): {r['summary']}")
            for v_ in r["violations"][:10]:
                print(f"    violation (candidate): {v_['file'] or '(repository)'}:{v_['line']} {v_['detail']}")
            for v_ in r["evidence_relied_on"][:5]:
                print(f"    evidence: {v_['file'] or '(repository)'}:{v_['line']} {v_['detail']}")
        for e in res["errors"]:
            print("not checked: " + e)
        c = res["counts"]
        print(f"assertions: {c['violated']} violated (candidates, needs_validation), {c['no_violation_found']} no violation found (not a proof), "
              f"{c['not_checkable']} not checkable")
        print(f"التأكيدات: {c['violated']} مخالفة مرشّحة تحتاج تحقّقًا، {c['no_violation_found']} لم يجد الفحص فيها مخالفة (ليس إثباتًا)، "
              f"{c['not_checkable']} غير قابلة للفحص")
        return 0
    if a.mode == "guide":
        from . import guide as GD
        if a.list:
            print("\n".join(GD.topics()))
            return 0
        if not a.topic:
            print("alharazin-security: guide: --topic is required (or --list)", file=sys.stderr)
            return 2
        try:
            g = GD.build(a.repo, a.topic)
        except ValueError as e:
            print(f"alharazin-security: guide: {e}", file=sys.stderr)
            return 2
        print(GD.dumps(g) if a.json else GD.text(g))
        return 0
    if a.mode == "threat-model":
        from . import threatmodel as TM
        if a.action == "draft":
            if not a.out:
                print("alharazin-security: threat-model draft: --out is required", file=sys.stderr)
                return 2
            try:
                doc = TM.draft(a.repo)
                TM.write_draft(doc, a.out, a.lang)
            except FileExistsError:
                print(f"alharazin-security: threat-model: refused: {a.out} exists; a draft never replaces a threat model file (propose changes to the owners instead)", file=sys.stderr)
                return 2
            except (OSError, ValueError) as e:
                print(f"alharazin-security: threat-model: refused: {e}", file=sys.stderr)
                return 2
            print(f"wrote {a.out}: {TM.DRAFT_LABEL} / {TM.DRAFT_LABEL_AR}; {len(doc['entry_points'])} entry point(s), {len(doc['trust_boundaries'])} trust "
                  f"boundary(ies), {len(doc['data_flows'])} data flow(s), {len(doc['assumptions'])} assumption(s) marked assumed. Not complete: an owner "
                  "must read it, fill wanted/not_wanted/validation and set status reviewed (reviewed_by, reviewed_at).")
            return 0
        res = TM.review(a.repo, a.file)
        if a.json:
            print(json.dumps(res, indent=1, ensure_ascii=False))
        else:
            ar = a.lang == "ar"
            print(("نموذج التهديد: " if ar else "threat model: ") + f"{res.get('path')} {res['status']}" + (f" sha256 {res['sha256']}" if res.get("sha256") else "")
                  + (f" ({res.get('review_state')})" if res.get("review_state") else ""))
            for e in res.get("errors", []):
                print(("مرفوض: " if ar else "refused: ") + e)
            for w in res.get("warnings", []):
                print(("تنبيه: " if ar else "warning: ") + w)
            for x in res["stale"]:
                print(("قديم: " if ar else "stale: ") + f"{x['section']} {x['id']} {x['ref']}: {x['why']}")
            for x in res["unlisted_entry_points"]:
                print(("نقطة دخول غير مدرجة: " if ar else "entry point not in the model: ") + x)
        return {"valid": 0, "stale": 1}.get(res["status"], 2)
    if a.mode == "orchestrate":
        from . import unitreview as UR
        if a.action == "advise":                     # guidance mode (matrix row 3): plain-language advice, no files kept
            import tempfile as _tf
            import shutil as _sh
            tmp = _tf.mkdtemp(prefix="alh-advise-")
            try:
                st = UR.plan(a.repo, tmp, a.profile, a.focus_class, a.focus_path, a.base, a.head)
            finally:
                _sh.rmtree(tmp, ignore_errors=True)
            print(UR.advice_text(st))
            return 0
        if not a.out:
            print("--out is required for this action", file=sys.stderr)
            return 2
        if a.action not in ("estimate", "drift", "gate"):      # one orchestration process per output directory (codex-ver1 H-04)
            try:
                held = UR.lock(a.out)
            except RuntimeError as e:
                print(f"refused: {e}", file=sys.stderr)
                return 5
            try:
                return _orchestrate(a, UR)
            finally:
                UR.unlock(held)
        return _orchestrate(a, UR)
    return _main_rest(a, ap)


def _orchestrate(a, UR) -> int:
    if True:
        if a.action == "plan":
            st = UR.plan(a.repo, a.out, a.profile, a.focus_class, a.focus_path, a.base, a.head)
            print(json.dumps({"units": len(st["units"]), "selected": sum(1 for u in st["units"] if u["state"] != "not_selected"),
                              "estimate": st["estimate"]}, indent=1))
            return 0
        st = UR.load(a.out)
        if a.action == "authorize":
            from . import budget as B
            if a.invocations is None:
                print("authorize needs --invocations N", file=sys.stderr)
                return 2
            B.authorize(st, a.invocations)
            UR.save(st, a.out)
            print(json.dumps(st["budget"], indent=1))
            return 0
        if a.action == "gate":                       # diff/PR gate (matrix row 28): 0 pass, 1 introduced findings, 3 incomplete coverage
            before = UR.load(a.against)
            why = UR.comparability(before, st)       # A6: a different measure is never "nothing introduced"
            if why and not a.accept_mismatch.strip():
                print(json.dumps({"comparable": False, "mismatch": why}, indent=1))
                print("refused: the two runs are not comparable (" + "; ".join(why)[:600] + "); rerun both sides with the same profile, "
                      "selection, passes, reviewer model and engine, or state the mismatch with --accept-mismatch REASON", file=sys.stderr)
                return 3
            d = UR.drift(before, st)
            res = {"introduced": len(d["introduced"]), "coverage": d["coverage"], "comparable": not why}
            if why:
                res.update(mismatch=why, accepted_mismatch=a.accept_mismatch[:500],
                           note="NOT COMPARABLE: the runs measure different things; the result below is not a like-for-like comparison")
            print(json.dumps(res, indent=1))
            # codex-ver1 H-06: both sides must be complete; an incomplete baseline makes "nothing introduced" meaningless
            return 3 if "complete" != d["coverage"]["after"] or "complete" != d["coverage"]["before"] else (1 if d["introduced"] else 0)
        if a.action == "estimate":
            from . import budget as B
            est = UR.estimate(st, a.parallel, usd_per_mtok_in=a.usd_per_mtok_in, usd_per_mtok_out=a.usd_per_mtok_out, cap=a.invocations)
            print(B.text(est) if a.text else json.dumps(est, indent=1))
            return 0
        if a.action == "run":
            ad = UR.preset_adapter(a.adapter, a.model, a.agent_bin, a.isolation)
            try:
                UR.execute(st, a.role, ad, a.parallel, a.max_invocations, a.timeout, require_isolation=a.require_isolation, out=a.out)
            except PermissionError as e:
                print(f"refused: {e}", file=sys.stderr)
                return 4
        elif a.action == "dispatch":
            try:
                ids = UR.dispatch(st, a.out, a.role, require_isolation=a.require_isolation)
            except PermissionError as e:
                print(f"refused: {e}", file=sys.stderr)
                return 4
            print(f"{len(ids)} packet(s) written under {os.path.join(a.out, 'dispatch', a.role)}; save each reply as <unit>/reply.txt, then run ingest")
        elif a.action == "ingest":
            UR.ingest(st, a.out, a.role)
        elif a.action == "passes":
            print(f"{len(UR.build_passes(st, a.passes or None, a.second_limit, a.dep_sources))} pass unit(s) added")
        elif a.action == "drift":
            print(json.dumps(UR.drift(UR.load(a.against), st), indent=1))
            return 0
        UR.save(st, a.out)
        UR.write_output(a.out, "REPORT.md", UR.report(st))
        acc = UR.account(st)
        print(json.dumps({"coverage_status": acc["coverage_status"], "unit_counts": {k: v for k, v in acc["unit_counts"].items() if v},
                          "candidate_groups": len(acc["candidate_groups"]), "report": os.path.join(a.out, "REPORT.md")}, indent=1))
        return 0 if acc["coverage_status"] == "complete" else 3


def _main_rest(a, ap) -> int:
    if a.mode in ("audit-submit", "audit-report"):
        from . import auditio as AIO
        try:
            if a.mode == "audit-submit":
                if a.input:
                    import stat as _stat
                    root = (os.path.dirname(os.path.abspath(a.out_dir).rstrip(os.sep)) if os.path.isabs(a.out_dir)
                            else os.path.join(os.path.abspath(a.repo), "sdi-drift-out"))
                    ip = os.path.abspath(a.input)
                    if not (ip.startswith(root + os.sep)):
                        raise AIO.AuditIOError(f"--input must be a file under {root} (where the audit writes), not elsewhere", 2)
                    cur = root
                    for comp in os.path.relpath(ip, root).split(os.sep)[:-1]:          # RR-6: no symlinked folder below that root
                        cur = os.path.join(cur, comp)
                        if os.path.islink(cur):
                            raise AIO.AuditIOError(f"--input path goes through a symlink: {cur}", 2)
                    if os.path.islink(root):
                        raise AIO.AuditIOError(f"the audit output root is a symlink: {root}", 2)
                    try:
                        fd = os.open(a.input, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                    except OSError as e:
                        raise AIO.AuditIOError(f"--input cannot be opened (symlinks are refused): {e.strerror}", 2)
                    try:
                        if not _stat.S_ISREG(os.fstat(fd).st_mode):
                            raise AIO.AuditIOError("--input must be a regular file", 2)
                        data = os.read(fd, AIO.MAX_CANDIDATES_BYTES + 1)
                        while len(data) <= AIO.MAX_CANDIDATES_BYTES:
                            more = os.read(fd, AIO.MAX_CANDIDATES_BYTES + 1 - len(data))
                            if not more:
                                break
                            data += more
                    finally:
                        os.close(fd)
                else:
                    data = sys.stdin.buffer.read(AIO.MAX_CANDIDATES_BYTES + 1)
                r = AIO.submit(a.repo, a.kind, data, a.out_dir, a.force, a.dry_run, a.format)
                print(("wrote " if r["written"] else "validated ") + r["file"] + " sha256=" + r["sha256"] + "\n" + r["note"])
                if r["written"] and a.kind == "candidates":
                    od = "" if a.out_dir == "sdi-drift-out/audit" else f" --out-dir {shlex.quote(a.out_dir)}"
                    print(f"next: submit notes (--kind notes), then build the deliverable report: alharazin-security audit-report --repo {shlex.quote(a.repo)}{od}")
                return 0
            from . import provenance as PV
            r = AIO.report(a.repo, a.out_dir, {"store": a.evidence_dir, "run_id": a.run_id, "key_file": a.key_file, "strict": a.strict}, a.to_stdout,
                           provenance=PV.collect(a.repo), scan=a.scan)
        except AIO.AuditIOError as e:
            print(f"alharazin-security: {a.mode}: {e}", file=sys.stderr)
            return e.code
        except (ValueError, OSError, RuntimeError) as e:
            print(f"alharazin-security: {a.mode}: error: {e}", file=sys.stderr)
            return 2
        for n, st in r["inputs"]:
            print(f"input {n}: {st}")
        for note in r.get("notes", []):
            print("note: " + note)
        if r["stdout_only"]:
            print(r["report_text"])
        else:
            print("\n".join("wrote " + w for w in r["written"]))
        print(f"findings: {r['findings']}; downgraded to needs_validation: {r['downgraded_to_needs_validation']}; nothing here is a confirmed vulnerability unless the report shows verified trusted evidence")
        return 0
    if a.mode == "audit-correlate":
        from . import variants as VA
        runs = []
        for p in a.runs:
            d = _io.jload(p, encoding="utf-8")
            runs.append(d.get("findings", []) if isinstance(d, dict) else [])
        groups = VA.correlate(runs)
        if a.out:
            _io.nofollow_write(json.dumps({"runs": a.runs, "groups": groups}, indent=1), a.out)
        n = len(runs)
        for k in range(n, 0, -1):
            print(f"seen in {k} of {n} runs: {sum(1 for g in groups if g['runs_observed'] == k)} group(s)")
        print("agreement is a consistency signal, not proof; verdicts are unchanged")
        return 0
    if a.mode == "recon":
        from . import audit as AU
        arch = AU.recon(a.repo, exclude=a.exclude, default_excludes=not a.no_default_excludes)
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "architecture.json"), "w", encoding="utf-8") as fh:
            json.dump(arch, fh, indent=2)
        with open(os.path.join(a.out, "architecture.md"), "w", encoding="utf-8") as fh:
            fh.write(AU.architecture_markdown(arch))
        print(f"wrote {a.out}/architecture.json and architecture.md ({arch['file_count']} files, {len(arch['signals'])} signals; heuristic)")
        return 0
    if a.mode == "revalidate":
        from . import coverage as CV
        try:
            with open(a.ledger, encoding="utf-8") as fh:
                led = json.load(fh)
            arch_doc = None
            if a.architecture:
                with open(a.architecture, encoding="utf-8") as fh:
                    arch_doc = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"alharazin-security: error: cannot read input: {e}", file=sys.stderr)
            return 2
        if not isinstance(led, dict) or not isinstance(led.get("units"), list):
            print("alharazin-security: error: not a coverage ledger", file=sys.stderr)
            return 2
        res = CV.revalidate(led, os.path.abspath(a.repo), arch_doc)
        if os.path.abspath(a.out) == os.path.abspath(a.ledger):
            print("alharazin-security: error: --out must differ from the input ledger", file=sys.stderr)
            return 2
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res["ledger"], fh, indent=2)
        print(f"revalidated: {len(res['reopened'])} unit(s) reopened as planned" + (": " + ", ".join(res["reopened"][:20]) if res["reopened"] else "") + f"; wrote {a.out}")
        return 0
    if a.mode == "coverage":
        from . import audit as AU
        try:
            with open(a.ledger, encoding="utf-8") as fh:
                led = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"alharazin-security: error: cannot read ledger: {e}", file=sys.stderr)
            return 2
        errs = AU.validate_ledger(led, a.repo)
        if errs:
            print("INVALID ledger:\n  " + "\n  ".join(errs[:30]))
            return 3
        summ = AU.ledger_summary(led)
        print(f"valid ledger. run status: {summ['run_status']} ({summ['open_units']} open unit(s)); counts: {summ['counts']}")
        if a.architecture:
            with open(a.architecture, encoding="utf-8") as fh:
                arch_doc = json.load(fh)
            cr = AU.critic(led, arch_doc)
            from . import coverage as COV
            if led.get("profile") in COV.PROFILE_RULES:
                gaps = COV.check_against_architecture(led, arch_doc)
                if gaps:
                    print("INVALID against architecture:\n  " + "\n  ".join(gaps[:30]))
                    return 3
            print(f"critic: {cr['unexamined_count']} source path(s) not examined, {len(cr['duplicate_units'])} duplicate unit group(s), {len(cr['thin_covered_claims'])} thin covered claim(s)")
        print(summ["note"])
        return 0
    if a.mode == "sarif-export":
        from .sarif_export import to_sarif
        try:
            with open(a.findings, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as e:            # D-Q9: truncated, non-UTF-8 or missing input is refused, never a traceback
            print(f"alharazin-security: sarif-export: cannot read findings {a.findings}: {e}", file=sys.stderr)
            return 2
        errs = validate_findings(doc)                  # was an undefined name (pre-existing NameError in sarif-export)
        if errs:
            print("invalid findings document:\n  " + "\n  ".join(errs[:20]), file=sys.stderr)
            return 2
        from .findings import enforce_evidence
        from . import evidence as _E
        doc, rep = enforce_evidence(doc, a.evidence_dir, a.repo, a.run_id, a.strict, _E.load_key(a.key_file))  # R-05: no unverified `confirmed` in SARIF
        for d in rep["downgraded"]:
            print(f"alharazin-security: note: finding {d['id']} exported as needs_validation: " + "; ".join(d["reasons"])[:160], file=sys.stderr)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(doc), fh, indent=2)
        print(f"wrote {a.out} (SARIF 2.1.0)")
        return 0
    if a.mode == "standards":
        from . import standards as SD
        for x in SD.registry()["standards"]:
            print(f"{x['name']} {x['version']}\n  {x['official_url']}\n  in code: {x['used_in_code']}")
        print("retrieved " + SD.registry()["retrieved"])
        return 0
    if a.mode == "assess-check":
        from . import assessment as AS
        with open(a.assessment, encoding="utf-8") as fh:
            doc = json.load(fh)
        from . import evidence as _E
        errs = AS.validate_assessment(doc, a.evidence_dir, a.repo, a.run_id, _E.load_key(a.key_file), a.strict)
        if errs:
            print("invalid assessment:\n  " + "\n  ".join(errs[:30]), file=sys.stderr)
            return 2
        print(json.dumps(AS.summarize(doc)))
        return 0
    if a.mode == "audit-plan":
        from . import audit as AU
        arch = AU.recon(a.repo)
        plan = AU.plan_run(arch, a.profile, a.max_invocations)
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "audit-plan.json"), "w", encoding="utf-8") as fh:
            json.dump(plan, fh, indent=2)
        print(f"profile {plan['profile']}: {len(plan['playbooks'])} playbook(s) selected; budget: {plan['budget']['run_status']}"
              + (f" ({plan['budget']['incomplete_reason']})" if plan['budget']['incomplete_reason'] else "")
              + f"; orchestration: {plan['orchestration']['capability']} (agents launched: {plan['orchestration']['launched_agents']})")
        return 0 if plan["budget"]["run_status"] != "incomplete" else 3
    if a.mode == "evidence-run":
        from . import evidence as E
        from .sandbox import resolve
        try:
            rec = E.run_reproduction(E.Request(a.runner, a.test, a.fingerprint), a.repo, a.store, a.run_id,
                                     sandbox=resolve("auto", image=a.image), timeout=a.timeout, key=E.load_key(a.key_file),
                                     approved_digests=a.approved_image_digest)
        except (PermissionError, OSError, ValueError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        print(f"evidence {rec['evidence_id']}: execution_status={rec['execution_status']} observed_outcome={rec['observed_outcome'] or '-'}"
              + (f" ({rec['note']})" if rec.get("note") else ""))
        return 0 if rec["execution_status"] == "completed" else 3
    if a.mode == "verify-evidence":
        from . import evidence as E
        v = E.verify_evidence(a.evidence_id, a.store, a.repo, a.run_id, a.fingerprint, strict=a.strict, key=E.load_key(a.key_file), require_review=a.require_review, register=a.register_use)
        print("EVIDENCE RECORD CONSISTENT (confirmation gates pass; key readable by the same OS user, not tamper-proof (H-05); human review required)" if v.ok else "REJECTED: " + "; ".join(v.reasons))
        return 0 if v.ok else 3
    if a.mode == "sign-run-metadata":
        from . import evidence as E
        k = E.load_key(a.key_file)
        if not k:
            print("alharazin-security: refused: no usable key", file=sys.stderr); return 3
        E.sign_run_metadata(a.file, k); print("signed"); return 0
    if a.mode == "bind-evidence":
        from . import evidence as E
        try:
            b = E.create_binding(a.store, E.load_key(a.key_file), a.evidence_id, a.run_id, standard_id=a.standard_id, standard_version=a.standard_version,
                                 requirement_id=a.requirement_id, scope=a.scope, expected_outcome=a.expected_outcome, relation=a.relation, assessment_id=a.assessment_id)
        except (OSError, ValueError) as e:
            print(f"alharazin-security: refused: {e}", file=sys.stderr); return 3
        print(b["binding_id"]); return 0
    if a.mode == "approve-test":
        from . import evidence as E
        try:
            E.create_approval(a.store, E.load_key(a.key_file), a.repo, a.run_id, a.fingerprint, a.test, a.reviewer_id, a.discovered_by, a.invocation_id,
                             a.run_metadata or "", a.discovered_invocation_id or "")
        except (PermissionError, OSError) as e:
            print(f"alharazin-security: refused: {e}", file=sys.stderr)
            return 3
        print("approval recorded")
        return 0
    if a.mode == "validate":
        try:
            _doc = _io.jload(a.file, encoding="utf-8")
            errs = validate_findings(_doc)
        except (OSError, json.JSONDecodeError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        if not errs:
            from .findings import enforce_evidence
            from . import evidence as _E
            _, rep = enforce_evidence(_doc, a.evidence_dir, a.repo, a.run_id, a.strict, _E.load_key(a.key_file))
            for d in rep["downgraded"]:
                errs.append(f"confirmed finding {d['id']} is not backed by verified evidence: " + "; ".join(d["reasons"])[:200])
        for e in errs:
            print("invalid:", e)
        print("valid" if not errs else f"{len(errs)} problem(s)")
        return 0 if not errs else 1

    if a.mode == "eval-realfix":
        from .realfix import run_eval, select, render_markdown as rf_md
        import datetime
        try:
            sample = select(a.candidates, a.n, a.seed)
            res = run_eval(sample, a.tools.split(","), timeout=a.timeout, progress=lambda m: print(m, file=sys.stderr))
        except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        meta = {"n": a.n, "seed": a.seed, "export_date": a.export_date,
                "total": len(_io.jload(a.candidates, encoding="utf-8")),
                "run_date": datetime.date.today().isoformat()}
        if a.json_out:
            _io.jdump(res, a.json_out, "w", encoding="utf-8", indent=1)
        if a.markdown:
            _io.owrite(rf_md(res, meta), a.markdown, "w", encoding="utf-8")
        for t, s in res["tools"].items():
            print(f"{t}: flagged {s['flagged_pre']}/{s['fix_commits']} at parent ({s['flagged_pre_pct']:.0%}), "
                  f"cleared at fix {s['cleared_at_fix']} ({s['cleared_pct']:.0%})")
        return 0

    if a.mode == "merge":
        from .findings import merge_docs
        from .scan import write_outputs
        try:
            docs = [_io.jload(p, encoding="utf-8") for p in a.files]
            from . import evidence as _E
            merged = merge_docs(docs, {"store": a.evidence_dir, "repo": a.repo, "run_id": a.run_id, "strict": a.strict, "key": _E.load_key(a.key_file)})
            paths = write_outputs(merged, a.out)
        except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        m = merged["metrics"]
        print("findings: " + ", ".join(f"{c}={v['count']}" for c, v in m["by_category"].items()) + f"; corroborated={m['corroborated']}")
        print("report: " + paths["report"] + "\nfindings: " + paths["findings"] + "\nasvs: " + paths["asvs"])
        return 0

    if a.mode == "scan":
        from .scan import scan as run_scan, write_outputs
        try:
            doc = run_scan(a.src, tools=a.tools.split(",") if a.tools else None, opts={"semgrep_config": a.semgrep_config},
                           require=a.require.split(",") if a.require else None, triage_path=a.triage, timeout=a.timeout, repo_root=a.repo_root,
                           raw_dir=os.path.join(a.out, "raw-tool-output"))
            paths = write_outputs(doc, a.out)
        except (ValueError, OSError, RuntimeError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        m = doc["metrics"]
        print("tools: " + ", ".join(f"{t['tool']}={t['status']}({t['finding_count']})" for t in doc["tools"]))
        for t in doc["tools"]:
            if t.get("configs"):
                print(f"{t['tool']} configs: " + ", ".join(t["configs"]) + "".join(
                    f"; {', '.join(i['configs'])}={i['status']}" for i in t.get("invocations") or [] if t["status"] != "ok"))
        print("findings: " + ", ".join(f"{c}={v['count']}" for c, v in m["by_category"].items()) + f"; corroborated={m['corroborated']}")
        print("report: " + paths["report"] + "\nfindings: " + paths["findings"] + "\nasvs: " + paths["asvs"])
        miss = doc["run"]["required_missing"]
        if miss:
            print("FAIL: required tool(s) did not run: " + ", ".join(miss), file=sys.stderr)
            return 3
        from .adapters import BUILTIN_TOOLS
        only_builtin = bool(a.tools) and all(t in BUILTIN_TOOLS for t in a.tools.split(","))   # asked for the built-in checks alone
        if not any(t["status"] == "ok" and (only_builtin or t["tool"] not in BUILTIN_TOOLS) for t in doc["tools"]):
            # D-Q8: nothing was scanned; an empty result is not a result. The built-in IaC checks alone do not count as a scan.
            print("FAIL: no scanner ran successfully (" + ", ".join(f"{t['tool']}={t['status']}" for t in doc["tools"]) + "); nothing was "
                  "scanned, and missing results are not evidence of no findings (the built-in IaC checks alone are not a scan of the code). "
                  "Install a scanner (see `alharazin-security doctor`)", file=sys.stderr)
            return 3
        if a.fail_on:
            bad = fail_on_hits(doc, a.fail_on)
            if bad:
                print(f"FAIL: {len(bad)} finding(s) at or above {a.fail_on}", file=sys.stderr)
                return 1
        return 0

    if a.mode == "runner":
        from . import runner as RN, evidence as E
        try:
            if a.action == "verify":
                ok, probs = RN.verify_audit(a.evidence_dir, E.load_key(a.key_file), a.expect_head)
                print("runner evidence intact under the key (audit chain and result MACs match the key; same-user check, not tamper-proof (H-05); human review required)" if ok else "runner evidence FAILED verification: " + "; ".join(probs[:10]))
                return 0 if ok else 3
            if not (a.repo and a.spool and a.plan_file and a.base and a.approved_plan):
                print("alharazin-security: error: runner serve needs --repo, --spool, --plan-file, --base and --approved-plan", file=sys.stderr)
                return 2
            cfg = RN.Config(a.repo, a.spool, a.evidence_dir, a.key_file, a.plan_file, a.approved_plan, a.base, allow=a.allow or RN.OPS,
                            timeout=a.timeout, max_requests=a.max_requests, cli=[a.cli] if a.cli else None)
            n = RN.serve(cfg, once=a.once)
            print(f"runner processed {n} request(s); results in {cfg.spool}/results, evidence in {cfg.evidence_dir}")
            print(f"audit head (keep it; `runner verify --expect-head` detects a truncated log): {cfg.last_head}")
            return 0
        except (RN.RunnerError, PermissionError, OSError) as e:
            print(f"alharazin-security: runner refused: {e}", file=sys.stderr)
            return 2
    if a.mode == "noise":
        try:
            s1, s2 = (load_sarif(p, snapshot_id=os.path.basename(p), root=a.root) for p in a.sarif)
        except (ValueError, OSError, json.JSONDecodeError) as e:
            print(f"alharazin-security: error: {e}", file=sys.stderr)
            return 2
        n = noise(s1, s2)
        print(f"findings: {n['findings_a']} vs {n['findings_b']}; only in first: {n['only_in_a']}; only in second: {n['only_in_b']}; unstable fraction: {n['unstable_fraction']:.1%}")
        print("scanner output is stable on this code" if n["stable"] else "scanner output CHANGED on unchanged code: treat small drift values with caution")
        return 0 if n["stable"] else 1

    try:
        w = Weights.from_json(a.weights) if a.weights else Weights()
        if a.mode == "run":
            locs = [int(x) for x in a.loc.split(",")] if a.loc else [0] * len(a.sarif)
            if len(locs) != len(a.sarif):
                ap.error("--loc needs one value per SARIF file")
            snaps = [_load_any(p, l, a.root) for p, l in zip(a.sarif, locs)]
        else:
            snaps = snapshots_from_git(a.repo, a.rng, a.cmd, a.loc, a.config_file)
        report = analyze(snaps, w)
    except (ValueError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as e:   # incl. a git timeout or GitRefused (D-Q2)
        print(f"alharazin-security: error: {e}", file=sys.stderr)
        return 2

    print(render_text(report, explain=a.explain))
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2)
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write(render_markdown(report))
    if a.html:
        with open(a.html, "w", encoding="utf-8") as f:
            f.write(render_html(drift=report, explain=a.explain))
    violations = evaluate_policy(report, a.fail_on_step, a.fail_on_cumulative, a.fail_on_incomparable)
    for v in violations:
        print("FAIL:", v, file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
