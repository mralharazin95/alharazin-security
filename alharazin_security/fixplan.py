"""Frozen repair plan for native (host-agent) remediation.

Why this exists: in native mode the host coding agent both writes the patch AND types the `fix-check` command. Without a plan the
agent could weaken its own grading (`--no-revert-check`, `--allow '*'`, `--test-cmd true`, an edited rule file). The plan freezes,
BEFORE any patch is written and before the user authorizes the repair:
- the base commit and the branch the patch must live on;
- the scanner command, the test command, the security tests (with the sha256 of each security test file at the base);
- the sha256 of every scanner config / rule file;
- the exact findings in scope (from a scan of the base), so the user authorizes concrete findings;
- the gate settings, always strict (mutation check, fresh checkout, noise check, CWE playbook, no extra allowed files);
- a fingerprint of the verifier itself (this package's source files, and the wheel RECORD when installed).
The plan's sha256 is shown to the user, who authorizes THAT plan. `fix-check --plan` takes every setting from the plan and refuses
any change; `verify-repair --plan-sha256` checks the report was produced under the authorized plan.

Honest limit (native mode): the host agent runs with the user's permissions, so it could still edit files outside git. The plan does
not prevent that; it makes it detectable (hash mismatch -> refusal), and the human compares the plan fingerprint they authorized."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import secrets
from typing import Dict, List, Optional

from . import _io

SCHEMA = "alharazin-fix-plan/1"
PLAN_DIR = "fix-plan"
OWN_OUT = "sdi-drift-out"                      # the tool's own output root inside a repository (default --out)
HOST_IDENTITY = ["-c", "user.name=host-agent (via alharazin-security fix-commit)", "-c", "user.email=host-agent@alharazin-security.invalid"]


def _run(args, repo):
    from .repair import run_git, trust_repo
    trust_repo(repo)
    return run_git(args, repo, text=False)


def _git(repo: str, *args: str, check: bool = True) -> str:
    from .repair import run_git, trust_repo
    trust_repo(repo)
    r = run_git(list(args), repo)                      # trusted git context (closure review): repository config, hooks and info/ unread
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {r.stderr.strip()[:300]}")
    return r.stdout


def _strict(fn):
    from .repair import strict_git
    return strict_git(fn)


def _refuse_submodules(repo: str) -> None:
    """MR9-1 (host path): before any status, diff or add, a repository with a submodule (in HEAD or in the index) is refused, as in fix /
    fix-check: git would start a child git inside the submodule that reads that submodule's own configuration."""
    from .repair import refuse_submodules, run_git, trust_repo
    trust_repo(repo)
    refuse_submodules(repo, "HEAD")
    r = run_git(["ls-files", "-s", "-z"], repo, text=False)
    if r.returncode != 0:
        raise RuntimeError("cannot read the index to check for submodules; refusing")
    if any(e.startswith(b"160000 ") for e in r.stdout.split(b"\0")):
        raise RuntimeError("the index contains a submodule; host-agent repair does not support submodules")


def _refuse_index_flags(repo: str) -> None:
    from .repair import index_flag_paths
    flagged = index_flag_paths(repo)
    if flagged:                                        # MR10-2 on the host path: an edit to a flagged path is invisible to `add -A`
        raise RuntimeError(f"index flags (assume-unchanged / skip-worktree) hide {len(flagged)} path(s) from the commit: {', '.join(flagged[:5])}; "
                           "clear them (git update-index --no-assume-unchanged / --no-skip-worktree) first")


def _sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha_file(p: str) -> str:
    with open(p, "rb") as fh:
        return _sha_bytes(fh.read())


def _rel_out(repo: str, out_dir: str) -> Optional[str]:
    rel = os.path.relpath(os.path.abspath(out_dir), repo)
    return None if rel.startswith("..") else rel.replace(os.sep, "/")


def _own_out(repo: str) -> bool:
    """True when the tool's own output root `<repo>/sdi-drift-out` is a real directory (not a symlink). Its untracked contents are the tool's
    output (audit / scan / plan written with `--out sdi-drift-out/...`), not changes to the project (acceptance D11); the repair gates keep
    patches out of it too (repair.DEFAULT_PROTECT)."""
    d = os.path.join(repo, OWN_OUT)
    return os.path.isdir(d) and not os.path.islink(d)


def _dirty(repo: str, out_rel: Optional[str]) -> List[str]:
    own = _own_out(repo)
    paths = []
    for ln in _git(repo, "status", "--porcelain", "--untracked-files=all").splitlines():
        p = ln[3:].strip().strip('"')
        if out_rel and (p == out_rel or p.startswith(out_rel.rstrip("/") + "/")):
            continue
        if own and ln.startswith("?? ") and p.startswith(OWN_OUT + "/"):   # untracked only: a tracked file changed there still refuses
            continue
        if _io.is_host_local_settings(ln):               # C7-O1: Claude Code's untracked per-user permission file is not a project change
            continue
        paths.append(p)
    return paths


AUDIT_FINDINGS = (OWN_OUT + "/audit/findings.json", OWN_OUT + "/findings.json")
MAX_FINDINGS_BYTES = 16 * 1024 * 1024


def _audit_findings(repo: str, path: Optional[str]) -> (Optional[str], List[dict]):
    """The audit findings document used to resolve audit ids given to --target: `path` when given, else the first of AUDIT_FINDINGS inside the
    repository's own output root. Read as JSON data only (no symlink at the final component, size-capped)."""
    from .reportmodel import read_data_file
    if path:
        cands = [os.path.abspath(path)]
    elif _own_out(repo):
        cands = [os.path.join(repo, p) for p in AUDIT_FINDINGS]
    else:
        cands = []
    for c in cands:
        data = read_data_file(c, MAX_FINDINGS_BYTES)
        if data is None:
            if path:
                raise RuntimeError("audit findings document is missing, a symlink, too large or unreadable: " + path)
            continue
        try:
            doc = json.loads(data)
        except ValueError:
            raise RuntimeError("audit findings document is not JSON: " + c)
        fs = doc.get("findings") if isinstance(doc, dict) else None
        if not isinstance(fs, list):
            raise RuntimeError("audit findings document has no findings list: " + c)
        return c, [f for f in fs if isinstance(f, dict)]
    return None, []


VERDICT_SHOWN = {"confirmed": "confirmed (as recorded in the audit findings)", "needs_validation": "unconfirmed (needs_validation)",
                 "none": "none (scanner finding id, no audit verdict)"}


def resolve_targets(targets: List[str], found: Dict, repo: str, findings_path: Optional[str] = None) -> (List[str], List[Dict], Dict[str, str]):
    """Map --target ids to the baseline scan's finding ids (acceptance D14). A scanner id is kept as given. An audit finding id (from the audit
    findings document) is resolved with the report's matching tiers (reportmodel._match_tier): same file, line within 3 and same CWE or rule;
    else same file and CWE. Exactly one scanner finding at the best tier, or the plan is refused: scope is never widened silently.
    G1: a target whose audit verdict is `rejected` (triage or critic: false positive, duplicate, not applicable) is refused; the audit verdict
    of every target is returned by scanner id ("none" for a scanner id the audit findings do not list)."""
    from .reportmodel import _match_tier
    targets = list(dict.fromkeys(targets))
    src, audit = _audit_findings(repo, findings_path)
    by_id = {str(f.get("id")): f for f in audit}
    rejected = [f"{t} ({by_id[t].get('triage_reason') or 'no reason recorded'})" for t in targets if by_id.get(t, {}).get("verdict") == "rejected"]
    if rejected:
        raise RuntimeError(f"target finding(s) rejected by triage or review in the audit findings {src}: {'; '.join(rejected)}. "
                           "A rejected finding is not repaired; remove it from --target")
    verdicts = {t: str(by_id[t].get("verdict") or "none") for t in targets if t in found and t in by_id}
    unknown = [t for t in targets if t not in found]
    if not unknown:
        return targets, [], verdicts
    all_ids = ", ".join(sorted(found)) or "none"
    missing = [t for t in unknown if t not in by_id]
    if missing:
        where = f"nor in the audit findings {src}" if src else "and no audit findings document was found (pass --findings <audit findings.json>)"
        raise RuntimeError(f"target finding id(s) not present in the baseline scan {where}: {', '.join(missing)}. scanner finding ids: {all_ids}")
    sc = [{"id": i, "file": f.uri, "line": f.line, "cwe": f.cwe, "rule_id": f.rule_id} for i, f in found.items()]
    ids, mapping, errs = [t for t in targets if t in found], [], []
    for t in unknown:
        a = by_id[t]
        probe = {"id": t, "file": str(a.get("file") or ""), "line": a.get("line"), "cwe": str(a.get("cwe") or ""), "rule": a.get("rule_id")}
        tiers = [(tr, f["id"]) for f in sc for tr in [_match_tier(f, probe)] if tr]          # tier 0 (same id) cannot occur here
        best = min((tr for tr, _ in tiers), default=None)
        hits = sorted(i for tr, i in tiers if tr == best)
        loc = f"{probe['file']}:{probe['line']} {probe['cwe'] or '?'}"
        if not hits:
            errs.append(f"audit finding {t} ({loc}) matches no scanner finding of the baseline scan (same file, line within 3, same CWE or "
                        f"rule; or same file and CWE); scanner finding ids: {all_ids}")
        elif len(hits) > 1:
            errs.append(f"audit finding {t} ({loc}) is ambiguous: it matches {len(hits)} scanner findings: {', '.join(hits)}; "
                        "pass the scanner id(s) you mean with --target")
        else:
            mapping.append({"audit_id": t, "scanner_id": hits[0], "basis": ("location", "file_cwe")[best - 1]})
            ids.append(hits[0])
            verdicts[hits[0]] = str(a.get("verdict") or "none")
    if errs:
        raise RuntimeError("; ".join(errs))
    return list(dict.fromkeys(ids)), mapping, verdicts


def self_integrity() -> Dict:
    """Fingerprint of the verifier: sha256 of every source file of this package, and whether the installed wheel RECORD agrees."""
    pkg = os.path.dirname(os.path.abspath(__file__))
    files = {}
    arch = _io.engine_archive()
    if arch:   # single-file engine: the same per-file fingerprint, read from the archive entries, plus the archive's own digest
        import zipfile
        with zipfile.ZipFile(arch) as z:
            for n in sorted(z.namelist()):
                if n.startswith("alharazin_security/") and n.endswith((".py", ".json")) and "/__pycache__/" not in n:
                    files[n[len("alharazin_security/"):]] = _sha_bytes(z.read(n))
        return {"package_sha256": _sha_bytes(json.dumps(files, sort_keys=True).encode()), "files": len(files),
                "record": "single-file engine " + os.path.basename(arch) + " sha256 " + _sha_file(arch)}
    for root, dirs, names in os.walk(pkg):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for n in sorted(names):
            if n.endswith((".py", ".json")):
                p = os.path.join(root, n)
                files[os.path.relpath(p, pkg).replace(os.sep, "/")] = _sha_file(p)
    agg = _sha_bytes(json.dumps(files, sort_keys=True).encode())
    record = "not installed from a wheel (source checkout): only the file fingerprint applies"
    try:
        from importlib import metadata
        dist = metadata.distribution("alharazin-security")
        bad, seen = [], 0
        for f in dist.files or []:
            if not str(f).startswith("alharazin_security/") or not f.hash or f.hash.mode != "sha256":
                continue
            loc = os.path.abspath(str(f.locate()))
            if os.path.dirname(os.path.dirname(loc)) != os.path.dirname(pkg) and not loc.startswith(pkg + os.sep):
                continue  # RECORD of a different copy than the one running
            seen += 1
            import base64
            want = base64.urlsafe_b64decode(f.hash.value + "=" * (-len(f.hash.value) % 4)).hex()
            if not os.path.exists(loc) or _sha_file(loc) != want:
                bad.append(str(f))
        if seen:
            record = "RECORD matches" if not bad else "RECORD MISMATCH: " + ", ".join(bad[:5])
    except Exception:  # noqa: BLE001 - metadata absent or unreadable: say so, never guess
        pass
    return {"package_sha256": agg, "files": len(files), "record": record}


@_strict
def make_plan(repo: str, scan_cmd: str, test_cmd: str, out_dir: str = "sdi-drift-out", security_tests: Optional[List[str]] = None,
              security_test_files: Optional[List[str]] = None, config_files: Optional[List[str]] = None, targets: Optional[List[str]] = None,
              max_lines: int = 200, timeout: int = 900, sandbox: str = "auto", sandbox_scope: str = "tests", sandbox_image: str = "python:3.12-slim",
              scanner_image: str = "", pass_env: Optional[List[str]] = None, protect: Optional[List[str]] = None,
              create_branch: bool = False, findings_path: Optional[str] = None) -> Dict:
    from .repair import FixConfig, scan  # local import: repair imports nothing from here
    from . import sandbox as sbx
    repo = os.path.abspath(repo)
    if not os.path.isdir(os.path.join(repo, ".git")) and not _git(repo, "rev-parse", "--git-dir", check=False).strip():
        raise RuntimeError("not a git repository: " + repo)
    _refuse_submodules(repo)
    _refuse_index_flags(repo)
    out_rel = _rel_out(repo, out_dir)
    dirty = _dirty(repo, out_rel)
    if dirty:
        raise RuntimeError("the working tree has uncommitted changes; commit or stash them first so the baseline is frozen: " + ", ".join(dirty[:5]))
    base = _git(repo, "rev-parse", "HEAD").strip()
    start = _git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
    stf = {}
    for p in security_test_files or []:
        r = _run(["show", f"{base}:{p}"], repo)
        if r.returncode != 0:
            raise RuntimeError(f"security test file is not committed at the base: {p}")
        stf[p] = _sha_bytes(r.stdout)
    cfh = {}
    for p in config_files or []:
        ap = os.path.abspath(p)
        if not os.path.isfile(ap):
            raise RuntimeError("scanner config / rule file not found: " + p)
        cfh[ap] = _sha_file(ap)
    if sandbox_scope not in ("tests", "all"):
        raise ValueError("sandbox_scope must be 'tests' or 'all'")
    sb = sbx.resolve(sandbox, sandbox_image)
    if scanner_image:
        import dataclasses as _dc
        sb = _dc.replace(sb, role_images={"scanner": scanner_image})
    ssb = sb if (sandbox_scope == "all" and sb.effective == "docker") else None
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        wt = os.path.join(tmp, "wt")
        _git(repo, "worktree", "add", "--detach", wt, base)
        try:
            snap = scan(scan_cmd, wt, os.path.join(tmp, "base.sarif"), timeout, pass_env or [], base[:10], list(cfh), sb=ssb)
        finally:
            _git(repo, "worktree", "remove", "--force", wt, check=False)
    if not snap.provenance.executed_ok:
        raise RuntimeError("the baseline scan failed, so there is no frozen baseline to plan against. " + getattr(snap, "diag", ""))
    found = snap.findings
    target_map: List[Dict] = []
    verdicts: Dict[str, str] = {}
    if targets:
        targets, target_map, verdicts = resolve_targets(targets, found, repo, findings_path)
    chosen = {i: f for i, f in found.items() if not targets or i in targets}
    branch = f"alharazin-security/fix-{base[:8]}-{secrets.token_hex(2)}"
    plan = {
        "schema": SCHEMA,
        "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": repo, "base": base, "start_branch": start, "branch": branch, "out_dir": os.path.abspath(out_dir),
        "scan_cmd": scan_cmd, "test_cmd": test_cmd, "security_tests": list(security_tests or []), "security_test_files": stf,
        "config_files": cfh, "pass_env": list(pass_env or []), "protect": list(protect or []),
        "max_lines": max_lines, "timeout": timeout,
        "sandbox": {"mode": sandbox, "scope": sandbox_scope, "image": sandbox_image, "scanner_image": scanner_image, "effective_at_plan": sb.effective},
        "gates": {"noise_check": True, "clean_verify": True, "revert_check": True, "playbook_gate": True, "allow": []},
        "scanner": f"{snap.provenance.tool} {snap.provenance.version} ruleset {snap.provenance.ruleset_hash or 'n/a'}",
        "targets": [{"id": i, "rule": f.rule_id, "cwe": f.cwe, "severity": f.severity, "file": f.uri, "line": f.line,
                     "audit_verdict": verdicts.get(i, "none")}
                    for i, f in sorted(chosen.items(), key=lambda kv: (kv[1].uri, kv[1].line, kv[1].rule_id))],
        "verifier": self_integrity(),
        **({"target_map": target_map} if target_map else {}),
        "agent_isolation": "native: the host agent is NOT isolated; this plan makes weakening detectable, it does not prevent it",
    }
    pdir = os.path.join(os.path.abspath(out_dir), PLAN_DIR)
    os.makedirs(pdir, exist_ok=True)
    path = os.path.join(pdir, "plan.json")
    data = (json.dumps(plan, indent=1, sort_keys=True) + "\n").encode()
    _io.owrite(data, path, "wb")
    plan_sha = _sha_bytes(data)
    if create_branch and chosen:
        _git(repo, "switch", "-q", "-c", branch, base)
    return {"plan": plan, "path": path, "sha256": plan_sha, "branch_created": bool(create_branch and chosen)}


def load_plan(path: str, expect_sha: Optional[str] = None) -> (Dict, str):
    """The plan at `path`, checked against the fingerprint the user authorized. G2: every use of a plan (fix-start, fix-commit,
    fix-check --plan) needs that fingerprint; a plan is never used unchecked."""
    if not expect_sha:
        raise RuntimeError("--plan-sha256 is required with --plan: give the plan fingerprint the user authorized (shown by fix-plan)")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expect_sha):   # D-Q10: an abbreviated value is not a changed plan
        raise RuntimeError(f"--plan-sha256 must be the full 64-hex plan fingerprint shown by fix-plan (got {len(expect_sha)} characters); "
                           "abbreviated fingerprints are not accepted")
    with open(path, "rb") as fh:
        data = fh.read()
    got = _sha_bytes(data)
    if got != expect_sha.lower():
        raise RuntimeError(f"plan fingerprint mismatch: the authorized plan was {expect_sha[:16]}, this file is {got[:16]} (the plan was changed)")
    plan = json.loads(data)
    if plan.get("schema") != SCHEMA:
        raise RuntimeError("not an Alharazin Security fix plan: " + path)
    return plan, got


def config_rel(plan: Dict, path: str) -> Optional[str]:
    """Repository-relative form of a plan config file that lives inside the plan's repository, else None (RR-1)."""
    root = os.path.realpath(plan.get("repo") or "")
    ap = os.path.realpath(path)
    if root and (ap == root or ap.startswith(root + os.sep)):
        return os.path.relpath(ap, root).replace(os.sep, "/")
    return None


def integrity_problems(plan: Dict, repo: str) -> List[str]:
    """Everything the plan froze that has changed since. Any entry means: refuse to grade."""
    probs = []
    for p, want in plan.get("config_files", {}).items():
        rel = config_rel(plan, p)
        if rel is not None:
            # RR-1: a config file inside the repository is judged by its COMMITTED content at the base (what the scanner worktrees use),
            # in the repository being evaluated - never by the mutable workspace copy and never by a path in another checkout
            r = _run(["show", f"{plan['base']}:{rel}"], repo)
            if r.returncode != 0:
                probs.append(f"scanner config / rule file is not committed at the base: {rel}")
            elif _sha_bytes(r.stdout) != want:
                probs.append(f"scanner config / rule file at the base no longer matches the plan: {rel}")
        elif not os.path.isfile(p):
            probs.append(f"scanner config / rule file is gone: {p}")
        elif _sha_file(p) != want:
            probs.append(f"scanner config / rule file changed since the plan: {p}")
    for p, want in plan.get("security_test_files", {}).items():
        r = _run(["show", f"{plan['base']}:{p}"], repo)
        if r.returncode != 0 or _sha_bytes(r.stdout) != want:
            probs.append(f"security test file at the base no longer matches the plan: {p}")
    now = self_integrity()
    if now["package_sha256"] != plan.get("verifier", {}).get("package_sha256"):
        probs.append("the Alharazin Security verifier itself changed since the plan (package fingerprint differs)")
    if now["record"].startswith("RECORD MISMATCH"):
        probs.append("installed Alharazin Security files do not match their wheel RECORD: " + now["record"])
    try:
        resolved = _git(repo, "rev-parse", "--verify", "--end-of-options", plan["base"] + "^{commit}").strip()
        if resolved != plan["base"]:
            probs.append("plan base does not resolve to the recorded commit")
    except RuntimeError:
        probs.append("plan base commit no longer exists")
    return probs


@_strict
def fix_start(plan_path: str, expect_sha: str) -> Dict:
    """After the user authorized THIS plan (by fingerprint): create and check out the repair branch at the plan base. Nothing else."""
    if not expect_sha:
        raise RuntimeError("the authorized plan fingerprint is required (--plan-sha256): a repair branch is only opened for a plan the user approved")
    plan, psha = load_plan(plan_path, expect_sha)
    repo = plan["repo"]
    if not plan["targets"]:
        raise RuntimeError("the plan has no findings in scope; nothing to repair")
    _refuse_submodules(repo)
    _refuse_index_flags(repo)
    probs = integrity_problems(plan, repo)
    if probs:
        raise RuntimeError("the plan no longer holds: " + "; ".join(probs))
    dirty = _dirty(repo, _rel_out(repo, plan["out_dir"]))
    if dirty:
        raise RuntimeError("the working tree has uncommitted changes: " + ", ".join(dirty[:5]))
    if _git(repo, "rev-parse", "--verify", "-q", "refs/heads/" + plan["branch"], check=False).strip():
        raise RuntimeError("the repair branch already exists: " + plan["branch"])
    if _git(repo, "rev-parse", "HEAD").strip() != plan["base"]:
        raise RuntimeError("HEAD moved since the plan was made; make a new plan")
    _git(repo, "switch", "-q", "-c", plan["branch"], plan["base"])
    return {"branch": plan["branch"], "base": plan["base"], "plan_sha256": psha}


@_strict
def fix_commit(plan_path: str, message: str, expect_sha: Optional[str] = None) -> Dict:
    """Commit the host agent's edits on the plan branch only. Never touches other branches, never pushes. The output dir is excluded."""
    plan, psha = load_plan(plan_path, expect_sha)
    repo = plan["repo"]
    _refuse_submodules(repo)
    _refuse_index_flags(repo)
    cur = _git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
    if cur != plan["branch"]:
        raise RuntimeError(f"refusing to commit: the current branch is {cur!r}, the plan's repair branch is {plan['branch']!r}")
    if _run(["merge-base", "--is-ancestor", plan["base"], "HEAD"], repo).returncode != 0:
        raise RuntimeError("refusing to commit: the plan base is not an ancestor of the repair branch (history was rewritten)")
    out_rel = _rel_out(repo, plan["out_dir"])
    _git(repo, "add", "-A", "--", ".")  # an ignored output dir is simply not added; an unignored one is unstaged below
    if out_rel:
        _git(repo, "reset", "-q", "--", out_rel, check=False)
    if _own_out(repo):                                 # D11: the tool's own output root is never part of the patch either
        _git(repo, "reset", "-q", "--", OWN_OUT, check=False)
    for path in _git(repo, "diff", "--cached", "--name-only", "--diff-filter=A", "-z").split("\0"):
        if path and _io.is_host_local_settings("?? " + path):   # C7-O1: a NEWLY added host settings file (untracked before) is never
            _git(repo, "reset", "-q", "--", path, check=False)   # committed; a tracked copy that changed stays staged and is judged
    _refuse_index_flags(repo)                          # flags set by the staging step itself would hide bytes from the commit
    if not _git(repo, "diff", "--cached", "--name-only").strip():
        raise RuntimeError("nothing to commit: no changes outside the output directory")
    msg = (message.strip() or "host-agent patch") + f"\n\nAlharazin-Security-Plan: {psha}\n"
    _git(repo, *HOST_IDENTITY, "commit", "-q", "-m", msg)
    return {"commit": _git(repo, "rev-parse", "HEAD").strip(), "branch": cur, "plan_sha256": psha}


def render_plan(res: Dict) -> str:
    p = res["plan"]
    out = [f"repair plan: {res['path']}", f"plan fingerprint (authorize THIS): {res['sha256']}",
           f"base commit: {p['base']}  (from branch {p['start_branch']})", f"repair branch: {p['branch']}" + (" (created and checked out)" if res.get("branch_created") else ""),
           f"scanner: {p['scanner']}", f"tests: {p['test_cmd']}", f"security tests: {len(p['security_tests'])}",
           f"findings in scope: {len(p['targets'])}"]
    out += [f"  - {t['severity']} {t['cwe']} {t['rule']} at {t['file']}:{t['line']}  [{t['id']}]  audit verdict: "
            + VERDICT_SHOWN.get(str(t.get("audit_verdict", "none")), str(t.get("audit_verdict"))) for t in p["targets"]]
    out += [f"  audit finding {m['audit_id']} -> scanner finding {m['scanner_id']} ({m['basis']})" for m in p.get("target_map", [])]
    out += ["gates (fixed, cannot be relaxed by fix-check): mutation check, fresh checkout, noise check, CWE playbook, protected files, suppression/removed-check/concealment",
            f"verifier: {p['verifier']['record']}", "agent: " + p["agent_isolation"]]
    if not p["targets"]:
        out.append("nothing to repair: the baseline scan found no findings in scope")
    return "\n".join(out) + "\n"
