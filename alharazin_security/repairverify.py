"""`verify-repair`: read-only, same-user consistency re-check (H-05, not tamper-proof) of a finished repair (`fix` or `fix-check`) before a human merges it.

It answers one question: is the branch you are about to merge exactly the patch that passed the gates? Checks:
- the ledger hash chain (and MAC, with a key), with its own stdlib implementation (it does not call repair.verify_ledger);
- the report agrees with the ledger (entry hashes, verdicts, accepted-round count);
- every accepted patch, recomputed from git, hashes to the `diff_sha256` the ledger recorded;
- the branch has not moved since: no commits added, removed or rewritten after verification.
It never runs project code, scanners or tests, never writes to the repository except temporary detached worktrees it removes."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
from typing import Dict, List, Optional

from .evidence import SAME_USER_NOTE, trust


def _strict(fn):
    from .repair import strict_git
    return strict_git(fn)


def _git(repo: str, *args: str) -> str:
    from .repair import no_repo_hooks, run_git
    no_repo_hooks()
    r = run_git(list(args), repo)                      # trusted git context: the repository's config, hooks and info/ are never read
    if r.returncode != 0:
        raise subprocess.CalledProcessError(r.returncode, ["git", *args], r.stdout, r.stderr)
    return r.stdout


def _chain(path: str, key: Optional[bytes]) -> (bool, List[dict], str):
    prev, out = "0" * 64, []
    from ._io import open_beneath
    with os.fdopen(open_beneath(path), encoding="utf-8") as fh:   # never through a symlink, nor a non-root symlinked ancestor (MR2-5)
        for n, line in enumerate(fh, 1):
            e = json.loads(line)
            body = {k: v for k, v in e.items() if k not in ("hash", "mac")}
            if e.get("prev_hash") != prev:
                return False, out, f"ledger line {n}: broken link"
            if hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != e.get("hash"):
                return False, out, f"ledger line {n}: hash does not match content"
            if key is not None and not (isinstance(e.get("mac"), str) and hmac.compare_digest(e["mac"], hmac.new(key, e["hash"].encode(), hashlib.sha256).hexdigest())):
                return False, out, f"ledger line {n}: missing or wrong MAC"
            prev = e["hash"]
            out.append(e)
    return True, out, f"{len(out)} entries, chain intact" + (", MAC matches the key" if key is not None else " (no key: hash chain only)")


def _diff_sha(repo: str, parent: str, commit: str, version: int = 1) -> str:
    """The diff the gates judged: the commit's tree on top of its parent, edits unstaged and added files untracked. version 2 (fix-check since
    the maturity round) also binds added files; version 1 ledgers are still checked with the old digest."""
    from .repair import refuse_submodules
    refuse_submodules(repo, parent, commit)            # before any checkout or diff (closure review, round 10)
    with tempfile.TemporaryDirectory() as tmp:
        wt = os.path.join(tmp, "wt")
        _git(repo, "worktree", "add", "--detach", wt, parent)
        try:
            _git(wt, "checkout", "--no-overlay", commit, "--", ".")
            _git(wt, "reset", "-q")
            from .repair import ignored_additions, patch_digest
            hidden = ignored_additions(wt, parent, commit)   # judged in this worktree, whatever the verifier's own checkout ignores
            if version >= 2:
                return patch_digest(wt, version=version), hidden
            return hashlib.sha256(_git(wt, "diff", "HEAD").encode("utf-8", "surrogateescape")).hexdigest(), hidden   # v1: its own encoding
        finally:
            from .repair import run_git
            run_git(["worktree", "remove", "--force", wt], repo)


@_strict
def verify(repo: str, report_path: str, key: Optional[bytes] = None, plan_sha256: Optional[str] = None) -> Dict:
    checks: List[Dict] = []

    def add(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    repo = os.path.abspath(repo)
    from .repair import trust_repo
    try:
        trust_repo(repo)                                # a main or linked checkout the user named; ledger-only checks need no repository
    except RuntimeError:
        pass
    with open(report_path, encoding="utf-8") as fh:
        rep = json.load(fh)
    mode = rep.get("mode", "fix")
    lp = rep.get("ledger") or os.path.join(os.path.dirname(os.path.abspath(report_path)), "ledger.jsonl")
    if not os.path.isfile(lp):
        # RR-13: an archived report (e.g. copied out of the trusted runner's temporary directory) keeps the ledger next to it; the chain and
        # MAC checks below still decide whether that ledger is the right one
        beside = os.path.join(os.path.dirname(os.path.abspath(report_path)), os.path.basename(lp))
        if os.path.isfile(beside) and not os.path.islink(beside) and not os.path.islink(os.path.dirname(beside)):
            add("ledger located beside the archived report", True, beside)
            lp = beside
    if os.path.islink(lp):
        add("ledger is not a symlink", False, lp)
        return {"ok": False, "mode": mode, "checks": checks, "trust": trust()}
    if not os.path.isfile(lp):
        add("ledger present", False, f"not found: {lp}")
        return {"ok": False, "mode": mode, "checks": checks, "trust": trust()}
    try:
        ok, entries, why = _chain(lp, key)
    except OSError as e:                               # incl. PermissionError from a non-root symlinked ancestor (MR2-5): fail closed
        add("ledger path is trusted", False, str(e))
        return {"ok": False, "mode": mode, "checks": checks, "trust": trust()}
    add("ledger chain", ok, why)
    if not ok:
        return {"ok": False, "mode": mode, "checks": checks, "trust": trust()}

    def resolve(rev, branch=False):
        if branch and rev and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", rev):
            ref = rev if rev.startswith("refs/") else "refs/heads/" + rev   # never a same-named tag, never rev-parse's ref fallback
            try:
                return _git(repo, "show-ref", "--verify", "--hash", ref).strip() or None
            except subprocess.CalledProcessError:
                return None
        try:
            return _git(repo, "rev-parse", "--verify", "--end-of-options", rev + "^{commit}").strip()
        except subprocess.CalledProcessError:
            return None

    if mode == "fix-check":
        # D-Q5: the ledger keeps every attempt (append-only); only the latest attempt, from its last fix_check_start on, is verified here
        cut = max((i for i, x in enumerate(entries) if x.get("event") == "fix_check_start"), default=0)
        latest = entries[cut:]
        earlier = [x.get("verdict") for x in entries[:cut] if x.get("event") == "fix_check"]
        ev = [e for e in latest if e.get("event") == "fix_check"]
        if len(ev) != 1:
            add("ledger verdict entry", False, f"expected one fix_check entry in the latest attempt, found {len(ev)}")
            return {"ok": False, "mode": mode, "checks": checks, "trust": trust()}
        e = ev[0]
        n = latest[0].get("attempt") if latest and latest[0].get("event") == "fix_check_start" else None
        add("report hash equals ledger entry", rep.get("hash") == e["hash"], e["hash"][:16] + (f" (latest attempt {n})" if n else "")
            + (f"; earlier attempt(s) kept in the ledger: {', '.join(map(str, earlier))}" if earlier else ""))
        starts = [x for x in latest if x.get("event") == "fix_check_start"]
        if plan_sha256:
            want = plan_sha256.lower()
            add("graded under the authorized plan", rep.get("plan_sha256") == want and e.get("plan_sha256") == want
                and len(starts) == 1 and starts[0].get("plan_sha256") == want,
                f"authorized {want[:16]}, report {str(rep.get('plan_sha256'))[:16]}, ledger {str(e.get('plan_sha256'))[:16]}")
        else:
            used = rep.get("plan_sha256") or e.get("plan_sha256") or next((s["plan_sha256"] for s in starts if s.get("plan_sha256")), None)
            # G2: a report graded under a plan is only verified against the fingerprint the user authorized; without it, fail
            add("plan fingerprint", not used, "not supplied: the gate settings were NOT checked against a user authorization"
                + (f" (graded under plan {str(used)[:16]}: pass --plan-sha256 <the fingerprint the user authorized>)" if used else " (no plan was used)"))
        add("report verdict equals ledger", bool(rep.get("accepted")) == (e.get("verdict") == "accepted"), e.get("verdict"))
        add("accepted", e.get("verdict") == "accepted", "; ".join(e.get("gate_failures") or []) or "all gates passed")
        tip, base = rep.get("tip", ""), rep.get("base", "")
        st = starts[0] if len(starts) == 1 else {}
        # independent review (maturity): the report's commits must be the ones the ledger recorded at the start of the check
        add("report commits equal the ledger start record", len(starts) == 1 and st.get("base") == base and st.get("tip") == tip
            and st.get("branch") == rep.get("branch"), f"ledger {str(st.get('base'))[:12]}..{str(st.get('tip'))[:12]} {st.get('branch')}")
        now = resolve(rep.get("branch", ""), branch=True)
        add("branch still points at the verified commit", now == tip, f"verified {tip[:12]}, now {(now or 'missing')[:12]}")
        if resolve(tip) and resolve(base):
            ver = int(e.get("diff_digest_version") or 1)
            got, hidden = _diff_sha(repo, base, tip, ver)
            from .repair import gitlink_changes
            gl = gitlink_changes(repo, base, tip)
            add("patch changes no submodule pointer", not gl, ", ".join(gl[:5]) or "none")
            add("patch adds no file hidden by an ignore rule", not hidden, ", ".join(hidden[:5]) or "none")
            add("patch recomputed from git matches the ledger", got == e.get("diff_sha256"),
                got[:16] + ("" if ver >= 2 else " (digest v1: added files are not bound; re-run fix-check for a v2 digest)"))
        else:
            add("verified commits still exist", False, "base or tip no longer resolves")
    else:
        rounds = [e for e in entries if e.get("event") == "round"]
        acc = [e for e in rounds if e.get("verdict") == "accepted"]
        rep_hashes = [r.get("hash") for r in rep.get("rounds", [])]
        add("report rounds equal ledger rounds", rep_hashes == [e["hash"] for e in rounds], f"{len(rounds)} round(s)")
        add("accepted rounds", len(acc) == rep.get("accepted_rounds") and len(acc) > 0, f"{len(acc)} accepted")
        base, branch = rep.get("base", ""), rep.get("branch", "")
        st = [x for x in entries if x.get("event") == "fix_start"]
        add("report branch and base equal the ledger start record", len(st) == 1 and st[0].get("branch") == branch and st[0].get("base") == base,
            f"ledger {st[0].get('branch')} {str(st[0].get('base'))[:12]}" if len(st) == 1 else "no start record (ledger from an older version)")
        head = resolve(branch, branch=True) if branch and not re.fullmatch(r"[0-9a-f]{40}", branch) else None   # a fix branch is a name
        if not head or not resolve(base):
            add("verified commits still exist", False, f"branch {branch} or base no longer resolves")
        else:
            commits = _git(repo, "rev-list", "--reverse", f"{base}..{head}").split()
            add("branch has exactly one commit per accepted round", len(commits) == len(acc),
                f"{len(commits)} commit(s) on {branch} since base, {len(acc)} accepted round(s)")
            parent = base
            for e, c in zip(acc, commits):
                parents = _git(repo, "rev-list", "--parents", "-n", "1", c).split()[1:]
                add(f"round {e.get('round')} commit sits directly on the previous one", parents == [parent],
                    f"{c[:12]} parent(s) {' '.join(p[:12] for p in parents)}, expected {parent[:12]}")
                from .repair import gitlink_changes
                gl = gitlink_changes(repo, parent, c)
                add(f"round {e.get('round')} changes no submodule pointer", not gl, ", ".join(gl[:5]) or "none")
                got, hidden = _diff_sha(repo, parent, c, int(e.get("diff_digest_version") or 1))
                add(f"round {e.get('round')} adds no file hidden by an ignore rule", not hidden, ", ".join(hidden[:5]) or "none")
                add(f"round {e.get('round')} patch matches the ledger", got == e.get("diff_sha256"), f"{c[:12]} {got[:16]}")
                parent = c
    return {"ok": all(c["ok"] for c in checks), "mode": mode, "checks": checks, "trust": trust()}


def render_text(res: Dict) -> str:
    # G5: never a bare VERIFIED/OK headline; the result is a same-user consistency check (H-05)
    out = [f"verify-repair ({res['mode']}): {'BRANCH MATCHES THE LEDGERED PATCH' if res['ok'] else 'BRANCH DOES NOT MATCH THE LEDGERED PATCH'} "
           f"({SAME_USER_NOTE})"]
    out += [f"  [{'ok' if c['ok'] else 'FAIL'}] {c['check']}: {c['detail']}" for c in res["checks"]]
    out.append("This checks that the branch is the patch that passed the gates. It does not re-run tests or scanners, and it is not a security review.")
    return "\n".join(out) + "\n"
