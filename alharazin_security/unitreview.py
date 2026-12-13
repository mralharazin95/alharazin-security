"""Deterministic unit-review orchestrator (next-generation cycle). Stdlib only, Python 3.9+.

Pipeline: inventory (recon, frameworks, controls, threat model, trust boundaries, attack surface) -> deterministic units
(coverage.derive_units + analysis leads, or explicit file units) -> selection (profile, focus, differential base..head through trusted git)
-> one REVIEW PACKET per unit (only the files that unit needs, framework and control facts, threat model, trust boundaries, attack class,
the pass question and the output contract; sha256-identified) -> parallel read-only reviewers (bounded, budgeted, timed out, cancellable,
failure-isolated) -> strict validation -> independent criticism (a fresh invocation, a different adapter where available) -> advanced passes
(passes.py) reviewed under the same contract -> correlation and de-duplication that keep every reporter -> coverage accounting -> report.

Reviewers run in one of two ways, both recorded in the invocation log:
  adapter        the orchestrator launches an agent CLI itself (orchestrate.CommandAdapter: no shell, fixed argv, workspace copy of the packet's
                 context only, tree hash checked after the run). Presets: `codex` (codex exec -s read-only). Its process is a real child.
  host-dispatch  TRUSTED-HOST mode. The orchestrator writes the prompt and a read-only context directory per packet; the host agent (for example Claude Code
                 subagents) runs the reviewers with its own, officially supported mechanism and saves each raw reply; `ingest` validates them.
                 The orchestrator did not launch these: their provenance is `host-reported`.
Every unit ends in exactly one state. Only `reviewed_no_candidate` is clean, and only when a valid reply covered the unit's own files.
A missing, failed, timed-out, cancelled, budget-skipped or malformed reply is never clean; a clean claim the critic disputes is `disputed`.
Agents never confirm: candidates leave here as needs_validation, for the existing validation and evidence gates.
"""
import hashlib
import json
import math
import os
import re
import shutil
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from . import audit as A
from . import coverage as COV
from . import orchestrate as O
from . import passes as P
from .evidence import git_head, tree_hash

SCHEMA = "alharazin-orchestration/1"
PACKET_SCHEMA = "alharazin-review-packet/1"
CLEAN = "reviewed_no_candidate"
STATES = (CLEAN, "reviewed_candidate", "disputed", "failed", "timeout", "malformed", "budget_skipped", "cancelled", "not_run", "stale_context",
          "context_incomplete", "not_selected")
RETRY_STATES = ("budget_skipped", "cancelled", "not_run", "stale_context")   # one predicate for run, dispatch and ingest (OR-13)
UNIT_ID = re.compile(r"(?:CU|DFU|BLU|LXU|SXU)-[0-9a-f]{12}|PX-[A-Z]{4}-[0-9a-f]{10}")   # the only ids the planner makes (OR-01)
PROFILES = {   # coverage profile for derive_units, critic scope, passes
    "quick": {"coverage": "quick", "critic": "candidates", "passes": ()},
    "standard": {"coverage": "standard", "critic": "all", "passes": ("entry-inconsistency", "lifecycle", "chain")},
    "comprehensive": {"coverage": "deep", "critic": "all", "passes": P.PASSES},
    "focused": {"coverage": "standard", "critic": "all", "passes": ("entry-inconsistency", "lifecycle", "chain", "variant")},
}
MAX_PARALLEL = 8
CTX_FILES, CTX_BYTES = 60, 1_500_000
THREAT_MODEL_PATHS = ("THREAT_MODEL.md", "threat-model.md", "docs/THREAT_MODEL.md", "docs/threat-model.md", ".alharazin/threat-model.md")
RESULT_KEYS = {"unit_id", "packet_sha256", "result", "reviewed_paths", "candidates", "limitations", "link_evidence"}
CRITIC_KEYS = {"unit_id", "packet_sha256", "verdict", "missed", "disputed_candidate_ids", "reason"}
CAND_SHAPE = ('{"file":"rel/path","line":1,"cwe":"CWE-89","severity":"HIGH","rule_id":"short-id","title":"...","message":"...",'
              '"kind":"vulnerability|hardening","affected_component":"","root_cause":"","lower_trust_principal":"","security_boundary":"",'
              '"affected_resource":"","source_trace":"","preconditions":"","existing_mitigations":"","demonstrated_impact":"",'
              '"validation_limitations":"","reproduction_evidence":"steps or trace, or why none exists yet"}')
CONTRACT = ('{"unit_id":"<from packet>","packet_sha256":"<from packet>","result":"no_candidate|candidate","reviewed_paths":["rel/path"],'
            '"candidates":[' + CAND_SHAPE + '],"link_evidence":[{"candidate_id":"...","holds":true,"evidence":"file:line and why"}],'
            '"limitations":"what you could not check"}')
CRITIC_CONTRACT = ('{"unit_id":"<from packet>","packet_sha256":"<from packet>","verdict":"agree|disagree","missed":[' + CAND_SHAPE + '],'
                   '"disputed_candidate_ids":["cand-..."],"reason":"..."}')
# What each language gets. "model-semantic" means a reviewer reads the code: it is NOT structural analysis and NOT verified detection quality.
LANG_LEVELS = {
    "python": {"structural": "ast entry points, data flow, business-logic invariants", "lexical": "-", "scanner": "Bandit, Semgrep (if installed)",
               "model-semantic": "unit reviewers on architecture-derived units", "framework": "Django, Flask, FastAPI defaults (frameworks.py)"},
    "javascript": {"structural": "-", "lexical": "regex source/sink co-occurrence (lang/js)", "scanner": "Semgrep (if installed)",
                   "model-semantic": "unit reviewers on file units", "framework": "Express, NestJS, Next.js defaults"},
    "typescript": {"structural": "-", "lexical": "regex source/sink co-occurrence (lang/js)", "scanner": "Semgrep (if installed)",
                   "model-semantic": "unit reviewers on file units", "framework": "Express, NestJS, Next.js defaults"},
}
_OTHER_FW = {"csharp": "ASP.NET Core defaults", "ruby": "Rails defaults", "php": "Laravel, Symfony defaults", "java": "Spring Boot defaults",
             "kotlin": "Spring Boot defaults", "go": "Gin, Echo defaults"}


def language_levels(langs) -> Dict[str, Dict[str, str]]:
    out = {}
    for la in sorted(langs or {}):
        out[la] = LANG_LEVELS.get(la) or {"structural": "-", "lexical": "-", "scanner": "Semgrep (if installed and rules exist)",
                                          "model-semantic": "unit reviewers on file units (no entry-point model)", "framework": _OTHER_FW.get(la, "-")}
        out[la] = dict(out[la], **{"verified-benchmark": "not established (no language meets the 0.95 thresholds in this cycle)"})
    return out


PRESETS = {
    "codex": ["codex", "exec", "-s", "read-only", "--ephemeral", "--skip-git-repo-check", "-"],
}


def _canon(x) -> bytes:
    return json.dumps(x, sort_keys=True, separators=(",", ":"), default=str).encode()


def _sha(x) -> str:
    return hashlib.sha256(_canon(x)).hexdigest()


def preset_adapter(name: str, model: str = "", codex_bin: str = "") -> O.CommandAdapter:
    """An official agent CLI in read-only mode. The CLI keeps its own login state (the user's HOME); read-only is enforced by the CLI's own
    sandbox and, independently, by the read-only workspace copy and the post-run tree hash check."""
    if name not in PRESETS:
        raise ValueError(f"unknown preset {name!r}; use one of {sorted(PRESETS)} or host-dispatch")
    argv = list(PRESETS[name])
    if codex_bin:
        argv[0] = codex_bin
    if model:
        argv[2:2] = ["-m", model]
    ad = O.CommandAdapter(argv, model=model or "cli-default", provider=name, name=name)
    ad.keep_home = True
    ad.isolation = ("TRUSTED-HOST mode, not OS isolation: host process as the controller's user with the user's real HOME and login state; "
                    "the CLI's own read-only sandbox; workspace is a read-only copy of the packet context whose tree hash is checked after the "
                    "run (the original repository is not re-verified)")
    return ad


# ------------------------------------------------------------------------------------------------------------------------- inventory
def threat_model(repo: str) -> Dict:
    for rel in THREAT_MODEL_PATHS:
        data = _read_beneath(repo, rel, 65_536)        # descriptor-based, single-link regular file only (codex-orch2 OR-05/06)
        if data is not None:
            return {"status": "provided", "path": rel, "sha256": hashlib.sha256(data).hexdigest(),
                    "excerpt": data.decode("utf-8", "replace")[:8000], "truncated": len(data) >= 65_536}
    return {"status": "not provided", "searched": list(THREAT_MODEL_PATHS),
            "note": "no threat model was supplied; reviewers infer trust boundaries from code, which is weaker"}


def frameworks(arch: Dict, fwscan: Optional[Dict] = None) -> List[str]:
    fw = {h["framework"] for c in (arch.get("controls") or {}).values() for k in ("evidence", "disabled", "exemptions") for h in c.get(k, [])}
    return sorted((fw - {"any"}) | set((fwscan or {}).get("frameworks", {})))


def _fallback_units(arch: Dict) -> List[Dict]:
    by: Dict[str, List[str]] = {}
    for f in arch.get("source_paths") or []:
        if any(s in f.split("/") for s in ("tests", "test", "vendor", "node_modules")):
            continue
        by.setdefault(COV._subsystem(f), []).append(f)
    out = []
    for sub, fs in sorted(by.items()):
        for i in range(0, len(fs), 15):   # deterministic chunks: a unit never silently drops files
            chunk = fs[i:i + 15]
            u = A.new_unit(COV.unit_id(sub, ",".join(chunk), "TB-unknown", "general-review"), sub, f"{len(chunk)} file(s)", "TB-unknown", "general-review")
            u["files"], u["source_ref"] = chunk, chunk[0]
            out.append(u)
    return out


def unit_files(u: Dict) -> List[str]:
    fs = set(u.get("files") or [])
    for ref in (u.get("source_ref"), str(u.get("entry_point") or "").rsplit(":", 1)[0]):
        if isinstance(ref, str) and re.search(r"\.\w{1,6}$", ref):
            fs.add(ref)
    return sorted(fs)


def changed_files(repo: str, base: str, head: str) -> List[str]:
    """Files changed between two revisions, through the trusted git context (repair.run_git: no repository hooks, config or attributes)."""
    from . import repair as R
    R.trust_repo(repo)
    for rev in (base, head):
        if not re.fullmatch(r"[0-9A-Za-z._/@^~-]{1,200}", rev) or rev.startswith("-"):
            raise ValueError(f"refusing revision {rev!r}")
    names = R.gitz(["diff", "--name-only", "-z", "--no-renames", base, head, "--"], repo)   # byte-exact names (DF-01)
    tr = R.run_git(["rev-parse", "--show-toplevel"], repo, text=False)
    if tr.returncode != 0 or not tr.stdout.endswith(b"\n"):
        raise RuntimeError("git rev-parse --show-toplevel failed")
    top = os.path.realpath(tr.stdout[:-1].decode("utf-8", "surrogateescape"))   # exact bytes, only the final newline removed (codex-orch2 DF-01)
    prefix = os.path.relpath(os.path.realpath(repo), top).replace(os.sep, "/")
    if prefix == ".":
        return sorted(names)
    return sorted(n[len(prefix) + 1:] for n in names if n.startswith(prefix + "/"))   # relative to the reviewed root, outside dropped


def plan(repo: str, out: str, profile: str = "standard", focus_classes=(), focus_paths=(), base: str = "", head: str = "") -> Dict:
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    repo = os.path.realpath(repo)
    arch = A.recon(repo)
    spec = PROFILES[profile]
    units = COV.derive_units(arch, spec["coverage"]) if arch.get("entry_points_ast") else []
    basis = "architecture-derived"
    if not units:
        units, basis = _fallback_units(arch), "file-units (no entry points could be derived; units cover every source file in chunks)"
    ledger = {"units": units}
    integ = COV.integrate_analysis(ledger, arch)
    units = ledger["units"]
    for u in units:
        u.setdefault("pass", "unit")
        u["files"] = unit_files(u)
        u["state"] = "not_run"
    sel = {"profile": profile, "focus_classes": list(focus_classes), "focus_paths": list(focus_paths), "differential": None}
    if base or head:
        if not (base and head):
            raise ValueError("differential selection needs both --base and --head")
        ch = changed_files(repo, base, head)
        py = [c for c in ch if c.endswith(".py") and os.path.isfile(os.path.join(repo, c))]
        scope = set(ch) | set(COV.impact_scope(repo, py, arch)["files"]) if py else set(ch)
        sel["differential"] = {"base": base, "head": head, "changed": ch[:500], "impact_files": len(scope), "scope_files": sorted(scope)[:5000],
                               "basis": "trusted git diff plus Python import callers/callees (impact_scope); non-Python changes select only units naming the file"}
    for u in units:
        why = ""
        if focus_classes and u["attack_class"] not in focus_classes:
            why = "outside --focus-class"
        elif focus_paths and not any(f.startswith(tuple(focus_paths)) for f in u["files"]):
            why = "outside --focus-path"
        elif sel["differential"] is not None and not set(u["files"]) & scope:
            why = "not affected by the change set"
        if why:
            u["state"], u["state_reason"] = "not_selected", why
    tm = threat_model(repo)
    from . import frameworks as FW
    fws = FW.scan(repo)
    state = {"schema": SCHEMA, "repo": repo, "source_revision": git_head(repo) or tree_hash(repo) or "unknown", "profile": profile,
             "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "unit_basis": basis, "selection": sel,
             "inventory": {"languages": arch.get("languages"), "file_count": arch.get("file_count"), "frameworks": frameworks(arch, fws),
                           "framework_controls": fws, "language_levels": language_levels(arch.get("languages")),
                           "entry_points": len(arch.get("entry_points_ast") or []), "trust_boundaries": arch.get("trust_boundaries") or [],
                           "attack_surface": [{k: e.get(k) for k in ("file", "line", "kind", "function", "authenticated_by", "reaches_sinks")}
                                              for e in (arch.get("entry_points_ast") or [])][:300],
                           "controls": arch.get("controls"), "threat_model": tm, "analysis_integration": integ,
                           "limitations": arch.get("known_limitations", [])},
             "units": units, "packets": {}, "results": {}, "criticism": {}, "log": [], "passes_built": [], "estimate": None}
    for u in units:
        if u["state"] != "not_selected":
            make_packet(state, u, arch)
    state["estimate"] = estimate(state)
    save(state, out)
    return state


# ------------------------------------------------------------------------------------------------------------------------- packets
def _context(repo: str, files: List[str], arch: Optional[Dict]) -> Tuple[List[str], bool, Dict[str, bytes]]:
    """Context files chosen, sized and later digested from ONE read of each file (codex-orch2 OR-03/04)."""
    py = [f for f in files if f.endswith(".py")]
    extra = set(COV.impact_scope(repo, py, arch)["files"]) if py else set()
    ctx, size, cut, blobs = [], 0, False, {}
    for f in sorted(set(files)) + sorted(extra - set(files)):   # the unit's own files first: they are never the ones cut
        data = _read_beneath(repo, f)
        if data is None:
            continue
        if len(ctx) >= CTX_FILES or size + len(data) > CTX_BYTES:
            cut = True
            if f in files:
                continue
            break
        ctx.append(f)
        blobs[f] = data
        size += len(data)
    return ctx, cut, blobs


def make_packet(state: Dict, u: Dict, arch: Optional[Dict] = None) -> Dict:
    repo = state["repo"]
    ctx, cut, blobs = _context(repo, u["files"], arch)
    ctl = {}
    for name, c in (state["inventory"].get("controls") or {}).items():   # facts only: file, line, framework; never the matched text (OR-05)
        rel = [{k: h.get(k) for k in ("file", "line", "framework")} for k in ("evidence", "disabled", "exemptions") for h in c.get(k, []) if h["file"] in ctx]
        ctl[name] = {"state": c["state"], "in_context": rel[:8], "level": c.get("level", "")}
    fwm = {}
    for fw, cs in ((state["inventory"].get("framework_controls") or {}).get("matrix") or {}).items():
        fwm[fw] = {c: {"state": v["state"], "basis": v["basis"], "evidence": [{"file": e["file"], "line": e["line"]} for e in v.get("evidence", []) if e.get("file") in ctx]}
                   for c, v in cs.items()}
    tbs = [b for b in state["inventory"]["trust_boundaries"] if any(f in json.dumps(b) for f in u["files"])][:10]
    unit = {k: u.get(k) for k in ("id", "pass", "subsystem", "entry_point", "trust_boundary", "attack_class", "lead_refs", "requirements", "files")}
    tm = state["inventory"]["threat_model"]
    p = {"schema": PACKET_SCHEMA, "unit": unit, "question": P.QUESTIONS.get(u.get("pass", "unit"), P.QUESTIONS["unit"]),
         "context_files": ctx, "context_digest": _digest_files(blobs), "context_truncated": cut,
         "source_revision": state["source_revision"], "frameworks": state["inventory"]["frameworks"], "controls": ctl,
         "framework_defaults": fwm,
         "trust_boundaries": tbs, "threat_model": {k: tm[k] for k in tm if k != "searched"},
         "pass_context": u.get("pass_context") or {}, "output_contract": CONTRACT}
    p["sha256"] = _sha(p)
    u["context_files"] = ctx
    if cut:
        u["context_note"] = "review context was capped; files beyond the cap are not in this unit's review"
    missing = [f for f in u["files"] if f not in ctx]
    if missing:   # a unit whose own files are not all reviewable can never be clean (OR-03)
        u["state"], u["state_reason"] = "context_incomplete", f"own file(s) not in the review context (cap, secret, link or unreadable): {missing[:5]}"
    state["packets"][u["id"]] = p
    return p


def prompt_for(p: Dict) -> str:
    return (O.PRE + "Role: unit reviewer (read-only). Review ONLY the files in the current directory, which are this packet's context files. "
            "Echo unit_id and packet_sha256 exactly. List every file you actually read in reviewed_paths; result no_candidate is a claim "
            "that you reviewed the unit's own files and found nothing reportable. For a chain, give link_evidence for every link.\n" +
            O._fence("packet", json.dumps(p, indent=1)) + "\n" + O._contract(CONTRACT))


def critic_packet(state: Dict, uid: str) -> Dict:
    p, r = state["packets"][uid], state["results"][uid]
    c = {"schema": PACKET_SCHEMA + "+critic", "reviewed_packet_sha256": p["sha256"], "source_revision": p["source_revision"], "unit": p["unit"], "question": p["question"],
         "context_files": p["context_files"], "reviewer_result": {k: r["doc"].get(k) for k in ("result", "reviewed_paths", "limitations")},
         "reviewer_candidates": [{k: x.get(k) for k in ("id", "file", "line", "cwe", "title", "source_trace", "root_cause")} for x in r["candidates"]],
         "output_contract": CRITIC_CONTRACT}
    c["sha256"] = _sha(c)
    return c


def critic_prompt(c: Dict) -> str:
    return (O.PRE + "Role: independent critic (read-only). Another reviewer answered this unit. Re-read the code in the current directory and "
            "challenge it: candidates that are wrong (list their ids in disputed_candidate_ids) and weaknesses it missed (in missed, full "
            "candidate shape). verdict agree only if you would sign the same answer. Echo unit_id and packet_sha256 (this critic packet's).\n" +
            O._fence("critic_packet", json.dumps(c, indent=1)) + "\n" + O._contract(CRITIC_CONTRACT))


# ------------------------------------------------------------------------------------------------------------------------- validation
def _candidates(raw, repo: str, ctx: List[str], rev: str, who: str) -> Tuple[List[Dict], List[str]]:
    if not isinstance(raw, list) or not all(isinstance(c, dict) for c in raw):
        return [], ["candidates must be a list of objects"]
    ok, errs = [], []
    for i, c in enumerate(raw[:50]):
        c = dict(c)
        c["source_revision"] = rev                           # stamped here, never taken from the agent
        why = O.check_candidate(c, repo) + O.missing_required(c)
        if c.get("file") not in ctx:
            why.append("file is not one of the packet's context files")
        if why:
            errs.append(f"candidates[{i}]: " + "; ".join(why)[:300])
            continue
        c["kind"] = c.get("kind") or "vulnerability"
        c["id"] = O.candidate_id(c)
        c["verdict"] = "needs_validation"
        c["discovered_by"] = who
        ok.append(c)
    return ok, errs


def validate_result(doc, p: Dict, repo: str, who: str) -> Tuple[str, List[str], List[Dict]]:
    """(state, errors, candidates). Anything outside the contract makes the unit `malformed`: never clean."""
    if not isinstance(doc, dict):
        return "malformed", ["no single JSON reply between the markers"], []
    errs = [f"unexpected key {k!r}" for k in doc if k not in RESULT_KEYS]
    errs += [f"missing key {k!r}" for k in ("unit_id", "packet_sha256", "result", "reviewed_paths", "candidates", "limitations") if k not in doc]
    if doc.get("unit_id") != p["unit"]["id"]:
        errs.append("unit_id does not match the packet")
    if doc.get("packet_sha256") != p["sha256"]:
        errs.append("packet_sha256 does not match the packet (reply for another or an altered packet)")
    if doc.get("result") not in ("no_candidate", "candidate"):
        errs.append("result must be no_candidate or candidate")
    rp = doc.get("reviewed_paths")
    if not O._is_str_list(rp) or not rp:
        errs.append("reviewed_paths must be a non-empty list of strings")
        rp = []
    outside = [x for x in rp if x not in p["context_files"]]
    if outside:
        errs.append(f"reviewed_paths outside the packet context: {outside[:3]}")
    own = list(p["unit"]["files"])
    if not set(own) <= set(p["context_files"]):
        errs.append("the unit's own files are not all in the packet context; the unit cannot be reviewed clean")
    if doc.get("result") == "no_candidate" and not set(own) <= set(rp):
        errs.append("a no_candidate claim must list every one of the unit's own files in reviewed_paths")
    if not isinstance(doc.get("limitations", ""), str):
        errs.append("limitations must be a string")
    cands, cerr = _candidates(doc.get("candidates", []), repo, p["context_files"], p["source_revision"], who)
    errs += cerr
    if doc.get("result") == "candidate" and not cands:
        errs.append("result candidate without a valid candidate")
    if doc.get("result") == "no_candidate" and doc.get("candidates"):
        errs.append("result no_candidate but candidates were given")
    le = doc.get("link_evidence", [])
    if not isinstance(le, list) or not all(isinstance(x, dict) and set(x) == {"candidate_id", "holds", "evidence"} and isinstance(x["candidate_id"], str)
                                            and isinstance(x["holds"], bool) and isinstance(x["evidence"], str) and x["evidence"].strip() for x in le):
        errs.append("link_evidence must be a list of {candidate_id, holds, evidence} with non-empty evidence")
    elif p["unit"].get("pass") == "chain":
        links = [l.get("id") for l in (p.get("pass_context") or {}).get("links", [])]
        if sorted(x["candidate_id"] for x in le) != sorted(links):
            errs.append("a chain reply needs exactly one link_evidence entry per link")
    if errs:
        return "malformed", errs, []
    return ("reviewed_candidate" if cands else CLEAN), [], cands


def validate_critic(doc, c: Dict, repo: str, who: str) -> Tuple[str, List[str], List[Dict]]:
    if not isinstance(doc, dict):
        return "malformed", ["no single JSON reply between the markers"], []
    errs = [f"unexpected key {k!r}" for k in doc if k not in CRITIC_KEYS]
    if doc.get("unit_id") != c["unit"]["id"] or doc.get("packet_sha256") != c["sha256"]:
        errs.append("unit_id or packet_sha256 does not match the critic packet")
    if doc.get("verdict") not in ("agree", "disagree"):
        errs.append("verdict must be agree or disagree")
    if not O._is_str_list(doc.get("disputed_candidate_ids", [])):
        errs.append("disputed_candidate_ids must be a list of strings")
    if not isinstance(doc.get("reason", ""), str):
        errs.append("reason must be a string")
    errs += [f"missing key {k!r}" for k in ("unit_id", "packet_sha256", "verdict", "missed", "disputed_candidate_ids", "reason") if k not in doc]
    missed, merr = _candidates(doc.get("missed", []), repo, c["context_files"], c["source_revision"], who)
    errs += merr
    contradictory = doc.get("verdict") == "agree" and bool(missed or doc.get("disputed_candidate_ids"))
    known = {x["id"] for x in c.get("reviewer_candidates", [])}
    if O._is_str_list(doc.get("disputed_candidate_ids", [])) and set(doc.get("disputed_candidate_ids", [])) - known:
        errs.append("disputed_candidate_ids names a candidate the reviewer did not report")
    if errs:
        return "malformed", errs, []
    return ("disagree" if contradictory else doc["verdict"]), (["verdict agree contradicted its own missed/disputed list; kept as disagree"] if contradictory else []), missed


# ------------------------------------------------------------------------------------------------------------------------- execution
class Slots:
    """Invocation budget shared by parallel workers: atomic check-and-take (orchestrate._call's interface)."""
    def __init__(self, limit: Optional[int]):
        self.limit, self.used, self._lock = limit, 0, threading.Lock()

    def try_spend(self, n=1, from_reserve=False, from_floor=False) -> bool:
        with self._lock:
            if self.limit is not None and self.used + n > self.limit:
                return False
            self.used += n
            return True


def _read_beneath(root: str, rel: str, limit: int = CTX_BYTES + 1) -> Optional[bytes]:
    """Bytes of `rel` read through descriptors from `root`: every component opened with O_NOFOLLOW, the final one must be a regular file
    with a single link (OR-06). None when anything is off (missing, link, special file, hard-linked, secret, escape)."""
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\0" in rel or O.is_secret_path(rel):
        return None
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    nf, dflag = getattr(os, "O_NOFOLLOW", 0), getattr(os, "O_DIRECTORY", 0)
    try:
        dfd = root if isinstance(root, int) else _io_open_dir(root)
    except OSError:
        return None
    if isinstance(root, int):
        dfd = os.dup(root)
    try:
        for comp in parts[:-1]:
            nfd = os.open(comp, os.O_RDONLY | dflag | nf, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        fd = os.open(parts[-1], os.O_RDONLY | nf | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
    except OSError:
        return None
    finally:
        os.close(dfd)
    import stat as _st
    try:
        st = os.fstat(fd)
        if not _st.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return None
        chunks, n = [], 0
        while n < limit:
            b = os.read(fd, min(1 << 20, limit - n))
            if not b:
                break
            chunks.append(b)
            n += len(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _io_open_dir(path: str) -> int:
    """A directory descriptor for an operator- or tool-chosen path: ancestors may be symlinks only when root-owned (system links), the
    final component is never a symlink (codex-orch2 OR-02, OR-05/06)."""
    from . import _io
    return _io.open_beneath(os.path.abspath(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))


def _digest_files(blobs: Dict[str, Optional[bytes]]) -> str:
    return _sha({f: (hashlib.sha256(b).hexdigest() if b is not None else None) for f, b in sorted(blobs.items())})


def _ctx_blobs(repo: str, files: List[str]) -> Tuple[Dict[str, Optional[bytes]], str]:
    """One descriptor read per context file; anything unreadable is None and changes the digest (stale/altered context detected)."""
    blobs = {f: _read_beneath(repo, f) for f in files}
    return blobs, _digest_files(blobs)


def _materialize(dfd: int, blobs: Dict[str, Optional[bytes]], fmode: int = 0o600) -> None:
    """Write the blobs under the directory descriptor `dfd`; every directory and file is created relative to a descriptor, never followed."""
    nf, dflag = getattr(os, "O_NOFOLLOW", 0), getattr(os, "O_DIRECTORY", 0)
    for f, data in sorted(blobs.items()):
        if data is None:
            continue
        parts = f.split("/")
        cur = os.dup(dfd)
        try:
            for comp in parts[:-1]:
                try:
                    os.mkdir(comp, 0o700, dir_fd=cur)
                except FileExistsError:
                    pass
                nxt = os.open(comp, os.O_RDONLY | dflag | nf, dir_fd=cur)
                os.close(cur)
                cur = nxt
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | nf, fmode, dir_fd=cur)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        finally:
            os.close(cur)


def _ctx_snapshot(repo: str, files: List[str]) -> Tuple[str, str]:
    """(fresh private directory holding exactly the packet's context files, digest of the bytes copied)."""
    blobs, dig = _ctx_blobs(repo, files)
    d = tempfile.mkdtemp(prefix="alh-packet-")
    dfd = os.open(d, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _materialize(dfd, blobs)
    finally:
        os.close(dfd)
    return d, dig


def _state_from_entry(entry: Dict) -> str:
    if entry.get("skipped") == "budget":
        return "budget_skipped"
    if entry.get("skipped") == "cancelled":
        return "cancelled"
    if entry.get("skipped") == "stale_context":
        return "stale_context"
    if not entry.get("ok"):
        return "timeout" if "timed out" in str(entry.get("error", "")) else "failed"
    return ""


def execute(state: Dict, role: str, adapter, parallel: int = 4, max_invocations: Optional[int] = None, timeout: int = 900,
            cancel: Optional[threading.Event] = None, only: Optional[List[str]] = None) -> Dict:
    """Run every pending packet of `role` (reviewer|critic) through `adapter`, at most `parallel` at a time. Results are merged in unit order."""
    if not isinstance(parallel, int) or isinstance(parallel, bool) or not 1 <= parallel <= MAX_PARALLEL:
        raise ValueError(f"parallel must be an integer from 1 to {MAX_PARALLEL}")
    todo = pending(state, role, only)
    slots, log = Slots(max_invocations), state["log"]
    t0 = time.time()

    def one(uid: str):
        pk = state["packets"][uid] if role == "reviewer" else critic_packet(state, uid)
        text = prompt_for(pk) if role == "reviewer" else critic_prompt(pk)
        snap, dig = _ctx_snapshot(state["repo"], pk["context_files"])
        holder: List[Dict] = []
        try:
            if dig != state["packets"][uid]["context_digest"]:
                doc, holder = None, [{"role": f"{role}:{uid}", "ok": False, "skipped": "stale_context",
                                      "error": "the source changed since planning (context digest differs); re-plan"}]
            else:
                try:
                    doc = O._call(adapter, f"{role}:{uid}", text, snap, timeout, slots, [], sink=holder, cancel=cancel,
                                  subject={"unit_id": uid, "packet_sha256": pk["sha256"], "context_digest": dig})
                except Exception as e:   # one reviewer's failure never stops the others
                    doc, holder = None, [{"role": f"{role}:{uid}", "ok": False, "error": f"invocation raised {type(e).__name__}"}]
                if cancel is not None and cancel.is_set() and holder and "skipped" not in holder[-1]:   # OR-11: in-flight result discarded
                    holder[-1].update(ok=False, skipped="cancelled", error="cancelled while running; result discarded")
                    doc = None
        finally:
            shutil.rmtree(snap, ignore_errors=True)
        entry = holder[-1] if holder else {"role": f"{role}:{uid}", "ok": False, "error": "no log entry"}
        entry["started_offset_s"] = round(time.time() - t0 - float(entry.get("duration_s") or 0), 2)
        entry["provenance"] = "orchestrator-launched"
        return uid, pk, doc, entry

    if parallel == 1 or len(todo) <= 1:
        done = [one(u) for u in todo]
    else:
        with ThreadPoolExecutor(max_workers=min(parallel, len(todo))) as ex:
            done = list(ex.map(one, todo))
    for uid, pk, doc, entry in done:
        log.append(entry)
        _record(state, role, uid, pk, doc, entry, entry.get("adapter") or getattr(adapter, "name", "?"))
    state.setdefault("runs", []).append({"role": role, "adapter": getattr(adapter, "name", "?"), "parallel": parallel, "items": len(todo),
                                         "wall_s": round(time.time() - t0, 2), "invocation_s": round(sum(float(e.get("duration_s") or 0) for _, _, _, e in done), 2)})
    return state


def _record(state: Dict, role: str, uid: str, pk: Dict, doc, entry: Dict, who: str) -> None:
    u = next(x for x in state["units"] if x["id"] == uid)
    st = _state_from_entry(entry)
    if role == "reviewer":
        if st:
            state["results"][uid] = {"state": st, "errors": [entry.get("error") or entry.get("skipped", "")], "candidates": [], "doc": {}, "invocation": entry.get("invocation_id", "")}
        else:
            st, errs, cands = validate_result(doc, pk, state["repo"], f"{who}:{uid}")
            state["results"][uid] = {"state": st, "errors": errs, "candidates": cands, "doc": doc if st != "malformed" else {},
                                     "invocation": entry.get("invocation_id", ""), "packet_sha256": pk["sha256"], "provenance": entry.get("provenance")}
        u["state"] = state["results"][uid]["state"]
        u["candidate_ids"] = [c["id"] for c in state["results"][uid]["candidates"]]
        u["reviewer"] = who
    else:
        rv = state["results"][uid]
        if st:
            state["criticism"][uid] = {"verdict": st, "errors": [entry.get("error") or entry.get("skipped", "")], "missed": [], "by": who}
            return
        verdict, errs, missed = validate_critic(doc, pk, state["repo"], f"critic:{who}:{uid}")
        state["criticism"][uid] = {"verdict": verdict, "errors": errs, "missed": missed, "by": who, "packet_sha256": pk["sha256"],
                                   "disputed": list(doc.get("disputed_candidate_ids", [])) if verdict != "malformed" else [],
                                   "reason": str(doc.get("reason", ""))[:1000] if isinstance(doc, dict) else "", "provenance": entry.get("provenance"),
                                   "independent_of_reviewer": who.split(":")[0] != str(u.get("reviewer", "")).split(":")[0]}
        if rv["state"] == CLEAN and (verdict == "disagree" or missed):
            u["state"], u["state_reason"] = "disputed", "the independent critic disagreed with the clean claim or found a missed weakness"


def pending(state: Dict, role: str, only: Optional[List[str]] = None) -> List[str]:
    ids = [u["id"] for u in state["units"] if u["id"] in state["packets"] and (not only or u["id"] in only)]
    if role == "reviewer":
        return [i for i in ids if next(u for u in state["units"] if u["id"] == i)["state"] != "context_incomplete"
                and (i not in state["results"] or state["results"][i]["state"] in RETRY_STATES)]
    scope = PROFILES[state["profile"]]["critic"]
    return [i for i in ids if i in state["results"] and state["results"][i]["state"] in (CLEAN, "reviewed_candidate")
            and (i not in state["criticism"] or state["criticism"][i]["verdict"] in RETRY_STATES)
            and (scope == "all" or state["results"][i]["state"] == "reviewed_candidate")]


# ------------------------------------------------------------------------------------------------------------------------- host dispatch
def dispatch(state: Dict, out: str, role: str) -> List[str]:
    """Write prompt and read-only context per pending packet for the host agent's own reviewers. Every path below the output directory is
    created, written and removed through descriptors (codex-orch2 OR-02). Returns the unit ids dispatched."""
    todo = pending(state, role)
    bfd = _out_fd(out, "dispatch", role)
    sent = []
    try:
        for uid in todo:
            _check_id(uid)
            pk = state["packets"][uid] if role == "reviewer" else critic_packet(state, uid)
            blobs, dig = _ctx_blobs(state["repo"], pk["context_files"])
            if dig != state["packets"][uid]["context_digest"]:
                if role == "reviewer":
                    _record(state, role, uid, pk, None, {"ok": False, "skipped": "stale_context", "error": "the source changed since planning; re-plan"}, "dispatch")
                continue
            _rmtree_at(bfd, uid)
            os.mkdir(uid, 0o700, dir_fd=bfd)
            ufd = os.open(uid, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=bfd)
            try:
                os.mkdir("context", 0o700, dir_fd=ufd)
                cfd = os.open("context", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=ufd)
                try:
                    _materialize(cfd, blobs, 0o400)
                    _seal(cfd)                                   # read-only, owner-only tree (OR-07)
                finally:
                    os.close(cfd)
                _write_at(ufd, "prompt.txt", prompt_for(pk) if role == "reviewer" else critic_prompt(pk))
                _write_at(ufd, "packet.json", json.dumps(dict(pk, dispatched_context_digest=dig), indent=1))
            finally:
                os.close(ufd)
            sent.append(uid)
    finally:
        os.close(bfd)
    state.setdefault("dispatched", {})[role] = {"units": sent, "dir": os.path.join(out, "dispatch", role), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    return sent


def _seal(dfd: int) -> None:
    for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, topdown=False):
        for f in files:
            os.chmod(f, 0o400, dir_fd=rfd)          # files were created here by _materialize: regular files, never links
        for d in dirs:
            os.chmod(d, 0o500, dir_fd=rfd)
    os.fchmod(dfd, 0o500)


def _rmtree_at(pfd: int, name: str) -> None:
    """Remove `name` below the descriptor `pfd` bottom-up through descriptors; symlinks are unlinked, never followed."""
    try:
        st = os.lstat(name, dir_fd=pfd)
    except FileNotFoundError:
        return
    import stat as _st
    if not _st.S_ISDIR(st.st_mode):
        os.unlink(name, dir_fd=pfd)
        return
    dfd = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=pfd)
    try:
        os.fchmod(dfd, 0o700)
        for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, topdown=True):
            os.fchmod(rfd, 0o700)
        for root, dirs, files, rfd in os.fwalk(".", dir_fd=dfd, topdown=False):
            for f in files:
                os.unlink(f, dir_fd=rfd)
            for d in dirs:
                if _st.S_ISLNK(os.lstat(d, dir_fd=rfd).st_mode):
                    os.unlink(d, dir_fd=rfd)
                else:
                    os.rmdir(d, dir_fd=rfd)
    finally:
        os.close(dfd)
    os.rmdir(name, dir_fd=pfd)


def ingest(state: Dict, out: str, role: str, adapter_name: str = "host-dispatch") -> Dict:
    """Read raw replies saved as dispatch/<role>/<unit>/reply.txt. A missing reply leaves the unit not_run; a bad one is malformed."""
    try:
        bfd = _io_open_dir(os.path.join(out, "dispatch", role))
    except OSError as e:
        raise ValueError(f"dispatch directory missing or unsafe: {e}")
    try:
        _ingest_at(state, bfd, role, adapter_name)
    finally:
        os.close(bfd)
    return state


def _ingest_at(state: Dict, bfd: int, role: str, adapter_name: str) -> None:
    for uid in list(state.get("dispatched", {}).get(role, {}).get("units", [])):
        if role == "reviewer" and uid in state["results"] and state["results"][uid]["state"] not in RETRY_STATES:
            continue
        if role == "critic" and uid in state["criticism"] and state["criticism"][uid]["verdict"] not in RETRY_STATES:
            continue
        _check_id(uid)
        pk = state["packets"][uid] if role == "reviewer" else critic_packet(state, uid)
        try:
            ufd = os.open(uid, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=bfd)
        except OSError:
            ufd = -1
        entry = {"role": f"{role}:{uid}", "adapter": adapter_name, "provenance": "host-reported (the orchestrator did not launch this invocation)",
                 "subject": {"unit_id": uid, "packet_sha256": pk["sha256"]}}
        data = _read_beneath(ufd, "reply.txt", O.MAX_OUTPUT + 1) if ufd >= 0 else None
        if data is None and (ufd < 0 or not _exists_at(ufd, "reply.txt")):
            if ufd >= 0:
                os.close(ufd)
            entry.update(ok=False, error="no reply was saved for this packet")
            state["log"].append(entry)
            if role == "reviewer":
                state["results"][uid] = {"state": "not_run", "errors": ["no reply saved"], "candidates": [], "doc": {}}
            continue
        try:
            cfd = os.open("context", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=ufd)
        except OSError:
            cfd = -1
        seen = {f: (_read_beneath(cfd, f, CTX_BYTES + 1) if cfd >= 0 else None) for f in state["packets"][uid]["context_files"]}
        if cfd >= 0:
            os.close(cfd)
        os.close(ufd)
        if data is None or len(data) > O.MAX_OUTPUT:       # OR-08: an oversized or unreadable reply is never truncated into a valid one
            entry.update(ok=True, output_sha256="", rejected="reply unreadable, linked or larger than the output limit")
            state["log"].append(entry)
            _record(state, role, uid, pk, None, entry, adapter_name)
            continue
        if _digest_files(seen) != state["packets"][uid]["context_digest"]:   # OR-04: the reviewed context must be the planned bytes
            entry.update(ok=False, skipped="stale_context", error="the dispatched context differs from the planned packet")
            state["log"].append(entry)
            _record(state, role, uid, pk, None, entry, adapter_name)
            continue
        text = data.decode("utf-8", "replace")
        entry.update(ok=True, output_sha256=hashlib.sha256(data).hexdigest()[:16])
        state["log"].append(entry)
        _record(state, role, uid, pk, O.extract_json(text), entry, adapter_name)


def _exists_at(dfd: int, name: str) -> bool:
    try:
        os.lstat(name, dir_fd=dfd)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------------------------------------------------------------- passes
def build_passes(state: Dict, which=None) -> List[str]:
    """Derive pass units from facts and results so far, add packets. Idempotent (deterministic ids)."""
    which = tuple(which) if which else PROFILES[state["profile"]]["passes"]
    arch = A.recon(state["repo"])
    cands = all_candidates(state)
    made: List[Dict] = []
    for name in which:
        if name == "entry-inconsistency":
            made += P.entry_inconsistency(arch)
        elif name == "lifecycle":
            made += P.lifecycle(state["repo"], arch)
        elif name == "cross-unit":
            made += P.cross_unit(state["units"])
        elif name == "chain":
            made += P.chains(correlate(cands))
        elif name == "variant":
            made += P.variant(state["repo"], correlate(cands))
        else:
            raise ValueError(f"unknown pass {name!r}")
    have = {u["id"] for u in state["units"]}
    added = []
    allowed = selected_files(state)
    fc = state["selection"].get("focus_classes") or []
    for u in made:
        if u["id"] in have:
            continue
        if allowed is not None and not set(u["files"]) <= allowed:
            state.setdefault("pass_units_outside_selection", []).append(u["id"])
            continue
        if fc and u["attack_class"] not in fc and not (u["pass"] == "chain" and "vulnerability-chain" in fc) and not (u["pass"] == "variant" and "variant" in fc):
            state.setdefault("pass_units_outside_selection", []).append(u["id"])
            continue
        u["state"] = "not_run"
        state["units"].append(u)
        make_packet(state, u, arch)
        added.append(u["id"])
    state["passes_built"] = sorted(set(state.get("passes_built", [])) | set(which))
    return added


def selected_files(state: Dict) -> Optional[set]:
    """Files the user's selection allows (focus paths, differential scope), or None when the whole repository is in scope."""
    sel = state.get("selection") or {}
    out = None
    if sel.get("differential"):
        out = set(sel["differential"].get("scope_files") or sel["differential"].get("changed") or [])
    if sel.get("focus_paths"):
        allf = {f for u in state["units"] for f in u.get("files", [])} | set(A.recon(state["repo"]).get("source_paths") or [])
        fp = {f for f in allf if f.startswith(tuple(sel["focus_paths"]))}
        out = fp if out is None else out & fp
    return out


# ------------------------------------------------------------------------------------------------------------------------- accounting
def all_candidates(state: Dict) -> List[Dict]:
    out = []
    for uid, r in sorted(state["results"].items()):
        cr = state["criticism"].get(uid) or {}
        for c in r["candidates"]:
            c = dict(c, unit_id=uid)
            if c["id"] in cr.get("disputed", []):
                c["critic_disputed"] = True
            out.append(c)
        for m in cr.get("missed", []):
            out.append(dict(m, unit_id=uid, found_by_critic=True))
    return out


def correlate(cands: List[Dict], window: int = 3) -> List[Dict]:
    """Merge reports of the same weakness (same file and CWE, lines within `window`). Every reporter and original id is kept."""
    groups: List[Dict] = []
    for c in sorted(cands, key=lambda x: (x["file"], x["cwe"], x["line"], x["id"])):
        g = next((g for g in groups if g["file"] == c["file"] and g["cwe"] == c["cwe"] and abs(g["line"] - c["line"]) <= window), None)
        if g is None:
            g = {"group_id": "grp-" + hashlib.sha256(f"{c['file']}|{c['cwe']}|{c['line']}".encode()).hexdigest()[:10], "file": c["file"],
                 "line": c["line"], "cwe": c["cwe"], "title": c.get("title", ""), "severity": c.get("severity", ""), "kind": c.get("kind", "vulnerability"),
                 "verdict": "needs_validation", "members": [], "reporters": [], "units": [], "critic_disputed": False}
            groups.append(g)
        g["members"].append({k: c.get(k) for k in ("id", "line", "title", "discovered_by", "unit_id", "source_trace", "found_by_critic")})
        g["reporters"] = sorted(set(g["reporters"]) | {str(c.get("discovered_by"))})
        g["units"] = sorted(set(g["units"]) | {c["unit_id"]})
        g["critic_disputed"] = g["critic_disputed"] or bool(c.get("critic_disputed"))
    return groups


def account(state: Dict) -> Dict:
    units = state["units"]
    counts = {s: sum(1 for u in units if u["state"] == s) for s in STATES}
    selected = [u for u in units if u["state"] != "not_selected"]
    clean = [u for u in selected if u["state"] == CLEAN]
    uncrit = [u["id"] for u in clean if (state["criticism"].get(u["id"]) or {}).get("verdict") != "agree"
              or not (state["criticism"].get(u["id"]) or {}).get("independent_of_reviewer")]
    open_ = [u["id"] for u in selected if u["state"] not in (CLEAN, "reviewed_candidate")]
    by_pass: Dict[str, Dict[str, int]] = {}
    for u in units:
        by_pass.setdefault(u.get("pass", "unit"), {}).setdefault(u["state"], 0)
        by_pass[u.get("pass", "unit")][u["state"]] += 1
    groups = correlate(all_candidates(state))
    chains = []
    for u in units:
        if u.get("pass") == "chain" and u["id"] in state["results"]:
            r = state["results"][u["id"]]
            le = (r.get("doc") or {}).get("link_evidence") or [] if r["state"] in (CLEAN, "reviewed_candidate") else []
            links = (u.get("pass_context") or {}).get("links", [])
            held = {x.get("candidate_id") for x in le if isinstance(x, dict) and x.get("holds") is True and str(x.get("evidence", "")).strip()}
            status = "supported-links (not confirmed)" if links and all(l["id"] in held for l in links) and state["results"][u["id"]]["state"] == "reviewed_candidate" else "speculative"
            chains.append({"unit_id": u["id"], "links": [l["id"] for l in links], "status": status})
    return {"unit_counts": counts, "selected": len(selected), "by_pass": by_pass, "open_units": open_,
            "clean_without_independent_agreement": uncrit,
            "coverage_status": "complete" if not open_ and selected else "incomplete",
            "candidate_groups": groups, "candidates_total": sum(len(g["members"]) for g in groups), "chains": chains,
            "invocations": {"logged": len(state["log"]), "orchestrator_launched": sum(1 for e in state["log"] if e.get("provenance") == "orchestrator-launched"),
                            "host_reported": sum(1 for e in state["log"] if str(e.get("provenance", "")).startswith("host-reported")),
                            "simulated": sum(1 for e in state["log"] if e.get("simulated"))}}


# ------------------------------------------------------------------------------------------------------------------------- estimate
def estimate(state: Dict, parallel: int = 4, avg_invocation_s: float = 120.0, out_tokens: int = 2500, usd_per_mtok_in: Optional[float] = None,
             usd_per_mtok_out: Optional[float] = None) -> Dict:
    """Advice before spending. Every number is an ESTIMATE from stated assumptions; `measured` (from a finished run) is reported separately."""
    pk = [p for uid, p in state["packets"].items() if uid not in state["results"]]
    ctx_bytes = sum(sum(os.path.getsize(os.path.join(state["repo"], f)) for f in p["context_files"] if os.path.isfile(os.path.join(state["repo"], f))) for p in pk)
    prompt_bytes = sum(len(_canon(p)) + 2500 for p in pk)
    rev = len(pk)
    crit = rev if PROFILES[state["profile"]]["critic"] == "all" else math.ceil(rev * 0.3)
    passes = PROFILES[state["profile"]]["passes"]
    pass_guess = 0 if not passes else max(2, math.ceil(rev * 0.25))
    inv = rev + crit + pass_guess
    tin = math.ceil((ctx_bytes + prompt_bytes) / 4) * (1 + (crit / rev if rev else 0)) + pass_guess * 6000
    tout = inv * out_tokens
    est = {"kind": "estimate", "profile": state["profile"], "units_selected": rev, "reviewer_invocations": rev, "critic_invocations_upto": crit,
           "pass_invocations_guess": pass_guess, "agent_invocations_upto": inv, "parallel": parallel,
           "approx_wall_minutes": round(math.ceil(inv / max(parallel, 1)) * avg_invocation_s / 60, 1),
           "approx_input_tokens": int(tin), "approx_output_tokens": int(tout),
           "scanners": "not run by the orchestrator; run `alharazin-security scan` separately (optional)",
           "requirements": ["an agent: codex CLI (adapter) or the host agent's own subagents (host-dispatch)", "no Docker needed for review",
                            "Docker only for evidence reproduction (optional)"],
           "coverage_limits": state["inventory"]["limitations"][:6] + [f"unit basis: {state['unit_basis']}"],
           "assumptions": {"avg_invocation_s": avg_invocation_s, "output_tokens_per_invocation": out_tokens, "chars_per_token": 4,
                           "pass_units": "guessed as 25% of units; the real number is known only after the reviewer stage"},
           "cost": "not estimated: no price given (subscription use is counted against your plan's limits, not billed per token here)"}
    if usd_per_mtok_in is not None and usd_per_mtok_out is not None:
        est["cost"] = {"approx_usd": round(tin / 1e6 * usd_per_mtok_in + tout / 1e6 * usd_per_mtok_out, 2), "basis": "prices you supplied"}
    return est


def measured(state: Dict) -> Dict:
    e = [x for x in state["log"] if "duration_s" in x]
    return {"kind": "measured", "invocations": len(state["log"]), "timed_invocations": len(e),
            "host_reported_untimed": sum(1 for x in state["log"] if str(x.get("provenance", "")).startswith("host-reported")),
            "invocation_seconds_total": round(sum(float(x["duration_s"]) for x in e), 1),
            "wall_seconds_by_run": [r["wall_s"] for r in state.get("runs", [])], "runs": state.get("runs", [])}


# ------------------------------------------------------------------------------------------------------------------------- persistence / report
def _check_id(uid) -> str:
    if not isinstance(uid, str) or not UNIT_ID.fullmatch(uid):
        raise ValueError(f"refusing unit id {uid!r}: not an id the planner makes")
    return uid


def _out_fd(out: str, *parts: str) -> int:
    """Descriptor for out/parts..., creating what is missing. The output directory is opened component by component from "/" (symlinked
    ancestors only when root-owned, e.g. macOS /var); every part below it is created and opened relative to a descriptor with O_NOFOLLOW
    (codex-orch2 OR-02). Raises on any user-owned symlink in the path."""
    ap = os.path.abspath(out)
    if not os.path.lexists(ap):
        parent = _out_fd(os.path.dirname(ap)) if os.path.dirname(ap) != ap else None
        try:
            os.mkdir(os.path.basename(ap), 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        finally:
            if parent is not None:
                os.close(parent)
    try:
        fd = _io_open_dir(ap)
    except (OSError, PermissionError) as e:
        raise ValueError(f"refusing output directory {ap}: {e}")
    nf, dflag = getattr(os, "O_NOFOLLOW", 0), getattr(os, "O_DIRECTORY", 0)
    for comp in parts:
        try:
            os.mkdir(comp, 0o700, dir_fd=fd)
        except FileExistsError:
            pass
        try:
            nfd = os.open(comp, os.O_RDONLY | dflag | nf, dir_fd=fd)
        except OSError as e:
            os.close(fd)
            raise ValueError(f"refusing {comp} below {ap}: {e}")
        os.close(fd)
        fd = nfd
    return fd


def _write_at(dfd: int, name: str, text: str) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dfd)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def write_output(out: str, name: str, text: str) -> str:
    """Atomic, symlink-safe publication: exclusive temp file and rename, both relative to the output directory's descriptor."""
    dfd = _out_fd(out)
    try:
        tmp = f".{name}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
        _write_at(dfd, tmp, text)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)
    return os.path.join(out, name)


def save(state: Dict, out: str) -> str:
    return write_output(out, "orchestration.json", json.dumps(state, indent=1, sort_keys=True, default=str))


def load(out: str) -> Dict:
    try:
        dfd = _io_open_dir(out)
    except OSError as e:
        raise ValueError(f"orchestration directory missing or unsafe: {e}")
    try:
        data = _read_beneath(dfd, "orchestration.json", 256 << 20)
    finally:
        os.close(dfd)
    if data is None:
        raise ValueError("orchestration.json missing, linked or unreadable")
    st = json.loads(data)
    if not isinstance(st, dict) or st.get("schema") != SCHEMA:
        raise ValueError("not an orchestration state file")
    for u in st.get("units", []):                # OR-01: every id that can become a path must be a planner id
        _check_id(u.get("id"))
    for k in ("packets", "results", "criticism"):
        for uid in (st.get(k) or {}):
            _check_id(uid)
    for role in (st.get("dispatched") or {}).values():
        for uid in role.get("units", []):
            _check_id(uid)
    return st


def report(state: Dict) -> str:
    a = account(state)
    L = [f"# Orchestrated audit ({state['profile']})", "",
         f"Source revision `{state['source_revision']}`. Coverage: **{a['coverage_status']}** "
         f"({a['selected']} selected unit(s); unit basis: {state['unit_basis']}).", "",
         "Agents never confirm: every candidate below is `needs_validation` until the evidence gate says otherwise.", "",
         "## Units by state", "", "| state | count |", "|---|---|"]
    L += [f"| {s} | {n} |" for s, n in a["unit_counts"].items() if n]
    L += ["", "## Units by pass", "", "| pass | states |", "|---|---|"]
    L += [f"| {p} | " + ", ".join(f"{s} {n}" for s, n in sorted(d.items())) + " |" for p, d in sorted(a["by_pass"].items())]
    if a["open_units"]:
        L += ["", f"## Not clean and not reviewed ({len(a['open_units'])})", ""]
        for uid in a["open_units"][:200]:
            u = next(x for x in state["units"] if x["id"] == uid)
            err = "; ".join((state["results"].get(uid) or {}).get("errors", []))[:200]
            L.append(f"- `{uid}` {u.get('pass')} {u['attack_class']} at {u['entry_point']}: **{u['state']}** {err}")
    if a["clean_without_independent_agreement"]:
        L += ["", f"Clean units without an independent critic's agreement: {len(a['clean_without_independent_agreement'])} "
              "(critic not run, failed, malformed or not applicable to this profile)."]
    L += ["", f"## Candidates ({len(a['candidate_groups'])} group(s), {a['candidates_total']} report(s); grouping keeps every report)", ""]
    for g in a["candidate_groups"]:
        L.append(f"- **{g['title']}** `{g['file']}:{g['line']}` {g['cwe']} {g['severity']} {g['kind']}: needs_validation; reported by "
                 f"{', '.join(g['reporters'])}" + (" ; **disputed by the critic**" if g["critic_disputed"] else ""))
    if a["chains"]:
        L += ["", "## Chains", ""] + [f"- {c['unit_id']}: {' -> '.join(c['links'])}: {c['status']}" for c in a["chains"]]
    inv = a["invocations"]
    L += ["", "## Invocations", "", f"{inv['logged']} logged: {inv['orchestrator_launched']} launched by the orchestrator, "
          f"{inv['host_reported']} host-reported, {inv['simulated']} simulated.", ""]
    est, mea = state.get("estimate") or {}, measured(state)
    L += ["## Estimate vs measured", "", f"- estimate (before the run): up to {est.get('agent_invocations_upto')} invocations, "
          f"~{est.get('approx_wall_minutes')} min at parallel {est.get('parallel')}; assumptions: {json.dumps(est.get('assumptions', {}))}",
          f"- measured: {mea['invocations']} invocation(s) ({mea['host_reported_untimed']} host-reported, not timed by the orchestrator), "
          f"{mea['invocation_seconds_total']} invocation-seconds over the timed ones, wall seconds per orchestrator run {mea['wall_seconds_by_run']}", ""]
    tm = state["inventory"]["threat_model"]
    L += ["## Limits", "", f"- threat model: {tm['status']}" + (f" ({tm.get('path')})" if tm.get("path") else ""),
          "- reviewers are given only their packet's context files, but run in TRUSTED-HOST mode (the controller's user, the user's HOME and login "
          "state, the CLI's own sandbox): this is not OS isolation; a weakness that needs other files is reported only if a pass unit or the critic reaches it",
          "- pass units come from names and decorators (heuristics); their absence is not evidence of safety"]
    L += [f"- {x}" for x in state["inventory"]["limitations"][:6]]
    return "\n".join(L) + "\n"


def drift(before: Dict, after: Dict, window: int = 3) -> Dict:
    """Security drift between two orchestrated runs (for example base and head). Matching is by file, CWE and nearby line, so moved code can
    look introduced/resolved. A group missing from the later run is `not_seen_after`, not fixed, unless its unit was reviewed clean there."""
    a, b = correlate(all_candidates(before)), correlate(all_candidates(after))

    def match(g, gs):
        return next((x for x in gs if x["file"] == g["file"] and x["cwe"] == g["cwe"] and abs(x["line"] - g["line"]) <= window), None)
    clean_after = {f for u in after["units"] if u["state"] == CLEAN for f in u.get("files", [])}
    gone = [g for g in a if not match(g, b)]
    return {"before": before["source_revision"], "after": after["source_revision"],
            "introduced": [g for g in b if not match(g, a)], "persisting": [g for g in b if match(g, a)],
            "not_seen_after": [dict(g, file_reviewed_clean_after=g["file"] in clean_after) for g in gone],
            "coverage": {"before": account(before)["coverage_status"], "after": account(after)["coverage_status"]},
            "note": "matching is approximate (file, CWE, line window); an incomplete run on either side weakens every conclusion"}
