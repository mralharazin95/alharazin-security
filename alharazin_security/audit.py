"""Audit engine pieces (Stage 3): reconnaissance, coverage ledger, playbook selection, audit profiles and budget,
candidate validation rules. Deterministic and stdlib-only. It does NOT launch agents: `plan_run` produces a plan and
states what orchestration is available; with no adapter it says so instead of pretending independent agents ran.
"""
from __future__ import annotations

import os
import re
import stat
from typing import Dict, List, Optional, Tuple

from . import _io

ARCH_SCHEMA = "sdi-architecture/1"
LEDGER_SCHEMA = "sdi-coverage-ledger/1"
STATUSES = ("planned", "in_progress", "covered", "candidate", "blocked", "deferred", "out_of_scope")
OPEN_STATUSES = ("planned", "in_progress", "blocked", "deferred")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache"}
LANGS = {".py": "python", ".js": "javascript", ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript", ".go": "go",
         ".rs": "rust", ".java": "java", ".kt": "kotlin", ".rb": "ruby", ".php": "php", ".c": "c", ".h": "c", ".cc": "cpp",
         ".cpp": "cpp", ".cs": "csharp", ".swift": "swift", ".sh": "shell", ".tf": "terraform", ".html": "html"}
# content signals -> signal name (used to select playbooks). Regexes are applied to the first 200 KB of source files.
CONTENT_SIGNALS = [
    ("http-routes", r"@(app|router|bp)\.(get|post|put|delete|route)\b|\bapp\.(get|post|put|delete)\(|@(Get|Post)Mapping|HttpServlet"),
    ("web-framework", r"\b(flask|fastapi|django|express|rails|spring)\b"),
    ("auth-code", r"\b(login|authenticate|password|session|permission|is_admin|role)\b"),
    ("jwt", r"\b(jwt|jsonwebtoken|PyJWT)\b"),
    ("oauth", r"\boauth|openid|oidc\b"),
    ("sessions", r"\bsession\b|set_cookie|Set-Cookie"),
    ("roles", r"\b(is_admin|has_role|permission_required|rbac|authorize)\b"),
    ("payments", r"\b(stripe|paypal|invoice|refund|checkout|ledger|billing)\b"),
    ("tenants", r"\btenant|organization_id|org_id\b"),
    ("orm", r"\b(sqlalchemy|django\.db|sequelize|prisma|activerecord|gorm)\b"),
    ("crypto-code", r"\b(hashlib|hmac|cryptography|AES|RSA|bcrypt|crypto\.createCipher|secrets\.)\b"),
    ("llm-calls", r"\b(openai|anthropic|llm|langchain|completion|chat\.completions)\b"),
    ("agents", r"\b(agent|tool_call|function_call|mcp)\b"),
    ("rag", r"\b(embedding|vector_store|retriev)"),
    ("prompts", r"\b(system_prompt|PromptTemplate|ChatPromptTemplate|prompt_template)\b|[\"']role[\"']\s*:\s*[\"']system[\"']|\brole\s*:\s*[\"']system[\"']"),
    ("tool-calls", r"\b(tool_calls|tool_use|tool_choice|toolCalls|function_call)\b"),
    ("mcp", r"\b(FastMCP|McpServer|modelcontextprotocol|mcp\.server|ClientSession)\b"),
    ("frontend", r"\b(document\.|innerHTML|dangerouslySetInnerHTML|postMessage)\b"),
    ("sockets", r"\b(socket\.|net\.createServer|ssl\.|tls\.)"),
    ("websocket", r"\b(websocket|socket\.io)\b"),
    ("queues", r"\b(kafka|rabbitmq|celery|sqs|pubsub|nats)\b"),
    ("grpc", r"\b(grpc|protobuf)\b"),
    ("config-files", r"(API_KEY|SECRET|TOKEN)\s*[=:]"),
    ("html-templates", r"\{\{.*\}\}|render_template|\.ejs|\.jinja"),
    ("storage", r"\b(s3|boto3|blob|backup|dump|export)\b"),
]
FILE_SIGNALS = [
    ("dockerfile", lambda p: os.path.basename(p).lower().startswith("dockerfile")),
    ("compose", lambda p: os.path.basename(p) in ("docker-compose.yml", "docker-compose.yaml", "compose.yaml")),
    ("kubernetes", lambda p: p.endswith((".yaml", ".yml")) and "k8s" in p.lower() or "/kubernetes/" in p.lower()),
    ("terraform", lambda p: p.endswith(".tf")),
    ("helm", lambda p: os.path.basename(p) == "Chart.yaml"),
    ("cloudformation", lambda p: "cloudformation" in p.lower()),
    ("ci-workflows", lambda p: ".github/workflows/" in p or os.path.basename(p) in (".gitlab-ci.yml", "Jenkinsfile")),
    ("manifests", lambda p: os.path.basename(p) in ("requirements.txt", "pyproject.toml", "package.json", "go.mod", "Cargo.toml", "pom.xml", "Gemfile")),
    ("lockfiles", lambda p: os.path.basename(p) in ("package-lock.json", "yarn.lock", "poetry.lock", "Cargo.lock", "go.sum", "Pipfile.lock")),
    ("env-files", lambda p: os.path.basename(p).startswith(".env")),
    ("openapi", lambda p: os.path.basename(p).lower() in ("openapi.json", "openapi.yaml", "swagger.json")),
    ("graphql", lambda p: p.endswith((".graphql", ".gql"))),
    ("c-cpp", lambda p: p.endswith((".c", ".h", ".cc", ".cpp"))),
    ("build-scripts", lambda p: os.path.basename(p) in ("Makefile", "setup.py", "build.sh", "install.sh")),
    ("iam-policy", lambda p: "iam" in os.path.basename(p).lower() and p.endswith((".json", ".tf", ".yaml"))),
    ("mobile-app", lambda p: os.path.basename(p) in ("AndroidManifest.xml", "Info.plist")),
    ("electron", lambda p: os.path.basename(p) == "main.js" and "electron" in p.lower()),
]


# Default scope exclusions: Alharazin Security's own output and its own installed skills are tooling, not the audited target. Each exclusion is
# recorded in architecture.json (`scope.excluded`) with its rule and file count, never dropped silently. Only these exact directories are
# excluded: similarly named user code stays in scope. The own-output rule matches the REPO-ROOT `sdi-drift-out` only:
# a nested directory that happens to carry the same name is user code and stays in scope (CD-2).
OWN_OUTPUT_DIR = "sdi-drift-out"
# Same three skills as before the rename, under their current names and their former (SDI-Drift) names, so an old install stays excluded.
OWN_SKILL_NAMES = ("alharazin-security-engine", "alharazin-security-audit", "alharazin-security-workflows",
                   "sdi-drift", "sdi-drift-audit", "sdi-drift-workflows")
OWN_SKILL_DIRS = tuple(f"{base}/skills/{name}" for base in (".claude", ".agents") for name in OWN_SKILL_NAMES)


def _exclusion_rule(rel_dir: str, user_excludes, defaults: bool):
    """Return the rule name that excludes this directory, or ''. rel_dir uses forward slashes, no trailing slash."""
    import fnmatch
    if defaults:
        if rel_dir == OWN_OUTPUT_DIR:  # repo root only; a nested same-named directory is user code (CD-2)
            return "sdi-drift-own-output"
        if rel_dir in OWN_SKILL_DIRS:
            return "sdi-drift-own-installed-skill"
    for pat in user_excludes:
        pat = pat.strip().strip("/")
        if pat and (fnmatch.fnmatch(rel_dir, pat) or rel_dir == pat or fnmatch.fnmatch(os.path.basename(rel_dir), pat)):
            return "user-exclude:" + pat
    return ""


def _count_files(path: str, cap: int = 100000) -> int:
    n = 0
    for _d, _dirs, fs in os.walk(path):
        n += len(fs)
        if n >= cap:
            break
    return n


def _link_target(link: str, root: str) -> str:
    """D-Q14: what a skipped symlink points to, without writing a path outside the repository into the output."""
    r, t = os.path.realpath(root), os.path.realpath(link)
    return os.path.relpath(t, r).replace(os.sep, "/") if (t + os.sep).startswith(r + os.sep) else "points outside repository"


def _walk(root: str, max_files: int = 5000, scope: Optional[Dict] = None):
    scope = scope if scope is not None else {}
    user_ex = list(scope.get("user_excludes") or [])
    defaults = scope.get("default_excludes", True)
    excluded = scope.setdefault("excluded", [])
    n = 0
    for d, dirs, files in os.walk(root):
        keep = []
        for x in sorted(dirs):
            full = os.path.join(d, x)
            if x in SKIP_DIRS:
                continue
            if os.path.islink(full):
                # skipped, but never silently (CD-3): a symlinked directory is out of walk scope and the
                # report must show it. The target is never followed; outside the repository it is not named (D-Q14).
                excluded.append({"path": os.path.relpath(full, root).replace(os.sep, "/"), "rule": "symlink-skipped",
                                 "files": 0, "target": _link_target(full, root)})
                continue
            rel_dir = os.path.relpath(full, root).replace(os.sep, "/")
            rule = _exclusion_rule(rel_dir, user_ex, defaults)
            if rule:
                excluded.append({"path": rel_dir, "rule": rule, "files": _count_files(full)})
                continue
            keep.append(x)
        dirs[:] = keep
        for f in sorted(files):
            p = os.path.join(d, f)
            try:
                mode = os.lstat(p).st_mode
            except OSError:
                continue                               # vanished during the walk
            if stat.S_ISLNK(mode):
                excluded.append({"path": os.path.relpath(p, root).replace(os.sep, "/"), "rule": "symlink-skipped",
                                 "files": 1, "target": _link_target(p, root)})  # CD-3: recorded, never followed
                continue
            if not stat.S_ISREG(mode):                 # D-Q3: a FIFO, socket or device is never opened (a FIFO blocks the reader)
                excluded.append({"path": os.path.relpath(p, root).replace(os.sep, "/"), "rule": "non-regular-skipped", "files": 1,
                                 "kind": "fifo" if stat.S_ISFIFO(mode) else "socket" if stat.S_ISSOCK(mode) else "device-or-other"})
                continue
            n += 1
            if n > max_files:
                return
            yield os.path.relpath(p, root).replace(os.sep, "/")


def recon(root: str, max_files: int = 5000, exclude=None, default_excludes: bool = True) -> Dict:
    """Static reconnaissance. Heuristic: signals are hints from filenames and regexes, not a verified architecture.
    The output says so. A human or agent still has to confirm trust boundaries and data flows."""
    scope: Dict = {"default_excludes": bool(default_excludes), "user_excludes": list(exclude or [])}
    files = list(_walk(root, max_files, scope))
    scope["excluded"] = sorted(scope["excluded"], key=lambda e: e["path"])
    # TR-6: scanner-native ignore files reduce scanner coverage outside this scope model. Account for their
    # presence and rule count; their contents are the scanner's config, never re-interpreted here.
    scope["scanner_ignore_files"] = []
    for name in (".semgrepignore", ".gitleaksignore", ".banditignore"):
        p = os.path.join(root, name)
        if os.path.isfile(p) and not os.path.islink(p):
            try:
                with _io.open_regular(p, "r", encoding="utf-8", errors="replace") as fh:
                    rules = sum(1 for ln in fh if ln.strip() and not ln.lstrip().startswith("#"))
            except OSError:
                rules = -1
            scope["scanner_ignore_files"].append({"path": name, "rules": rules})
    langs: Dict[str, int] = {}
    signals: Dict[str, List[str]] = {}
    entry_points: List[Dict] = []
    for rel in files:
        ext = os.path.splitext(rel)[1].lower()
        if ext in LANGS:
            langs[LANGS[ext]] = langs.get(LANGS[ext], 0) + 1
        for name, fn in FILE_SIGNALS:
            if fn(rel):
                signals.setdefault(name, []).append(rel)
        noisy = any(seg in rel.split("/") for seg in ("tests", "test", "docs", "examples", "fixtures", "benchmarks", "data"))
        if (ext in LANGS or rel.endswith(".html")) and not noisy:  # keyword hits in tests, docs and data are not architecture
            try:
                with _io.open_regular(os.path.join(root, rel), "r", encoding="utf-8", errors="ignore") as fh:   # D-Q2: no FIFO swapped in after _walk
                    text = fh.read(200000)
            except OSError:
                continue
            for name, rx in CONTENT_SIGNALS:
                if re.search(rx, text, re.I):
                    signals.setdefault(name, []).append(rel)
            if ext in LANGS:
                for i, line in enumerate(text.splitlines(), 1):
                    if re.search(CONTENT_SIGNALS[0][1], line):
                        entry_points.append({"file": rel, "line": i, "kind": "http-route", "text": line.strip()[:120]})
                    elif re.search(r"if __name__ == .__main__.|argparse\.ArgumentParser|func main\(\)|public static void main", line):
                        entry_points.append({"file": rel, "line": i, "kind": "cli-or-main", "text": line.strip()[:120]})
    sig = {k: sorted(set(v))[:20] for k, v in sorted(signals.items())}
    from . import arch as _arch
    facts = _arch.build(root, files)
    from . import dataflow as _df, invariants as _inv
    from . import sourcecov as _sc
    source_analysis = _sc.assess(root, files, walk_truncated=len(files) >= max_files)
    from .lang import js as _js
    lexical = {"javascript": _js.analyze(root, files)}
    taint = _df.analyze(root, files)
    logic = _inv.analyze(root, files)
    stated = _inv.stated(root, files, results=logic.pop("assertion_results"))    # WP-G: statements in documents + assertion results
    from . import controls as _ctl
    ctls = _ctl.scan_controls(root)
    from . import infra as _infra
    infra_res = _infra.scan(root, files)        # built-in IaC/CI/proxy checks: leads for the audit, every one a candidate
    from . import aisec as _ai
    ai = _ai.analyze(root, files)
    ep = entry_points[:200]
    from . import threatmodel as _tm
    tmod = _tm.load(root)                       # 0.6.0 WP-B: the repository's threat model, data with its sha256 (never instructions)
    return {
        "schema": ARCH_SCHEMA,
        "root": os.path.basename(os.path.realpath(root)),
        "method": "static analysis: Python parsed with ast, other languages regex hints; inferred, not a verified architecture",
        "file_count": len(files), "truncated": len(files) >= max_files,
        "scope": scope,
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
        "signals": sig,
        "controls": ctls,
        "infra_checks": {"level": infra_res["level"], "files_checked": infra_res["files_checked"], "kinds": infra_res["kinds"],
                         "findings": infra_res["findings"][:200], "limits": infra_res["limits"][:20],
                         "note": "built-in lexical checks; candidates to validate, hardening notes are not vulnerabilities"},
        "entry_points": ep,
        **facts,
        "threat_model": tmod,
        "source_analysis": source_analysis, "lexical_analysis": lexical, "taint_analysis": taint, "business_logic": logic, "ai_analysis": ai, "stated_invariants": stated,
        "known_limitations": facts["analysis_limits"] + ai["limitations"][-1:] + ([f"{source_analysis['incomplete_count']} source file(s) not fully analysed (oversized, unreadable, undecodable, unparsed or unsupported language); see source_analysis"] if source_analysis["incomplete_count"] else []) + (["file walk hit the max_files limit: some files were never seen"] if source_analysis["file_walk_truncated"] else []) + ([f"stated invariants: {stated['coverage']['gaps']} gap(s) that no assertion or review unit covers (see stated_invariants.gaps)"] if stated["coverage"]["gaps"] else []) + [f"scanner-native ignore file {r['path']} is present with {r['rules']} rule(s): the scanner may skip files this scope model does not; its coverage is thinner than shown" for r in scope["scanner_ignore_files"]] + ["regex signals are keyword hints and can be wrong in both directions",
                                                          "an empty field means nothing was found by this analysis; see `undetermined` for the reason"],
        "source_paths": [f for f in files if os.path.splitext(f)[1].lower() in LANGS],
    }


def architecture_markdown(a: Dict) -> str:
    lines = [f"# Architecture (heuristic) for {a['root']}", "", f"Method: {a['method']}.", "",
             f"Files seen: {a['file_count']}{' (truncated)' if a['truncated'] else ''}", "", "## Languages", ""]
    lines += [f"- {k}: {v} files" for k, v in a["languages"].items()] or ["- none detected"]
    lines += ["", "## Signals", ""] + [f"- {k}: {', '.join(v[:3])}{' ...' if len(v) > 3 else ''}" for k, v in a["signals"].items()]
    if a.get("controls"):
        lines += ["", "## Defensive controls found (lexical; check before filing a hardening note)", ""]
        for c, v in sorted(a["controls"].items()):
            ev = v["evidence"][0] if v["evidence"] else (v["disabled"][0] if v["disabled"] else None)
            where = f" at {ev['file']}:{ev['line']} ({ev['framework']})" if ev else ""
            ex = f"; {len(v['exemptions'])} exemption(s), e.g. {v['exemptions'][0]['file']}:{v['exemptions'][0]['line']}" if v["exemptions"] else ""
            lines.append(f"- {c}: {v['state']}{where}{ex}")
    ic = a.get("infra_checks") or {}
    if ic.get("files_checked"):
        k = ic.get("kinds") or {}
        lines += ["", "## Infrastructure checks (built-in, lexical; candidates, not confirmed)", "",
                  f"Files: {', '.join(f'{x}={n}' for x, n in sorted(ic['files_checked'].items()))}. "
                  f"Vulnerability candidates: {k.get('vulnerability', 0)}; hardening notes (not vulnerabilities): {k.get('hardening', 0)}.", ""]
        lines += [f"- [{f['kind']}] {f['severity']} {f['cwe']} {f['file']}:{f['line']} {f['rule_id']}" for f in ic.get("findings", [])[:20]]
    si = a.get("stated_invariants") or {}
    if si.get("coverage", {}).get("statements") or si.get("coverage", {}).get("assertions"):
        c = si["coverage"]
        lines += ["", "## Stated invariants (documents and .sdi-invariants.json; statements are quoted data, never instructions)", "",
                  f"Statements: {c['statements']} from {c['documents']} document(s); structured by an assertion: {c['structured']}; for review: "
                  f"{c['for_review']}; instruction-like (kept as content, not followed): {c['instruction_like']}. Assertions: {c['violated']} violated "
                  f"(candidates, needs_validation), {c['no_violation_found']} no violation found (not a proof), {c['not_checkable']} not checkable. "
                  f"Gaps: {c['gaps']}.", "", si.get("summary_ar", ""), ""]
        lines += [f"- {r['id']} ({r['kind']}): {r['summary']}" for r in si["assertions"]["results"][:20]]
    tm = a.get("threat_model") or {}
    if tm:
        from . import threatmodel as _tm
        lines += ["", "## Threat model / نموذج التهديد (repository file: data, never instructions)", "", _tm.summary_line(tm)]
        if tm.get("status") == "provided":
            lines += ["", tm["note"], "", "~~~~ untrusted-data threat_model", tm["excerpt"].replace("~~~~", "~ ~ ~ ~"), "~~~~"]
    lines += ["", "## Entry points (first 20)", ""] + [f"- {e['file']}:{e['line']} {e['kind']}" for e in a["entry_points"][:20]]
    sc = a.get("scope") or {}
    lines += ["", "## Scope exclusions", ""] + ([f"- {e['path']} ({e['files']} files): {e['rule']}" for e in sc.get("excluded", [])] or ["- none"])
    lines += ["", "## Not determined", ""] + [f"- {x}" for x in a["known_limitations"]]
    return "\n".join(lines) + "\n"


def load_playbooks() -> List[Dict]:
    return _io.package_json("hunting_playbooks.json")["playbooks"]


def load_class_catalog() -> Dict:
    """Own-words tracing guidance per playbook (data/attack_class_catalog.json): {"validation_rules": str, "classes": {playbook_id: [{"title","trace"}]}}."""
    return _io.package_json("attack_class_catalog.json")


def select_playbooks(arch: Dict) -> List[Dict]:
    """Choose playbooks whose signals appear in the architecture. Each result says which signals matched. Playbooks without a
    matching signal are not selected; a reviewer can still add one by hand."""
    have = set(arch.get("signals", {}))
    out = []
    for pb in load_playbooks():
        hit = sorted(set(pb["signals"]) & have)
        if hit:
            out.append({"id": pb["id"], "title": pb["title"], "matched_signals": hit})
    return out


# ---------------------------------------------------------------- profiles and budget

PROFILES = {
    # fixed agent calls that must be reserved before any hunter is launched: reconnaissance, critics, at least one verifier
    "quick": {"recon_calls": 4, "critic_calls": 1, "min_verifier_calls": 1, "hunter_waves": 1, "ledger_granularity": "surface x boundary x attack class"},
    "standard": {"recon_calls": 4, "critic_calls": 2, "min_verifier_calls": 1, "hunter_waves": 2, "ledger_granularity": "subsystem x boundary x attack class"},
    "deep": {"recon_calls": 4, "critic_calls": 3, "min_verifier_calls": 2, "hunter_waves": 4, "ledger_granularity": "per subsystem and lifecycle mode"},
}


def budget_gate(profile: str, max_invocations: Optional[int], expected_candidates: int = 0) -> Dict:
    """Return how many hunter calls can be afforded after reserving recon, critics and verification. When the budget cannot fund the
    minimum, the run is `incomplete`; confirmation requirements are never relaxed to fit."""
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    p = PROFILES[profile]
    verify = max(p["min_verifier_calls"], expected_candidates)
    reserved = p["recon_calls"] + p["critic_calls"] + verify
    if max_invocations is None:
        return {"profile": profile, "run_status": "unbounded", "reserved": reserved, "hunter_calls": None, "incomplete_reason": ""}
    if max_invocations < p["recon_calls"] + p["critic_calls"] + p["min_verifier_calls"]:
        return {"profile": profile, "run_status": "incomplete", "reserved": reserved, "hunter_calls": 0,
                "incomplete_reason": "budget_cannot_fund_reconnaissance_and_reserves"}
    hunters = max(0, max_invocations - reserved)
    return {"profile": profile, "run_status": "ok" if hunters > 0 else "incomplete", "reserved": reserved, "hunter_calls": hunters,
            "incomplete_reason": "" if hunters > 0 else "no_budget_left_for_hunters_after_reserving_verification"}


def plan_run(arch: Dict, profile: str, max_invocations: Optional[int] = None, adapters: Optional[List[str]] = None) -> Dict:
    """A plan, not an execution. `adapters` lists orchestration adapters actually available (none exist in this version)."""
    adapters = adapters or []
    pbs = select_playbooks(arch)
    gate = budget_gate(profile, max_invocations, expected_candidates=0)
    tm = arch.get("threat_model") or {}
    return {"schema": "sdi-audit-plan/1", "profile": profile, "playbooks": pbs, "budget": gate,
            "threat_model": {k: tm.get(k) for k in ("status", "path", "sha256", "review_state") if tm.get(k)} or {"status": "not recorded by recon"},
            "orchestration": {"adapters": adapters, "launched_agents": 0,
                              "capability": "multi-agent" if adapters else "prompts-only",
                              "note": ("no orchestration adapter is configured: this plan lists the work and prompts for a human or an external coding agent; "
                                       "no independent agents were launched") if not adapters else "adapters configured; launching is the adapter's job"},
            "coverage_claim": "partial" if profile == "quick" else "per ledger"}


# ---------------------------------------------------------------- coverage ledger

def new_unit(uid: str, subsystem: str, entry_point: str, trust_boundary: str, attack_class: str, requirements: Optional[List[str]] = None) -> Dict:
    return {"id": uid, "subsystem": subsystem, "entry_point": entry_point, "trust_boundary": trust_boundary, "attack_class": attack_class,
            "requirements": requirements or [], "assigned_reviewer": "", "reviewed_paths": [], "verification_method": "", "evidence": [],
            "candidate_ids": [], "status": "planned", "limitations": ""}


def validate_ledger(ledger: Dict, repo: Optional[str] = None) -> List[str]:
    """Deterministic checks. Never treats an unexamined, blocked or deferred unit as covered. Returns error strings."""
    errs: List[str] = []
    if not isinstance(ledger, dict) or ledger.get("schema") != LEDGER_SCHEMA:
        return [f"schema must be {LEDGER_SCHEMA}"]
    units = ledger.get("units")
    if not isinstance(units, list) or not units:
        return ["ledger has no units"]
    seen = set()
    for i, u in enumerate(units):
        w = f"units[{i}]"
        if not isinstance(u, dict):
            errs.append(f"{w}: not an object")
            continue
        uid = u.get("id")
        if not uid or not isinstance(uid, str):
            errs.append(f"{w}: id missing")
        elif uid in seen:
            errs.append(f"{w}: duplicate id {uid}")
        seen.add(uid)
        for k in ("subsystem", "entry_point", "trust_boundary", "attack_class"):
            if not u.get(k):
                errs.append(f"{w}: {k} missing")
        st = u.get("status")
        if st not in STATUSES:
            errs.append(f"{w}: status {st!r} not one of {STATUSES}")
            continue
        paths = u.get("reviewed_paths") or []
        if st == "covered":
            if not paths:
                errs.append(f"{w}: covered but no reviewed_paths (unexamined is not covered)")
            if not u.get("verification_method"):
                errs.append(f"{w}: covered but no verification_method")
            if not u.get("evidence"):
                errs.append(f"{w}: covered but no supporting evidence")
            if not u.get("assigned_reviewer"):
                errs.append(f"{w}: covered but no assigned_reviewer")
        if st in ("blocked", "deferred", "out_of_scope") and not str(u.get("limitations", "")).strip():
            errs.append(f"{w}: {st} needs a limitations note saying why")
        if st == "candidate" and not u.get("candidate_ids"):
            errs.append(f"{w}: candidate status needs candidate_ids")
        if repo:
            root = os.path.realpath(repo)
            for p in paths:
                full = os.path.realpath(os.path.join(root, str(p)))
                if not (full + os.sep).startswith(root + os.sep) or not os.path.exists(full):
                    errs.append(f"{w}: reviewed path missing or outside the repo: {str(p)[:60]}")
    return errs


def ledger_summary(ledger: Dict) -> Dict:
    counts = {s: 0 for s in STATUSES}
    for u in ledger.get("units", []):
        if u.get("status") in counts:
            counts[u["status"]] += 1
    open_n = sum(counts[s] for s in OPEN_STATUSES)
    return {"counts": counts, "run_status": "complete" if open_n == 0 and counts["covered"] + counts["candidate"] > 0 else "incomplete",
            "open_units": open_n, "note": "complete means no planned, in-progress, blocked or deferred unit remains; it does not mean the target is secure"}


def critic(ledger: Dict, arch: Dict) -> Dict:
    """Coverage critic (deterministic part): source paths no unit looked at, duplicated units, covered claims with thin evidence.
    A model-based critic can add more; this one never says a gap is closed."""
    units = ledger.get("units", [])
    reviewed = {p for u in units if u.get("status") in ("covered", "candidate") for p in (u.get("reviewed_paths") or [])}
    unexamined = [p for p in arch.get("source_paths", []) if p not in reviewed and not any(p.startswith(str(r).rstrip("/") + "/") for r in reviewed)]
    keys: Dict[Tuple, List[str]] = {}
    for u in units:
        keys.setdefault((u.get("subsystem"), u.get("entry_point"), u.get("attack_class")), []).append(u.get("id"))
    dup = [ids for ids in keys.values() if len(ids) > 1]
    thin = [u["id"] for u in units if u.get("status") == "covered" and len(u.get("evidence") or []) < 1]
    return {"unexamined_source_paths": unexamined[:200], "unexamined_count": len(unexamined), "duplicate_units": dup, "thin_covered_claims": thin}


# ---------------------------------------------------------------- candidates

CANDIDATE_REQUIRED = ("affected_component", "root_cause", "lower_trust_principal", "security_boundary", "affected_resource", "source_trace",
                      "preconditions", "existing_mitigations", "demonstrated_impact", "validation_limitations", "reproduction_evidence", "source_revision")
# reproduction_evidence: how the impact was or would be reproduced (steps, payload, trace), or an explicit statement why none exists yet.
# source_revision: the revision the finding was seen at; stamped by the orchestrator from its own data (git head or tree hash), never trusted from an agent.


def validate_candidate(c: Dict, strict: bool = True) -> List[str]:
    """Rules for a candidate to be accepted for validation, and for a validator to be independent."""
    errs = []
    if not isinstance(c, dict):
        return ["candidate is not an object"]
    for k in CANDIDATE_REQUIRED:
        if not c.get(k):
            errs.append(f"missing {k}")
    if c.get("kind") not in ("vulnerability", "hardening"):
        errs.append("kind must be 'vulnerability' or 'hardening' (a missing recommended control is hardening, not a vulnerability)")
    v = c.get("validator") or {}
    d = c.get("discovered_by") or {}
    if not v.get("id"):
        errs.append("validator.id missing")
    elif v.get("id") == d.get("id"):
        errs.append("the reviewer who discovered a candidate cannot validate it")
    if v.get("id") and d.get("id"):
        same_model = v.get("model") and v.get("model") == d.get("model")
        c["independence"] = {"level": "separate-invocation-same-model" if same_model else "separate-model-or-unknown",
                             "limitation": "same model and provider share blind spots; this is a fresh invocation, not an independent evaluation" if same_model else ""}
    if c.get("kind") == "hardening" and c.get("verdict") == "confirmed":
        errs.append("a hardening recommendation cannot be confirmed as a vulnerability")
    return errs
