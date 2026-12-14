"""Advanced review passes for the unit orchestrator (next-generation cycle). Deterministic, stdlib only.

Each function turns facts (recon output, earlier reviewer results) into PASS UNITS: work items with the files a reviewer needs, the question
for that pass, and the facts that triggered it. A pass unit is open work, never a finding. A reviewer answers it under the same contract as
any unit (unitreview.CONTRACT); only that answer, validated, can produce a candidate, and a candidate is never confirmed here.

  entry-inconsistency  routes that act on the same resource with different authentication (AST, Python routes only)
  lifecycle            create/modify/expire/revoke/delete/use/reuse operations per resource, with the protection each one has (names, AST for
                       Python, a lexical function-name pass for other languages; `basis` says which)
  cross-unit           units whose review contexts overlap but that cover different attack classes or trust boundaries, where at least
                       one produced a candidate
  chain                ordered pairs of candidates in which the first (an enabler: authz, disclosure, SSRF, CSRF, XSS) could supply a
                       precondition of the second (an impact class) in the same subsystem; speculative until every link has evidence
  variant              other call sites of the same sink as a candidate (variants.variant_leads); similar syntax is not proof
What it does NOT do: prove reachability, resolve framework routing, or see authorization that is not a decorator or a named call.
"""
import ast
import hashlib
import os
import re
from typing import Dict, List, Optional

from . import variants as V

PASSES = ("entry-inconsistency", "lifecycle", "cross-unit", "chain", "variant")
ALL_PASSES = PASSES + ("second-pass", "parser-misuse", "dependency-source")
QUESTIONS = {
    "unit": "Review this unit: can a lower-trust principal reach the listed entry point and cause the attack class at the listed sink or "
            "boundary, given the controls that exist? Report only what you can trace in the context files.",
    "entry-inconsistency": "These entry points act on the same resource but differ in authentication or authorization. For each less protected "
                           "one, decide from the code whether a lower-trust principal can reach it and whether the difference is a vulnerability "
                           "or intended (public read, separate check inside the function, framework-level protection).",
    "lifecycle": "For each resource, check every lifecycle step (create, modify, expire, revoke, delete, use, reuse): can an expired, revoked, "
                 "deleted or already used object still be used; is a later step protected as strongly as an earlier one; is a one-time "
                 "object invalidated after use? Report only steps you can trace.",
    "cross-unit": "These units were reviewed separately. Decide whether they interact (shared state, shared helpers, ordering, one unit's output "
                  "being another's input) so that a weakness or an assumption in one changes the security of another.",
    "chain": "Decide link by link whether the outcome of each linked weakness gives an attacker the precondition of the next. Every link needs code "
             "evidence in link_evidence (candidate_id = the link id); a link without evidence breaks the chain. A chain is never confirmed here.",
    "second-pass": "",
    "variant": "A candidate was reported at the origin location. Similar syntax is not proof: for each listed location decide from its own "
               "context whether attacker-controlled input reaches it without the control. Report a candidate only for locations where it does.",
}
ENABLER = {"CWE-287", "CWE-306", "CWE-862", "CWE-863", "CWE-639", "CWE-284", "CWE-285", "CWE-200", "CWE-209", "CWE-532", "CWE-918",
           "CWE-352", "CWE-79", "CWE-384", "CWE-613", "CWE-640"}
IMPACT = {"CWE-78", "CWE-77", "CWE-89", "CWE-94", "CWE-95", "CWE-22", "CWE-502", "CWE-611", "CWE-918", "CWE-434", "CWE-269", "CWE-639",
          "CWE-862", "CWE-863"}
VERBS = {"create": "create", "new": "create", "add": "create", "register": "create", "signup": "create", "issue": "create", "invite": "create",
         "generate": "create", "update": "modify", "edit": "modify", "modify": "modify", "change": "modify", "set": "modify", "reset": "modify",
         "rename": "modify", "patch": "modify", "delete": "delete", "remove": "delete", "destroy": "delete", "revoke": "revoke",
         "logout": "revoke", "disable": "revoke", "deactivate": "revoke", "ban": "revoke", "expire": "expire", "invalidate": "revoke",
         "use": "use", "redeem": "use", "consume": "use", "verify": "use", "confirm": "use", "accept": "use", "activate": "use",
         "login": "use", "get": "read", "read": "read", "view": "read", "show": "read", "list": "read", "download": "read"}
TOKENISH = re.compile(r"token|session|code|otp|invite|reset|key|link|ticket|nonce|voucher|coupon", re.I)
CAP = 40


def _pid(kind: str, *parts) -> str:
    return "PX-" + kind[:4].upper() + "-" + hashlib.sha256("\x1f".join(map(str, (kind,) + parts)).encode("utf-8", "surrogateescape")).hexdigest()[:10]


def _unit(kind: str, key, files: List[str], subsystem: str, attack: str, ctx: Dict, tb: str = "TB-network") -> Dict:
    return {"id": _pid(kind, key), "pass": kind, "subsystem": subsystem, "entry_point": str(key)[:200], "trust_boundary": tb,
            "attack_class": attack, "files": sorted(set(files)), "pass_context": ctx, "status": "planned"}   # never truncated: a unit too big
                                                                                                    # for its context becomes context_incomplete


def _route_path(decorators: List[str]) -> str:
    for d in decorators or []:
        m = re.search(r"""\(\s*['"]([^'"]+)['"]""", d)
        if m:
            return m.group(1)
    return ""


def _resource(path: str, fn: str) -> str:
    segs = [s for s in path.split("/") if s and not s.startswith("<") and not s.startswith("{") and not s.startswith(":")]
    if segs:
        return segs[0].lower().rstrip("s")
    parts = re.split(r"_|(?<=[a-z])(?=[A-Z])", fn)
    rest = [p.lower() for p in parts if p and p.lower() not in VERBS]
    return (rest[0].rstrip("s") if rest else fn.lower())


def entry_inconsistency(arch: Dict) -> List[Dict]:
    groups: Dict[tuple, List[Dict]] = {}
    for e in arch.get("entry_points_ast") or []:
        if e.get("kind") != "http-route":
            continue
        # codex-ver1 M-22: the literal route path kept by arch (`route_path`) groups peers even when handler names differ
        res = _resource(e.get("route_path") or _route_path(e.get("decorators") or []), e.get("function") or "")
        groups.setdefault((e["file"].split("/")[0] if "/" in e["file"] else "(root)", res), []).append(e)
    out = []
    for (sub, res), es in sorted(groups.items()):
        prot = [e for e in es if e.get("authenticated_by")]
        unprot = [e for e in es if not e.get("authenticated_by")]
        if prot and unprot:
            ctx = {"resource": res, "basis": "ast decorators (Python routes only)",
                   "protected": [{"at": f"{e['file']}:{e['line']}", "function": e.get("function"), "by": e.get("authenticated_by")} for e in prot][:10],
                   "unprotected": [{"at": f"{e['file']}:{e['line']}", "function": e.get("function"), "decorators": (e.get("decorators") or [])[:4]} for e in unprot][:10]}
            out.append(_unit("entry-inconsistency", f"{sub}:{res}", [e["file"] for e in es], sub, "authentication-authorization", ctx))
    return out[:CAP]


_FN_LEX = re.compile(r"^[ \t]*(?:(?:export|async|public|private|protected|internal|static|final|override|suspend|open|abstract|pub(?:\([a-z]+\))?|unsafe|extern|const)[ \t]+)*"
                     r"(?!(?:return|new|await|throw|else|case|yield|if|while|for)\b)"
                     r"(?:def|function|func|fn|fun|void|[A-Za-z_][\w.]{0,80}(?:<[^()\n]{0,160}>)?(?:\[\])*\??)[ \t]+([A-Za-z_]\w{0,80})[ \t]*[(<]", re.M)   # line-bounded, no nested unbounded runs (DP-06)


def _ops_python(text: str) -> List[tuple]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    return [(n.name, n.lineno) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _verb_noun(name: str) -> Optional[tuple]:
    parts = [p.lower() for p in re.split(r"_|(?<=[a-z0-9])(?=[A-Z])", name) if p]
    for i, p in enumerate(parts):
        if p in VERBS:
            noun = "_".join(parts[i + 1:]) or "_".join(parts[:i])        # codex-ver1 L-01: reset_token stays reset_token, not token
            if noun:
                return VERBS[p], noun.rstrip("s")
    return None


def lifecycle(repo: str, arch: Dict) -> List[Dict]:
    auth = {(e["file"], e.get("function")): bool(e.get("authenticated_by")) for e in arch.get("entry_points_ast") or []}
    routes = {(e["file"], e.get("function")) for e in arch.get("entry_points_ast") or [] if e.get("kind") == "http-route"}
    res: Dict[str, List[Dict]] = {}
    for rel in (arch.get("source_paths") or [])[:3000]:
        if any(s in rel.split("/") for s in ("tests", "test", "vendor", "node_modules")):
            continue
        try:
            with open(os.path.join(repo, rel), encoding="utf-8", errors="replace") as fh:
                text = fh.read(400_000)
        except OSError:
            continue
        if rel.endswith(".py"):
            fns, basis = _ops_python(text), "ast function names"
        else:
            fns, basis = [(m.group(1), i) for i, ln in enumerate(text.splitlines(), 1) if len(ln) <= 2000 for m in [_FN_LEX.match(ln)] if m], "lexical function names"
        for name, line in fns:
            vn = _verb_noun(name)
            if vn:
                res.setdefault(vn[1], []).append({"op": vn[0], "function": name, "at": f"{rel}:{line}", "file": rel, "basis": basis,
                                                  "route": (rel, name) in routes, "authenticated": auth.get((rel, name))})
    out = []
    for noun, ops in sorted(res.items()):
        kinds = {o["op"] for o in ops}
        flags = []
        if TOKENISH.search(noun) and "use" in kinds and not kinds & {"revoke", "delete", "expire"}:
            flags.append("one-time or expiring object is used but no revoke/delete/expire operation was found")
        if TOKENISH.search(noun) and "create" in kinds and "expire" not in kinds:
            flags.append("token-like object is created; no expiry operation was found by name (expiry may be a field check)")
        routed = [o for o in ops if o["route"]]
        if any(o["authenticated"] for o in routed) and any(o["authenticated"] is False and o["op"] in ("modify", "delete", "revoke", "use") for o in routed):
            flags.append("a state-changing step is less protected than another step of the same resource")
        if len(kinds) >= 2 and flags:
            ctx = {"resource": noun, "operations": [{k: o[k] for k in ("op", "function", "at", "basis", "route", "authenticated")} for o in ops][:20],
                   "flags": flags, "basis": "function names; a flag is a question for the reviewer, not a finding"}
            sub = ops[0]["file"].split("/")[0] if "/" in ops[0]["file"] else "(root)"
            out.append(_unit("lifecycle", noun, [o["file"] for o in ops], sub, "lifecycle", ctx))
    return out[:CAP]


def cross_unit(units: List[Dict], packets: Optional[Dict] = None, critic_found=()) -> List[Dict]:
    """One unit per connected cluster of reviewed units that interact, when the cluster spans at least two (attack class, trust boundary)
    kinds and one member produced a candidate or a critic found a missed weakness in it (codex-ver1 M-21). Two units interact when their own
    files overlap, or when each one's own files are in the other's review context (mutual: a shared helper that is merely in every context
    does not join the whole program). Clusters are connected components (deterministic); every member is listed, never a first 20."""
    reviewed = [u for u in units if u.get("state") in ("reviewed_candidate", "reviewed_no_candidate", "disputed") and u.get("files")
                and u.get("pass", "unit") == "unit"]
    found = set(critic_found)
    own = {u["id"]: set(u["files"]) for u in reviewed}
    ctx = {u["id"]: set(((packets or {}).get(u["id"]) or {}).get("context_files") or u.get("context_files") or u["files"]) | own[u["id"]]
           for u in reviewed}
    parent = {u["id"]: u["id"] for u in reviewed}

    def root(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    ids = sorted(own)
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            if own[a] & own[b] or (own[a] & ctx[b] and own[b] & ctx[a]):
                ra, rb = root(a), root(b)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)
    comps: Dict[str, List[Dict]] = {}
    for u in sorted(reviewed, key=lambda x: x["id"]):
        comps.setdefault(root(u["id"]), []).append(u)
    out = []
    for _, members in sorted(comps.items()):
        kinds = {(m.get("attack_class"), m.get("trust_boundary")) for m in members}
        if len(members) < 2 or len(kinds) < 2 or not any(m.get("state") == "reviewed_candidate" or m["id"] in found for m in members):
            continue
        files = sorted(set().union(*(own[m["id"]] for m in members)))
        cctx = {"units": [{k: m.get(k) for k in ("id", "entry_point", "attack_class", "trust_boundary", "state", "candidate_ids")} for m in members],
                "members": len(members), "shared_files": files, "critic_found": sorted(found & {m["id"] for m in members})}
        out.append(_unit("cross-unit", "|".join(m["id"] for m in members), files, members[0].get("subsystem", "(root)"), "cross-unit-interaction", cctx))
    if len(out) > CAP:
        for u in out[:CAP]:
            u["pass_context"]["cut_by_cap"] = len(out) - CAP          # the cap is recorded, never silent
    return out[:CAP]


CHAIN_CAP = 12


def chains(groups: List[Dict]) -> List[Dict]:
    """Ordered pairs of DISTINCT weaknesses (correlated groups, so several reports of one weakness never pair with themselves). A pair whose
    two CWEs are both enabler-and-impact (for example CWE-862 and CWE-918) is proposed once, not in both directions. Capped; the number cut
    is recorded on every unit so the cap is never silent."""
    live = [g for g in groups if g.get("verdict") != "rejected"]
    pairs = []
    for a in live:
        for b in live:
            if a is b or a.get("cwe") not in ENABLER or b.get("cwe") not in IMPACT or a.get("cwe") == b.get("cwe"):
                continue
            if a["cwe"] in IMPACT and b["cwe"] in ENABLER and (a["file"], a["line"], a["cwe"]) > (b["file"], b["line"], b["cwe"]):
                continue
            sa, sb = (str(x.get("file", "")).split("/")[0] for x in (a, b))
            if sa == sb:
                pairs.append((a, b, sa))
    out = []
    for a, b, sub in pairs[:CHAIN_CAP]:
        ctx = {"links": [{"id": x["group_id"], "member_ids": [m["id"] for m in x.get("members", [])][:6], **{k: x.get(k) for k in ("file", "line", "cwe", "title")}} for x in (a, b)],
               "status": "speculative", "rule": "every link needs evidence; similar subsystem is only why the pair was proposed",
               "proposed_pairs": len(pairs), "cut_by_cap": max(0, len(pairs) - CHAIN_CAP)}
        out.append(_unit("chain", f"{a['group_id']}>{b['group_id']}", [a["file"], b["file"]], sub or "(root)", "vulnerability-chain", ctx))
    return out


def variant(repo: str, groups: List[Dict]) -> List[Dict]:
    """One unit per correlated weakness group (never per duplicate report): other call sites of the same sink."""
    out = []
    for c in groups:
        if c.get("verdict") == "rejected" or not isinstance(c.get("line"), int):
            continue
        r = V.variant_leads(repo, c["file"], c["line"], limit=8)
        if not r.get("leads"):
            continue
        gid = c.get("group_id") or c.get("id")
        ctx = {"origin": {"id": gid, **{k: c.get(k) for k in ("file", "line", "cwe", "title")}}, "locations": r["leads"], "lead_status": r.get("status"),
               "rule": "a location is a candidate only if its own context lets attacker input reach it without the control"}
        out.append(_unit("variant", gid, [c["file"]] + [l["file"] for l in r["leads"]], str(c["file"]).split("/")[0], "variant", ctx))
    if len(out) > CAP:                                   # codex-ver1 M-03: the cap the estimator assumes; the cut is recorded, never silent
        for u in out[:CAP]:
            u["pass_context"]["cut_by_cap"] = len(out) - CAP
    return out[:CAP]


SECOND_QUESTION = ("Second, deeper review of a unit the first pass left uncertain. The reasons it was ranked are in pass_context. Re-trace the "
                   "flow end to end, resolve the conflict or uncertainty named there, and report only what you can trace.")


def rank_second(state: Dict, limit: int) -> List[Dict]:
    """Deterministic ranking of reviewed units for a second pass (verification cycle, matrix row 27). Score from the state only:
    disputed or contradicted clean claim 5, critic-disputed candidate 4, conflicting reports across reviewers 3, high-risk entry (network
    route without authentication that reaches a sink) 3, trust boundary not determined 2, sensitive state transition (business-logic or
    lifecycle) 2, cross-unit relation 2, capped context 2, candidate without independent agreement 1. Ties by unit id. A unit already
    second-passed is never ranked again; open units (failed, timed out, not run) are retries, not second-pass work."""
    if not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    done = {u.get("pass_context", {}).get("first_unit") for u in state["units"] if u.get("pass") == "second-pass"}
    surface = {(e.get("file"), e.get("function")): e for e in state["inventory"].get("attack_surface", [])}
    crossed = {x.get("id") for u in state["units"] if u.get("pass") == "cross-unit" for x in (u.get("pass_context") or {}).get("units", [])}
    scored = []
    for u in state["units"]:
        if u.get("pass") == "second-pass" or u["id"] in done or u["state"] not in ("reviewed_no_candidate", "reviewed_candidate", "disputed"):
            continue
        r, c = state["results"].get(u["id"]) or {}, state["criticism"].get(u["id"]) or {}
        why = []
        if u["state"] == "disputed":
            why.append((5, "the critic disputed the clean claim or found a missed weakness"))
        if c.get("disputed"):
            why.append((4, "the critic disputed a candidate"))
        if c.get("verdict") == "disagree" and u["state"] == "reviewed_candidate":
            why.append((3, "reviewer and critic disagree"))
        f, _, fn = str(u.get("entry_point", "")).partition(":")
        e = surface.get((f, fn))
        if e and e.get("kind") == "http-route" and not e.get("authenticated_by") and e.get("reaches_sinks"):
            why.append((3, "unauthenticated network entry point reaching a sink"))
        if str(u.get("trust_boundary", "")).endswith("unknown"):
            why.append((2, "trust boundary not determined"))
        if u["id"].startswith("BLU-") or u.get("pass") == "lifecycle":
            why.append((2, "sensitive state transition"))
        if u["id"] in crossed:
            why.append((2, "related to another unit (cross-unit)"))
        if u.get("context_note"):
            why.append((2, "review context was capped"))
        if r.get("candidates") and not (c.get("verdict") == "agree" and c.get("independent_of_reviewer") is True):   # codex-ver1 M-05/L-03
            why.append((1, "candidate without independent agreement"))
        if why:
            scored.append((-sum(w for w, _ in why), u["id"], u, why))
    out = []
    for score, uid, u, why in sorted(scored)[:limit]:
        ctx = {"first_unit": uid, "first_state": u["state"], "score": -score, "reasons": [w for _, w in why],
               "first_candidates": [{k: c.get(k) for k in ("id", "file", "line", "cwe", "title")} for c in (state["results"].get(uid) or {}).get("candidates", [])][:10]}
        out.append(_unit("second-pass", uid, u.get("files") or [], u.get("subsystem", "(root)"), u.get("attack_class", "second-pass"), ctx,
                         u.get("trust_boundary", "TB-network")))
    return out
QUESTIONS["second-pass"] = SECOND_QUESTION
QUESTIONS["parser-misuse"] = ("These locations parse data with libraries whose defaults or options can be unsafe (object deserialisation, YAML tags, XML "
                              "entities/DTDs, archive extraction). For each, decide from the code whether the input can come from a lower-trust "
                              "principal and whether the parser is configured safely. A safe loader or a constant input is not a finding.")

# (language suffixes, id, regex, what makes it risky). Lexical, line-bounded; a hit is a question, never a finding.
PARSERS = [
    ((".py",), "pickle", r"\b(?:pickle|cPickle|dill|shelve|jsonpickle)\.(?:loads?|Unpickler|open|decode)\s*\(", "arbitrary object deserialisation"),
    ((".py",), "yaml-load", r"\byaml\.(?:load|load_all|unsafe_load|full_load)\s*\((?![^)\n]{0,200}SafeLoader)", "YAML loader without SafeLoader"),
    ((".py",), "xml-entities", r"\b(?:etree\.XMLParser\s*\([^)\n]{0,200}resolve_entities\s*=\s*True|xml\.dom\.minidom\.parse|xml\.sax\.make_parser|"
                               r"lxml\.etree\.(?:parse|fromstring)\s*\()", "XML parsing that may resolve entities or DTDs"),
    ((".py",), "archive-extract", r"\b(?:tarfile\.open|zipfile\.ZipFile)\s*\([^\n]{0,200}|\.extractall\s*\(", "archive extraction (path traversal, links)"),
    ((".py",), "marshal", r"\bmarshal\.loads?\s*\(", "marshal loads code objects"),
    ((".java", ".kt"), "java-deser", r"\bnew\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(|\.readObject\s*\(", "Java object deserialisation"),
    ((".java", ".kt"), "java-xml", r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(", "XML factory: check XXE features"),
    ((".js", ".ts", ".mjs", ".cjs"), "node-deser", r"\b(?:node-serialize|serialize-javascript|funcster)\b|\bunserialize\s*\(", "JavaScript object deserialisation"),
    ((".js", ".ts", ".mjs", ".cjs"), "js-yaml", r"\byaml\.load\s*\(|\bjsyaml\.load\s*\(", "js-yaml load (check schema)"),
    ((".rb",), "ruby-deser", r"\b(?:Marshal\.load|YAML\.load|Psych\.load)\b(?!_file)|\bYAML\.unsafe_load\b", "Ruby object deserialisation"),
    ((".php",), "php-unserialize", r"\bunserialize\s*\(", "PHP unserialize"),
    ((".cs",), "dotnet-deser", r"\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter)\b|TypeNameHandling\.(?:All|Auto|Objects)", ".NET type-name deserialisation"),
]
_PARSERS = [(ext, pid, re.compile(rx), why) for ext, pid, rx, why in PARSERS]


def parser_misuse(repo: str, arch: Dict) -> List[Dict]:
    by: Dict[str, List[Dict]] = {}
    for rel in (arch.get("source_paths") or [])[:3000]:
        if any(s in rel.split("/") for s in ("tests", "test", "vendor", "node_modules")):
            continue
        try:
            with open(os.path.join(repo, rel), encoding="utf-8", errors="replace") as fh:
                lines = fh.read(400_000).splitlines()
        except OSError:
            continue
        for i, ln in enumerate(lines, 1):
            if len(ln) > 2000:
                continue
            for ext, pid, rx, why in _PARSERS:
                if rel.endswith(ext) and rx.search(ln):
                    by.setdefault(rel, []).append({"at": f"{rel}:{i}", "parser": pid, "why": why})
    out = []
    for rel, hits in sorted(by.items()):
        ctx = {"locations": hits[:20], "basis": "lexical parser-call patterns; a hit is a question, not a finding"}
        out.append(_unit("parser-misuse", rel, [rel], rel.split("/")[0] if "/" in rel else "(root)", "unsafe-deserialization", ctx))
    return out[:CAP]
