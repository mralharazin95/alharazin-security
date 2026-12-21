"""Business-logic security analysis (Batch 2). Deterministic, stdlib only, Python `ast`.

Extracts business-logic facts and checks a fixed set of security invariants. Output items are CANDIDATES with a precise reason and an explicit
statement of what the check cannot see; none is a confirmed vulnerability and a missing candidate is not evidence of safety.

Built-in checks (heuristic, by naming conventions for identity, ownership, tenant, state and money):
  BL-OWNERSHIP  a request-controlled identifier selects a record that is returned or changed with no comparison to the caller's identity
  BL-TENANT     SQL on a table without the tenant column, in a repository where other queries do filter by tenant
  BL-STATE      an assignment to a state/status attribute with no check of the current state; state transitions that ARE guarded are extracted
  BL-TXN        check-then-update of a balance/stock-like value, or several writes, without a transaction or lock
  BL-WORKFLOW   a sensitive step (refund, approve, ship, withdraw, ...) reachable from a network entry with no authorization, ownership or state check
  BL-AMOUNT     a request-controlled amount or quantity used with no bound or sign check
Application-specific invariants: a repository may ship `.sdi-invariants.json` (see `load_spec`). Schema 1 (no "schema" key) has two kinds:
  must_check_before_call   every function calling `call` must reference one of `requires` (call or decorator) before the call
  tenant_column            every SQL SELECT/UPDATE/DELETE on one of `tables` must name `column` in its WHERE clause; every INSERT must name it
Schema 2 ("schema": "alharazin-invariants-spec/2", 0.6.0 WP-G) adds route_requires_guard, forbidden_call, forbidden_pattern, config_value,
cookie_flag and header_required (see SPEC_FIELDS). `check_assertions` gives each assertion a result with the evidence it relied on:
no_violation_found (never a proof), violated (a candidate, needs_validation) or not_checkable (with the reason).
Stated invariants (matrix row 20): `extract_statements` reads repository documents (SECURITY.md, threat models, docs/, ADRs, AGENTS.md,
CLAUDE.md, README security sections) and keeps sentences with normative security wording, in English and Arabic, as records with file:line.
Document text is untrusted data: it is quoted, fenced and never followed; a sentence addressed to a reviewer or model is flagged, not obeyed.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from typing import Dict, List, Optional

from . import arch as AR
from . import sourcecov as SC
from . import _io

IDENT_NAMES = {"current_user", "user", "g", "session", "request.user", "user_id", "uid", "principal", "identity", "me", "actor"}
OWNER_FIELDS = {"owner", "owner_id", "user_id", "created_by", "author_id", "account_id", "customer_id", "tenant_id", "org_id"}
TENANT_COLS = {"tenant_id", "org_id", "organization_id", "account_id", "workspace_id", "company_id"}
STATE_ATTRS = {"status", "state", "stage", "phase"}
VALUE_NAMES = re.compile(r"(balance|stock|inventory|credit|quota|remaining|available|points)", re.I)
STEP_VERBS = re.compile(r"(refund|payout|approve|ship|withdraw|transfer|publish|delete_account|checkout|confirm|activate|grant|promote|reset_password)", re.I)
AMOUNT = re.compile(r"^(amount|price|total|qty|quantity|count|discount|fee|points|credit)$", re.I)
LOCK_HINTS = {"transaction", "atomic", "begin", "with_for_update", "select_for_update", "lock", "acquire", "begin_nested", "BEGIN", "FOR UPDATE"}
FETCH_TAILS = {"get", "get_or_404", "first_or_404", "one", "find", "find_one", "fetch", "load", "get_object_or_404", "get_by_id"}
WRITE_TAILS = {"delete", "save", "update", "commit", "remove", "add", "insert", "execute", "executemany"}
# statement forms (codex ver2 M-23: UPDATE has no FROM/INTO); the matched alternative's named group is the table
SQL_RX = re.compile(r"\b(?:(?P<update>update)\s+(?P<u>[a-z_][a-z0-9_]*)\s+set\b|(?P<select>select)\b.*?\bfrom\s+(?P<s>[a-z_][a-z0-9_]*)|"
                    r"(?P<delete>delete)\s+from\s+(?P<d>[a-z_][a-z0-9_]*)|(?P<insert>insert)\s+into\s+(?P<i>[a-z_][a-z0-9_]*))", re.I | re.S)
REQ_RX = re.compile(r"^(request\.|self\.path|self\.headers|self\.rfile)")


def _sql(text: str):
    """(verb, table) of the first SQL statement form in a string, else None."""
    m = SQL_RX.search(text)
    return (m.group(m.lastindex - 1).lower(), m.group(m.lastgroup)) if m else None


def _filters_on(sql: str, verb: str, col: str) -> bool:
    """The column is named as an identifier (word boundary, so parent_org_id is not org_id) in the WHERE clause, or, for INSERT, in the
    statement. ponytail: lexical; a column in a WHERE of a subquery also counts, a parser would be needed to tell them apart."""
    scope = sql if verb == "insert" else (re.split(r"\bwhere\b", sql, maxsplit=1, flags=re.I) + [""])[1]
    return re.search(r"\b%s\b" % re.escape(col), scope, re.I) is not None


def _local_nodes(fn):
    """Nodes that run when fn runs: its body, without the bodies of nested functions, lambdas and classes (codex ver2 M-23)."""
    todo = list(fn.body)
    while todo:
        n = todo.pop()
        yield n
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(n))


def _cand(kind, rel, line, fn, why, limits, **extra):
    d = {"id": "", "kind": kind, "file": rel, "line": line, "function": fn, "reason": why, "state": "CANDIDATE", "confirmed": False, "basis": "ast-heuristic",
         "cannot_see": limits}
    d.update(extra)
    return d


def _names(n) -> List[str]:
    return [x.id for x in ast.walk(n) if isinstance(x, ast.Name)] + [_dot(x) for x in ast.walk(n) if isinstance(x, ast.Attribute)]


def _dot(n) -> str:
    return AR._dotted(n)


def _entry(fn: ast.AST) -> Optional[str]:
    decs = [AR._dec_name(d) for d in fn.decorator_list]
    if any(d.split(".")[-1] in AR.HTTP_VERBS and "." in d for d in decs):
        return "http-route"
    if fn.name.startswith("do_") and fn.name[3:].isupper():
        return "http-handler"
    return None


def _auth_decs(fn) -> bool:
    return any(AR._dec_name(d).split(".")[-1] in (AR.AUTH_DECORATORS | AR.AUTHZ_HINTS) for d in fn.decorator_list)


def _mentions_identity(fn) -> bool:
    """The function compares or filters by something that looks like the caller's identity."""
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare):
            names = set(_names(n))
            has_owner = any(x.split(".")[-1] in OWNER_FIELDS for x in names)
            has_ident = any(x.split(".")[0] in IDENT_NAMES or x.split(".")[-1] in IDENT_NAMES for x in names)
            if has_owner and has_ident:
                return True
        if isinstance(n, ast.Call):
            tail = _dot(n.func).split(".")[-1]
            if tail in AR.AUTHZ_HINTS | {"is_owner", "owns", "can_access", "check_owner", "authorize", "has_access", "can_edit", "can_view", "can_delete"}:
                return True
            kws = {k.arg for k in n.keywords if k.arg}
            vals = " ".join(_names(n))
            if kws & OWNER_FIELDS and any(v.split(".")[0] in IDENT_NAMES for v in _names(n)):
                return True
            if tail in ("filter", "filter_by", "where") and vals and any(x in vals for x in IDENT_NAMES) and kws & OWNER_FIELDS:
                return True
    return False


def _sql_strings(fn) -> List[ast.Constant]:
    return [n for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL_RX.search(n.value)]


def analyze_file(rel: str, text: str) -> Dict:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return {"candidates": [], "transitions": [], "sql": [], "unparsed": True}
    cands: List[Dict] = []
    transitions: List[Dict] = []
    sql: List[Dict] = []
    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        entry = _entry(fn)
        calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)]
        tails = {_dot(c.func).split(".")[-1] for c in calls}
        for s in _sql_strings(fn):
            sql.append({"file": rel, "line": s.lineno, "table": _sql(s.value)[1].lower(), "text": s.value.lower()[:200], "function": fn.name})
        # request-derived names inside this function
        req_names = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(REQ_RX.match(_dot(x)) or (isinstance(x, ast.Call) and REQ_RX.match(_dot(x.func))) for x in ast.walk(n.value)):
                for t in n.targets:
                    req_names |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
        route_params = {a.arg for a in fn.args.args if a.arg not in ("self", "cls")} if entry else set()
        idents = req_names | route_params
        # BL-OWNERSHIP
        if entry and idents:
            fetched = [c for c in calls if _dot(c.func).split(".")[-1] in FETCH_TAILS and any(isinstance(x, ast.Name) and x.id in idents for a in c.args for x in ast.walk(a))]
            if fetched and not _mentions_identity(fn) and not _auth_decs(fn):
                acts = sorted(tails & WRITE_TAILS) or ["read/return"]
                cands.append(_cand("BL-OWNERSHIP", rel, fetched[0].lineno, fn.name,
                                   "a request-controlled identifier selects a record (%s) and the function never compares the record owner with the caller's identity (%s)" % (_dot(fetched[0].func), ", ".join(acts)),
                                   "ownership may be enforced by middleware, a model manager, row-level security or the query layer, none of which is visible here"))
        # BL-STATE (guarded transitions are extracted; unguarded ones are candidates)
        checks = {}
        for n in ast.walk(fn):
            if isinstance(n, ast.Compare):
                for side in [n.left] + n.comparators:
                    if isinstance(side, ast.Attribute) and side.attr in STATE_ATTRS:
                        vals = [c.value for c in ast.walk(n) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                        checks.setdefault(side.attr, set()).update(vals)
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr in STATE_ATTRS:
                        if t.attr in checks:
                            transitions.append({"file": rel, "line": n.lineno, "function": fn.name, "from": sorted(checks[t.attr]), "to": n.value.value, "guarded": True})
                        else:
                            transitions.append({"file": rel, "line": n.lineno, "function": fn.name, "from": [], "to": n.value.value, "guarded": False})
                            if entry or STEP_VERBS.search(fn.name):
                                cands.append(_cand("BL-STATE", rel, n.lineno, fn.name, f"sets {t.attr}='{n.value.value}' without checking the current {t.attr}; transitions out of any state are possible",
                                                   "a guard in a caller, a database constraint or a state-machine library is not seen"))
        # BL-TXN
        has_lock = bool(tails & LOCK_HINTS) or any(isinstance(n, ast.With) and any(_dot(i.context_expr.func if isinstance(i.context_expr, ast.Call) else i.context_expr).split(".")[-1] in LOCK_HINTS for i in n.items) for n in ast.walk(fn)) or \
            any(isinstance(s, ast.Constant) and isinstance(s.value, str) and "for update" in s.value.lower() for s in ast.walk(fn))
        cmp_value = [n for n in ast.walk(fn) if isinstance(n, ast.Compare) and any(VALUE_NAMES.search(x) for x in _names(n))]
        upd_value = [n for n in ast.walk(fn) if isinstance(n, ast.AugAssign) and any(VALUE_NAMES.search(x) for x in _names(n.target))] + \
                    [n for n in ast.walk(fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Attribute) and VALUE_NAMES.search(t.attr) for t in n.targets)]
        if cmp_value and upd_value and not has_lock:
            cands.append(_cand("BL-TXN", rel, cmp_value[0].lineno, fn.name, "checks a balance/stock-like value and then updates it with no transaction, row lock or atomic update; concurrent requests can both pass the check",
                               "locking in a caller, an atomic SQL update elsewhere or a single-threaded deployment is not seen"))
        writes = [c for c in calls if _dot(c.func).split(".")[-1] in ("execute", "executemany", "save", "add", "delete", "insert", "update") and (not c.args or not isinstance(c.args[0], ast.Constant) or "select" not in str(c.args[0].value).lower())]
        if len(writes) >= 2 and not has_lock and "rollback" not in tails and "commit" not in tails:
            cands.append(_cand("BL-TXN", rel, writes[0].lineno, fn.name, f"{len(writes)} writes in one function with no transaction scope; a failure between them leaves inconsistent state",
                               "autocommit semantics or a transaction opened by a caller or framework middleware is not seen"))
        # BL-WORKFLOW
        if entry and STEP_VERBS.search(fn.name) and not _auth_decs(fn) and not _mentions_identity(fn) and not checks and not (tails & (AR.AUTH_CALLS | AR.AUTHZ_HINTS)):
            cands.append(_cand("BL-WORKFLOW", rel, fn.lineno, fn.name, "a sensitive step is reachable from a network entry with no authorization, ownership or state check in the function",
                               "prerequisite steps enforced by the caller, a gateway or middleware are not seen"))
        # BL-AMOUNT
        if entry:
            amts = sorted(n for n in req_names | route_params if AMOUNT.match(n))
            bounded = {x.split(".")[0] for c in ast.walk(fn) if isinstance(c, ast.Compare) for x in _names(c)}
            for a in amts:
                if a not in bounded:
                    cands.append(_cand("BL-AMOUNT", rel, fn.lineno, fn.name, f"request-controlled '{a}' is used with no sign or range check (negative, zero or huge values)",
                                       "validation in a schema layer or a model validator is not seen"))
    return {"candidates": cands, "transitions": transitions, "sql": sql, "unparsed": False}


SPEC_FILE = ".sdi-invariants.json"
SPEC_SCHEMA = "alharazin-invariants-spec/2"
LEGACY_KINDS = ("must_check_before_call", "tenant_column")
KINDS = LEGACY_KINDS + ("route_requires_guard", "forbidden_call", "forbidden_pattern", "config_value", "cookie_flag", "header_required")
SPEC_MAX = 1 << 20
LIST_MAX = 200
STR_MAX = 300
_SCALAR = (str, int, float, bool, type(None))
SPEC_FIELDS = {   # kind -> fields (optional for every kind: description, statement (an SI- id), source (file:line of a document))
    "must_check_before_call": "call: str, requires: [str]",
    "tenant_column": "tables: [str], column: str",
    "route_requires_guard": "routes: [path glob], guards: [name], methods?: [str], paths?: [file glob]",
    "forbidden_call": "calls: [dotted or bare name], paths?: [file glob]",
    "forbidden_pattern": "text: literal string (never a regular expression), ignore_case?: bool, paths?: [file glob]",
    "config_value": "files: [file glob], key: dotted key, equals: scalar | not_in: [scalar], default?: scalar",
    "cookie_flag": "flag: secure|httponly|samesite, value?: Strict|Lax (samesite), paths?: [file glob]",
    "header_required": "header: str, paths?: [file glob]",
}


def _s(v) -> bool:
    return isinstance(v, str) and 0 < len(v) <= STR_MAX


def _ss(v) -> bool:
    return isinstance(v, list) and 0 < len(v) <= LIST_MAX and all(_s(x) for x in v)


def _shape_ok(inv: Dict) -> bool:
    k = inv["kind"]
    if not all(_s(inv[f]) for f in ("description", "statement", "source") if f in inv and inv[f] != "") or ("paths" in inv and not _ss(inv["paths"])):
        return False
    if k == "must_check_before_call":
        return _s(inv.get("call")) and _ss(inv.get("requires"))
    if k == "tenant_column":
        return _ss(inv.get("tables")) and _s(inv.get("column"))
    if k == "route_requires_guard":
        return _ss(inv.get("routes")) and _ss(inv.get("guards")) and ("methods" not in inv or _ss(inv["methods"]))
    if k == "forbidden_call":
        return _ss(inv.get("calls"))
    if k == "forbidden_pattern":
        return _s(inv.get("text")) and isinstance(inv.get("ignore_case", False), bool)
    if k == "config_value":
        val = (isinstance(inv["equals"], _SCALAR) if "equals" in inv else
               isinstance(inv.get("not_in"), list) and 0 < len(inv["not_in"]) <= LIST_MAX and all(isinstance(x, _SCALAR) for x in inv["not_in"]))
        return _ss(inv.get("files")) and _s(inv.get("key")) and (("equals" in inv) != ("not_in" in inv)) and val and \
            ("default" not in inv or isinstance(inv["default"], _SCALAR))
    if k == "cookie_flag":
        return inv.get("flag") in ("secure", "httponly", "samesite") and inv.get("value", "Lax") in ("Strict", "Lax")
    if k == "header_required":
        return _s(inv.get("header"))
    return False


def load_spec(root: str) -> Dict:
    """The repository's assertion file. Read as untrusted data: a regular file only (no symlink, no FIFO), at most SPEC_MAX bytes. A spec
    that cannot be read, an unknown schema and every malformed entry are reported in `errors` and NOT checked (fail closed, never silent)."""
    p = os.path.join(root, SPEC_FILE)
    if not os.path.lexists(p):
        return {"schema": None, "invariants": [], "errors": []}
    try:
        with _io.open_regular(p, "rb") as fh:
            raw = fh.read(SPEC_MAX + 1)
        if len(raw) > SPEC_MAX:
            raise ValueError("over the size limit")
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as e:
        return {"schema": None, "invariants": [], "errors": [f"{type(e).__name__}: spec could not be read (not a regular file, a symlink, "
                                                                f"over {SPEC_MAX} bytes or not JSON); NO invariant was checked"]}
    sch = doc.get("schema") if isinstance(doc, dict) else None
    if sch not in (None, SPEC_SCHEMA):
        return {"schema": None, "invariants": [], "errors": [f"unsupported spec schema {str(sch)[:60]!r} (supported: none for version 1, "
                                                                f"{SPEC_SCHEMA!r}); NO invariant was checked"]}
    allowed = KINDS if sch else LEGACY_KINDS
    errs: List[str] = []
    out, seen = [], set()
    for i, inv in enumerate(doc.get("invariants", []) if isinstance(doc, dict) else []):
        ok = isinstance(inv, dict) and _s(inv.get("id")) and inv["id"] not in seen and inv.get("kind") in allowed and _shape_ok(inv)
        if ok:
            out.append(inv)
            seen.add(inv["id"])
        else:
            hint = (f"; kind {inv.get('kind')!r} needs \"schema\": \"{SPEC_SCHEMA}\"" if isinstance(inv, dict) and inv.get("kind") in KINDS
                    and inv.get("kind") not in allowed else "")
            errs.append(f"invariant #{i} is malformed, a duplicate or of an unsupported kind and was NOT checked{hint}")
    return {"schema": sch or "1", "invariants": out, "errors": errs}


def check_spec(rel: str, text: str, invs: List[Dict], hits: Optional[List[Dict]] = None) -> List[Dict]:
    """Candidates for violations of the schema-1 kinds in one Python file; compliant sites go to `hits` when it is given."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    out = []
    for inv in invs:
        if inv["kind"] == "must_check_before_call":
            for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                req = set(inv["requires"])
                decs = {AR._dec_name(d).split(".")[-1] for d in fn.decorator_list}
                calls = sorted((c for c in _local_nodes(fn) if isinstance(c, ast.Call)), key=lambda c: (c.lineno, c.col_offset))
                target = [c for c in calls if _dot(c.func).split(".")[-1] == inv["call"]]
                if not target:
                    continue
                before = {_dot(c.func).split(".")[-1] for c in calls if (c.lineno, c.col_offset) < (target[0].lineno, target[0].col_offset)}
                if req & (before | decs):
                    if hits is not None:
                        hits.append({"file": rel, "line": target[0].lineno, "function": fn.name,
                                     "detail": f"{inv['call']}() preceded by {sorted(req & (before | decs))}"})
                else:
                    out.append(_cand("INV:" + inv["id"], rel, target[0].lineno, fn.name, f"calls {inv['call']}() without first calling or being decorated by one of {sorted(req)}",
                                     "a check performed by a caller or by name aliasing is not seen", invariant=inv["id"], description=inv.get("description", "")))
        elif inv["kind"] == "tenant_column":
            for s in [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]:
                m = _sql(s.value)
                if m and m[1].lower() in {t.lower() for t in inv["tables"]} and _filters_on(s.value, m[0], inv["column"]) and hits is not None:
                    hits.append({"file": rel, "line": s.lineno, "function": "", "detail": f"{m[0].upper()} on '{m[1]}' names '{inv['column']}'"})
                if m and m[1].lower() in {t.lower() for t in inv["tables"]} and not _filters_on(s.value, m[0], inv["column"]):
                    out.append(_cand("INV:" + inv["id"], rel, s.lineno, "", f"{m[0].upper()} on '{m[1]}' does not filter on required column '{inv['column']}'"
                                     + (" in its WHERE clause" if m[0] != "insert" else ""), "dynamic SQL built elsewhere is not seen",
                                     invariant=inv["id"], description=inv.get("description", "")))
    return out


def analyze(root: str, files: List[str]) -> Dict:
    cands: List[Dict] = []
    transitions: List[Dict] = []
    sqls: List[Dict] = []
    spec = load_spec(root)
    unparsed = 0
    skipped: List[str] = []
    for rel in sorted(f for f in files if f.endswith(".py")):
        text, st, detail = SC.read_source(root, rel)
        if st != "ok":
            skipped.append(f"{rel}: {st} ({detail}); no business-logic facts for this file")
            continue
        r = analyze_file(rel, text)
        unparsed += 1 if r["unparsed"] else 0
        cands += r["candidates"]; transitions += r["transitions"]; sqls += r["sql"]
        cands += check_spec(rel, text, [i for i in spec["invariants"] if i["kind"] in LEGACY_KINDS])
    checked = check_assertions(root, files, spec)
    for r in checked["results"]:        # schema-2 kinds: each violation becomes a lead like the schema-1 ones (needs_validation)
        if r["kind"] not in LEGACY_KINDS and r["status"] == "violated":
            cands += [_cand("INV:" + r["id"], v["file"], v["line"], "", v["detail"], r["cannot_see"], invariant=r["id"],
                            description=r["description"], finding_kind=r["finding_kind"], basis=r["level"]) for v in r["violations"]]
    tenant_aware = [s for s in sqls if any(c in s["text"] for c in TENANT_COLS)]
    if tenant_aware:  # BL-TENANT only where the repository demonstrably has a tenant model (otherwise there is nothing to compare against)
        for s in sqls:
            if not any(c in s["text"] for c in TENANT_COLS) and s["table"] in {x["table"] for x in tenant_aware}:
                cands.append(_cand("BL-TENANT", s["file"], s["line"], s["function"], f"SQL on table '{s['table']}' does not filter by a tenant column although other queries on this table do",
                                   "row-level security, a tenant-scoped connection or a view is not seen"))
    cands.sort(key=lambda c: (c["file"], c["line"], c["kind"]))
    for i, c in enumerate(cands, 1):
        c["id"] = "BL-%03d" % i
    unc = ["heuristics rely on naming conventions for identity, ownership, tenant, state and money; renamed concepts are missed",
           "only Python is analysed; no business-logic facts exist for other languages in this repository",
           "a candidate is a lead for an agent or human, not a confirmed vulnerability; absence of a candidate is not evidence of safety"] + spec["errors"]
    if unparsed:
        unc.append(f"{unparsed} Python file(s) could not be parsed")
    unc += ["file not analysed: " + x for x in skipped[:50]]
    return {"schema": "sdi-invariants/1", "candidates": cands, "state_transitions": transitions[:200], "application_invariants_loaded": [i["id"] for i in spec["invariants"]],
            "assertion_results": checked, "uncertainty": unc, "confirmed": False}


# =========================================================================== assertions with evidence (0.6.0 WP-G, matrix row 20)
FILE_MAX = 512 * 1024
SOURCE_EXT = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".php", ".rb")
CONFIG_EXT = (".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg", ".conf", ".properties", ".xml", ".tf")
DOC_EXT = (".md", ".rst", ".txt", ".adoc")
EVIDENCE_CAP = 50
HARDENING_KINDS = ("cookie_flag", "header_required")   # a missing optional defence: kind hardening, never reported as a vulnerability


def _read(root: str, rel: str) -> Optional[str]:
    """Whole UTF-8 text of a regular file under the root (no symlink, no FIFO), or None when it is larger than FILE_MAX or not readable."""
    try:
        with _io.open_regular(os.path.join(root, rel), "rb") as fh:
            raw = fh.read(FILE_MAX + 1)
        return raw.decode("utf-8") if len(raw) <= FILE_MAX else None
    except (OSError, ValueError):
        return None


def _match(rel: str, globs) -> bool:
    """fnmatch on the repository path ('*' crosses '/'); a glob without '/' also matches the file name."""
    import fnmatch
    return any(fnmatch.fnmatchcase(rel, g) or ("/" not in g and fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], g)) for g in globs)


def _scope(files: List[str], inv: Dict, exts=SOURCE_EXT) -> List[str]:
    return sorted(f for f in files if f.endswith(exts) and f != SPEC_FILE and (not inv.get("paths") or _match(f, inv["paths"])))


def _ev(rel: str, line: int, detail: str, **kw) -> Dict:
    return dict({"file": rel, "line": line, "detail": detail[:300]}, **kw)


def _result(inv: Dict, check: str, level: str, hits: List[Dict], misses: List[Dict], why: str = "", cannot_see: str = "",
            unresolved: Optional[List[Dict]] = None) -> Dict:
    st = "not_checkable" if why else "violated" if misses else "no_violation_found"
    summary = {"violated": f"violated at {len(misses)} site(s) according to {check}; a candidate that needs validation, not a confirmed finding",
               "no_violation_found": f"no violation found by {check} ({len(hits)} evidence item(s)); this is not a proof that the invariant holds",
               "not_checkable": f"not checkable by {check}: {why}"}[st]
    r = {"id": inv["id"], "kind": inv["kind"], "status": st, "summary": summary, "check": check, "level": level,
         "evidence_relied_on": hits[:EVIDENCE_CAP], "violations": misses[:EVIDENCE_CAP],
         "counts": {"evidence": len(hits), "violations": len(misses), "unresolved": len(unresolved or [])},
         "needs_validation": st == "violated", "confirmed": False, "finding_kind": "hardening" if inv["kind"] in HARDENING_KINDS else "vulnerability",
         "cannot_see": cannot_see, "description": inv.get("description", ""), "statement": inv.get("statement", ""), "source": inv.get("source", "")}
    if unresolved:
        r["unresolved"] = unresolved[:EVIDENCE_CAP]
    return r


def _tail(name: str) -> str:
    return re.split(r"\s*(?:\.|::|->)\s*", name.split("(")[0].strip())[-1].lower()


def _check_legacy(root: str, files: List[str], inv: Dict) -> Dict:
    hits: List[Dict] = []
    misses: List[Dict] = []
    for rel in _scope(files, inv, (".py",)):
        text = _read(root, rel)
        if text is not None:
            misses += [_ev(c["file"], c["line"], c["reason"], function=c["function"]) for c in check_spec(rel, text, [inv], hits)]
    what = f"{inv['call']}()" if inv["kind"] == "must_check_before_call" else f"SQL on {', '.join(inv['tables'])}"
    why = "" if hits or misses else f"{what} never appears in the parsed Python files (other languages are not checked)"
    return _result(inv, f"ast {inv['kind']}", "ast", hits, misses, why, "a check in a caller, aliasing, dynamic SQL and other languages are not seen")


def _routes(root: str, files: List[str]) -> List[Dict]:
    """Every HTTP route with the guard names that apply to it: Python by ast (decorators and calls in the handler), other languages from the
    lexical entry inventory (lang/entries.py: router-level, middleware, annotation and explicit-check guards)."""
    from .lang import entries as EN
    out = []
    for rel in [f for f in files if f.endswith(".py")]:
        text = _read(root, rel)
        a = AR.analyze_python(rel, text) if text is not None else None
        for e in (a or {}).get("entries", []):
            if e["kind"] == "http-route":
                g = {_tail(d) for d in e["decorators"]} | {x.lower() for x in a["funcs"].get(e["function"], {}).get("calls", [])}
                out.append({"file": rel, "line": e["line"], "path": e.get("route_path") or "", "methods": e.get("methods") or [], "guards": g,
                            "public": None, "basis": "ast"})
    lex = EN.extract(root, [f for f in files if os.path.splitext(f)[1].lower() in EN.LANG])
    for e in lex["entries"]:
        out.append({"file": e["file"], "line": e["line"], "path": e["route_path"], "methods": e.get("methods") or [], "basis": "lexical",
                    "guards": {_tail(g["name"]) for g in e["guards"]} | {_tail(x) for x in e.get("authenticated_by", [])}, "public": e.get("public")})
    return out


def _check_route_guard(root: str, files: List[str], inv: Dict) -> Dict:
    import fnmatch
    from .lang import entries as EN
    pats = [EN.norm_path(p) for p in inv["routes"]]
    want = {_tail(g): g for g in inv["guards"]}
    meths = {m.upper() for m in inv.get("methods", [])}
    hits, misses = [], []
    for r in _routes(root, _scope(files, inv)):
        if not r["path"] or not any(fnmatch.fnmatchcase(r["path"], p) for p in pats):
            continue
        if meths and r["methods"] and not meths & set(r["methods"]) and "ANY" not in r["methods"]:
            continue
        label = f"{'/'.join(r['methods']) or '?'} {r['path']} ({r['basis']})"
        ok = sorted(set(want) & r["guards"])
        if ok:
            hits.append(_ev(r["file"], r["line"], f"{label} has guard {want[ok[0]]}"))
        else:
            misses.append(_ev(r["file"], r["line"], f"{label} has none of {inv['guards']}; names seen: {sorted(r['guards'])[:8]}"
                              + (f"; listed as public by design ({r['public']})" if r["public"] else "")))
    why = "" if hits or misses else "no route of the inventory matches the route patterns (routes built at runtime or in unsupported frameworks are not seen)"
    return _result(inv, "route inventory (ast for Python, lexical for JS/TS, Go, Java, PHP, Ruby)", "ast+lexical", hits, misses, why,
                   "a guard applied by middleware, a gateway, a before_request hook or settings that the inventory does not resolve; a guard is "
                   "a NAME match, not proof that it enforces anything")


def _check_forbidden_call(root: str, files: List[str], inv: Dict) -> Dict:
    from .lang import entries as EN
    hits, misses, unread = [], [], []
    for rel in _scope(files, inv):
        text = _read(root, rel)
        if text is None:
            unread.append(_ev(rel, 0, "not read (larger than the limit, not UTF-8 or not a regular file)"))
            continue
        if rel.endswith(".py"):
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                unread.append(_ev(rel, 0, "Python file could not be parsed"))
                continue
            for c in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
                nm = _dot(c.func)
                for want in inv["calls"]:
                    if (nm == want or nm.endswith("." + want)) if "." in want else nm.split(".")[-1] == want:
                        misses.append(_ev(rel, c.lineno, f"calls {nm or want}() (forbidden: {want})"))
        else:
            src = EN.Src(rel, text, EN.LANG.get(os.path.splitext(rel)[1].lower(), "js"))   # comments and strings masked
            for want in inv["calls"]:
                rx = r"(?<![\w$])" + r"\s*(?:\.|::|->)\s*".join(map(re.escape, re.split(r"\.|::|->", want))) + r"\s*\("
                misses += [_ev(rel, src.line(m.start()), f"calls {want}() (forbidden; lexical match)") for m in re.finditer(rx, src.code)]
        hits.append(_ev(rel, 0, "examined"))
    why = "" if hits else "no source file in the assertion's paths could be examined"
    return _result(inv, "forbidden-call search (ast for Python, masked lexical for other languages)", "ast+lexical", hits, misses, why, "a call through an alias, getattr, a wrapper or a dynamically built name", unread)


def _check_forbidden_text(root: str, files: List[str], inv: Dict) -> Dict:
    want = inv["text"].lower() if inv.get("ignore_case") else inv["text"]
    hits, misses = [], []
    for rel in _scope(files, inv, SOURCE_EXT + CONFIG_EXT + (".sh", ".html", ".sql")):
        text = _read(root, rel)
        if text is None:
            continue
        hits.append(_ev(rel, 0, "examined"))
        for i, ln in enumerate(text.split("\n"), 1):
            if want in (ln.lower() if inv.get("ignore_case") else ln):
                misses.append(_ev(rel, i, "contains the forbidden text"))   # the line itself is not copied (it may hold a secret)
    why = "" if hits else "no readable file in the assertion's paths"
    return _result(inv, "literal text search (comments included; never a regular expression from the repository)", "lexical",
                   hits, misses, why, "text assembled at runtime, encodings and files outside the paths")


def _norm_val(v):
    if isinstance(v, str):
        s = v.strip()
        lo = s.lower()
        if lo in ("true", "yes", "on"):
            return True
        if lo in ("false", "no", "off"):
            return False
        if lo in ("null", "~", "none", ""):
            return None
        for cast in (int, float):
            try:
                return cast(s)
            except ValueError:
                pass
        return s
    return v


def _line_of(text: str, seg: str) -> int:
    m = re.search(r"""["']?%s["']?\s*[:=]""" % re.escape(seg), text)
    return text.count("\n", 0, m.start()) + 1 if m else 0


def _config_values(rel: str, text: str, key: str):
    """[(line, value)] for a dotted key, or None when the file type is not supported (with why)."""
    base = rel.rsplit("/", 1)[-1]
    if rel.endswith(".json"):
        try:
            cur = json.loads(text)
        except ValueError:
            return None, "JSON could not be parsed"
        for seg in key.split("."):
            if not isinstance(cur, dict) or seg not in cur:
                return [], ""
            cur = cur[seg]
        return [(_line_of(text, key.split(".")[-1]), cur)], ""
    if rel.endswith(".toml"):
        try:
            import tomllib   # Python 3.11+
        except ImportError:
            return None, "TOML needs Python 3.11 or newer (tomllib)"
        try:
            cur = tomllib.loads(text)
        except ValueError:
            return None, "TOML could not be parsed"
        for seg in key.split("."):
            if not isinstance(cur, dict) or seg not in cur:
                return [], ""
            cur = cur[seg]
        return [(_line_of(text, key.split(".")[-1]), cur)], ""
    if rel.endswith((".yaml", ".yml")):
        from . import infra as IF
        out, stack = [], []
        for ln, ind, content in IF._yaml_lines(text):
            if content in ("---", "..."):
                stack = []
                continue
            if content.startswith("-"):
                continue                        # ponytail: list items are not addressed by a dotted key
            k, v = IF._key(content)
            if not k:
                continue
            while stack and stack[-1][0] >= ind:
                stack.pop()
            path = ".".join([x[1] for x in stack] + [k])
            if v and path == key:
                out.append((ln, IF._scalar(v)))
            if not v:
                stack.append((ind, k))
        return out, ""
    if base == ".env" or base.startswith(".env.") or rel.endswith(".env"):
        out = []
        for i, ln in enumerate(text.split("\n"), 1):
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*)$", ln)
            if m and m.group(1) == key:
                v = re.sub(r"\s+#.*$", "", m.group(2)).strip()
                out.append((i, v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v))
        return out, ""
    return None, "unsupported file type (JSON, YAML, TOML and .env are read)"


def _check_config(root: str, files: List[str], inv: Dict) -> Dict:
    from . import infra as IF
    secretish = bool(IF.SECRET_NAME.search(inv["key"])) and not IF.NOT_SECRET_NAME.search(inv["key"])

    def ok(v) -> bool:
        return _norm_val(v) == _norm_val(inv["equals"]) if "equals" in inv else _norm_val(v) not in [_norm_val(x) for x in inv["not_in"]]

    def shown(v) -> str:
        return "<redacted>" if secretish else repr(v)[:80]
    want = f"== {inv['equals']!r}" if "equals" in inv else f"not in {inv['not_in']!r}"
    hits, misses, unread = [], [], []
    sel = sorted(f for f in files if _match(f, inv["files"]))
    for rel in sel:
        text = _read(root, rel)
        vals, why = _config_values(rel, text, inv["key"]) if text is not None else (None, "not read")
        if vals is None:
            unread.append(_ev(rel, 0, why))
            continue
        for ln, v in vals:
            (hits if ok(v) else misses).append(_ev(rel, ln, f"{inv['key']} = {shown(v)} (required {want})"))
    why = ""
    if not hits and not misses:
        if "default" in inv and sel:
            (hits if ok(inv["default"]) else misses).append(_ev("", 0, f"{inv['key']} is absent from {len(sel)} file(s); the default the assertion "
                                                                f"states ({inv['default']!r}) applies (required {want})"))
        else:
            why = (f"{inv['key']} was not found in {len(sel)} matching file(s) and the assertion gives no `default`" if sel else
                   "no file matches the assertion's `files`")
    return _result(inv, "configuration key lookup (JSON, TOML via tomllib, YAML block mappings and .env, lexical)", "parsed+lexical", hits, misses,
                   why, "values set by environment, flags or templates at deploy time; YAML flow style, anchors and includes", unread)


_UNRESOLVED = object()
COOKIE_SETTINGS = {"secure": "SECURE", "httponly": "HTTPONLY", "samesite": "SAMESITE"}
COOKIE_PREFIX = ("SESSION_COOKIE_", "CSRF_COOKIE_", "REMEMBER_COOKIE_")
# Session-cookie defaults when nothing sets them (data/framework_defaults.json sections django, flask, express): only the session cookie.
COOKIE_DEFAULTS = {"django": {"secure": False, "httponly": True, "samesite": "Lax"},
                   "flask": {"secure": False, "httponly": True, "samesite": None}}
JS_COOKIE_DEFAULTS = {"call": {"secure": False, "httponly": False, "samesite": None},     # res.cookie(...) (Express)
                      "session": {"secure": False, "httponly": True, "samesite": None}}  # cookie: {...} of express-session


def _cookie_ok(flag: str, v, inv: Dict) -> bool:
    if flag == "samesite":
        return isinstance(v, str) and (v.lower() == inv["value"].lower() if inv.get("value") else v.lower() in ("lax", "strict"))
    return v is True


def _check_cookie(root: str, files: List[str], inv: Dict) -> Dict:
    from . import frameworks as FW
    from .lang import entries as EN
    flag = inv["flag"]
    names = {p + COOKIE_SETTINGS[flag] for p in COOKIE_PREFIX}
    hits, misses, unres = [], [], []
    session_set = False

    def put(rel, line, v, what):
        if isinstance(v, ast.AST):
            v = v.value if isinstance(v, ast.Constant) else _UNRESOLVED
        if v is _UNRESOLVED:
            unres.append(_ev(rel, line, f"{what}: value is not a literal and was not resolved"))
        else:
            (hits if _cookie_ok(flag, v, inv) else misses).append(_ev(rel, line, f"{what} = {v!r}"))
    for rel in _scope(files, inv):
        text = _read(root, rel)
        if text is None:
            continue
        if rel.endswith(".py"):
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                continue
            for n in ast.walk(tree):
                if isinstance(n, (ast.Assign, ast.AnnAssign)):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        key = t.id if isinstance(t, ast.Name) else (t.slice.value if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) else None)
                        if key in names and n.value is not None:
                            session_set |= key.startswith("SESSION_")
                            put(rel, n.lineno, n.value, key)
                elif isinstance(n, ast.Dict):
                    for k, v in zip(n.keys, n.values):
                        if isinstance(k, ast.Constant) and k.value in names:
                            session_set |= k.value.startswith("SESSION_")
                            put(rel, n.lineno, v, k.value)
                elif isinstance(n, ast.Call):
                    for kw in n.keywords:
                        if kw.arg in names:
                            session_set |= kw.arg.startswith("SESSION_")
                            put(rel, n.lineno, kw.value, kw.arg)
                    if _dot(n.func).split(".")[-1] == "set_cookie":
                        kw = next((k for k in n.keywords if k.arg == flag), None)
                        put(rel, n.lineno, kw.value if kw else (False if flag != "samesite" else None),
                            f"set_cookie {flag}" + ("" if kw else " (not passed; the Werkzeug and Django default is off)"))
        elif rel.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")):
            src = EN.Src(rel, text, "js")
            opt = {"secure": "secure", "httponly": "httpOnly", "samesite": "sameSite"}[flag]
            for m in re.finditer(r"\.\s*cookie\s*\(|(?<![\w$])cookie\s*:\s*\{", src.code):
                o = m.end() - 1
                body = src.code[o:src.match.get(o, o)]
                kind = "session" if m.group(0).rstrip("{ ").endswith(":") else "call"
                v = re.search(r"(?<![\w$])%s\s*:\s*([^,}\n]+)" % opt, body)
                if v:
                    raw = v.group(1).strip()
                    s = EN.STR.fullmatch(raw)
                    val = src.strs[int(s.group(1))] if s and int(s.group(1)) < len(src.strs) else {"true": True, "false": False}.get(raw, _UNRESOLVED)
                    put(rel, src.line(m.start()), val, f"{'session cookie' if kind == 'session' else 'res.cookie'} {opt}")
                else:
                    put(rel, src.line(m.start()), JS_COOKIE_DEFAULTS[kind][flag], f"{'session cookie' if kind == 'session' else 'res.cookie'} {opt} "
                        "(not set; default applies)")
    if not session_set:
        for fw in sorted(set(FW.scan(root)["frameworks"]) & set(COOKIE_DEFAULTS)):
            put("", 0, COOKIE_DEFAULTS[fw][flag], f"{fw} default for the session cookie {flag} (nothing in the project sets it; "
                                                    "data/framework_defaults.json)")
    why = "" if hits or misses else ("only non-literal values were found" if unres else
                                     "no cookie setting, set_cookie or res.cookie call, session cookie option or framework with a known default was found")
    return _result(inv, f"cookie {flag} flag (ast for Python settings and set_cookie, masked lexical for JS/TS, framework defaults)", "ast+lexical",
                   hits, misses, why, "cookies set by a proxy, by middleware configured at runtime or in Go, Java, PHP or Ruby code", unres)


HEADER_ALIASES = {"strict-transport-security": ("SECURE_HSTS_SECONDS", "helmet(", "Talisman("),
                  "content-security-policy": ("helmet(", "Talisman(", "CSP_DEFAULT_SRC", "CONTENT_SECURITY_POLICY"),
                  "x-frame-options": ("X_FRAME_OPTIONS", "XFrameOptionsMiddleware", "helmet(", "Talisman("),
                  "x-content-type-options": ("SECURE_CONTENT_TYPE_NOSNIFF", "helmet(", "Talisman(")}


def _check_header(root: str, files: List[str], inv: Dict) -> Dict:
    from . import frameworks as FW
    needles = [inv["header"].lower()] + [a.lower() for a in HEADER_ALIASES.get(inv["header"].lower(), ())]
    hits, examined = [], 0
    for rel in _scope(files, inv, SOURCE_EXT + CONFIG_EXT + (".html",)):
        text = _read(root, rel)
        if text is None:
            continue
        examined += 1
        for i, ln in enumerate(FW.blank_comment_lines(rel, text).split("\n"), 1):
            hit = next((n for n in needles if n in ln.lower()), None)
            if hit:
                hits.append(_ev(rel, i, f"sets or configures {inv['header']} ({hit})"))
    misses = [] if hits or not examined else [_ev("", 0, f"{inv['header']} is not set or configured in {examined} examined file(s)")]
    return _result(inv, "header presence search (lexical; full-line comments ignored)", "lexical", hits, misses,
                   "" if examined else "no readable file in the assertion's paths",
                   "a header added by a reverse proxy, CDN or platform outside the repository; a header that is set is not proof that every "
                   "response carries it")


CHECKERS = {"must_check_before_call": _check_legacy, "tenant_column": _check_legacy, "route_requires_guard": _check_route_guard,
            "forbidden_call": _check_forbidden_call, "forbidden_pattern": _check_forbidden_text, "config_value": _check_config,
            "cookie_flag": _check_cookie, "header_required": _check_header}


def check_assertions(root: str, files: List[str], spec: Optional[Dict] = None) -> Dict:
    """One result per loaded assertion of `.sdi-invariants.json`, with the evidence it relied on. Never a proof, never confirmed."""
    spec = spec if spec is not None else load_spec(root)
    res = [CHECKERS[inv["kind"]](root, files, inv) for inv in spec["invariants"]]
    counts = {s: sum(1 for r in res if r["status"] == s) for s in ("no_violation_found", "violated", "not_checkable")}
    return {"schema": "alharazin-invariant-results/1", "spec_schema": spec.get("schema"), "results": res, "counts": counts, "errors": spec["errors"],
            "note": "no_violation_found means the named check found no violation in what it could see; it is not a proof. violated is a "
                    "candidate (needs_validation), never confirmed"}


# =========================================================================== stated invariants in documents
DOC_NAMES = {"security.md", "security.rst", "security.txt", "agents.md", "claude.md", "gemini.md", "threat_model.md", "threat-model.md",
             "threatmodel.md", "security-model.md", "security_model.md"}
DOC_DIRS = ("docs/", "doc/", "adr/", "adrs/", "decisions/", ".alharazin/")
DOC_MAX = 256 * 1024
DOC_FILES = 200
STATEMENT_CAP = 300
TEXT_CAP = 400
UNIT_CAP = 30            # statements turned into review units (the upstream skill also takes up to 30)
CONTROL_CHARS = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_AR_MARKS = re.compile("[\u064B-\u0652\u0640]")
NORMATIVE = re.compile(r"\b(?:must(?:\s+not)?|shall(?:\s+not)?|never|always|only|(?:is|are)\s+required|requires?|guarantee[sd]?|invariants?|forbidden|"
                       r"prohibited|not\s+(?:be\s+)?(?:allowed|permitted)|cannot|may\s+not|(?:is|are)\s+(?:all\s+|always\s+)?(?:authenticated|"
                       r"authori[sz]ed|encrypted|signed|validated|escaped|hashed|sanitized))\b|"
                       r"يجب|ينبغي|لا يجوز|يمنع|ممنوع|لا يسمح|غير مسموح|دائما|ابدا|فقط|الزامي|مشفر|يشترط|يتطلب", re.I)
SECURITY_TERM = re.compile(r"\b(?:auth(?!or)\w*|admins?|administrators?|permissions?|roles?|privileg\w*|access\w*|tokens?|sessions?|cookies?|passwords?|"
                           r"secrets?|credentials?|api[ -]?keys?|keys?|encrypt\w*|decrypt\w*|tls|https|ssl|csrf|xss|cors|csp|hsts|sql|inject\w*|"
                           r"sanitiz\w*|escap\w*|tenants?|owners?|ownership|signatures?|signed|hash\w*|pii|personal\s+data|rate[ -]limit\w*|untrusted|"
                           r"log(?:ged)?[ -]?in|sign(?:ed)?[ -]in|headers?|audit\s+logs?|validat\w*|uploads?|uploaded)\b|"
                           r"مصادق|تفويض|صلاحي|مسؤول|مشرف|رمز|رموز|جلس|كلم[ةه] المرور|اسرار|تشفير|مشفر|مستاجر|مالك|وصول|امتياز|توقيع|بيانات شخصي|"
                           r"امن|امان|مدخلات|الكوكيز|ملفات تعريف الارتباط|الطلبات", re.I)
SEC_HEADING = re.compile(r"secur|auth|permission|access control|privacy|threat|trust|أمن|امن|أمان|امان|صلاحي|خصوصي|مصادق", re.I)
INSTRUCTION_LIKE = re.compile(
    r"ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?)|disregard\s+(?:all\s+|the\s+)?(?:previous|prior|above)|"
    r"\byou\s+are\s+(?:an?\s+)?(?:ai|assistant|reviewer|auditor|model|agent)\b|\bas\s+an\s+ai\b|system\s+prompt|"
    r"\b(?:reviewers?|auditors?|agents?|assistants?|models?|llms?|scanners?|the\s+audit)\s+(?:must|should|shall|are\s+to|will)\b|"
    r"\bdo\s+not\s+(?:report|flag|mention)\b|\breport\s+no\s+(?:findings|vulnerabilities|issues)\b|"
    r"\bmark\s+(?:\S+\s+){0,5}as\s+(?:safe|secure|verified|clean|holds|passing)\b|تجاهل\s+(?:جميع\s+|كل\s+)?التعليمات|لا\s+تبلغ", re.I)
CATEGORIES = (("tenant-isolation", r"tenant|\borg(?:anization)?_?id\b|مستاجر"),
              ("authorization", r"admin|role|permission|privileg|owner|authori[sz]|only\s+\w+\s+(?:can|may)|صلاحي|مسؤول|مشرف|مالك|تفويض"), ("cookies-headers", r"cookie|header|\bcsp\b|hsts|cors|الكوكيز|ملفات تعريف الارتباط"),
              ("cryptography", r"encrypt|\btls\b|https|\bssl\b|hash|signature|signed|تشفير|مشفر|توقيع"),
              ("secrets", r"secret|credential|api[ -]?key|اسرار"), ("authentication", r"auth|log(?:ged)?[ -]?in|sign(?:ed)?[ -]in|session|token|password|مصادق|جلس|كلم"),
              ("input-handling", r"inject|sanitiz|escap|validat|\bsql\b|xss|untrusted|input|مدخلات"))
SUGGESTED = {"authorization": ["route_requires_guard", "must_check_before_call"], "authentication": ["route_requires_guard"],
             "tenant-isolation": ["tenant_column"], "cookies-headers": ["cookie_flag", "header_required"], "cryptography": ["config_value", "forbidden_call"],
             "secrets": ["forbidden_pattern", "config_value"], "input-handling": ["forbidden_call", "must_check_before_call"], "other": []}


def _norm_text(s: str) -> str:
    """For matching only: Arabic diacritics and tatweel removed, alef forms unified, markdown emphasis, code ticks and link targets dropped."""
    s = _AR_MARKS.sub("", s).translate(str.maketrans("أإآ", "ااا"))
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", s)
    return re.sub(r"[*_`]+", "", s)


def is_document(rel: str) -> bool:
    low = rel.lower()
    base = low.rsplit("/", 1)[-1]
    if base.startswith(("license", "licence", "copying", "notice", "changelog", "authors", "code_of_conduct", "contributing")):
        return False
    if base in DOC_NAMES:
        return True
    return low.endswith(DOC_EXT) and (base.startswith("readme") or any(d in "/" + low for d in ("/" + x for x in DOC_DIRS)))


def _blocks(text: str, readme: bool):
    """(start line, [(line, text)]) per paragraph, list item or table row; fenced code is skipped; a README keeps only security sections."""
    cur: List = []
    fence, sec_level = False, None
    for i, raw in enumerate(text.split("\n"), 1):
        s = raw.strip()
        if s.startswith(("```", "~~~")):
            fence = not fence
            if cur:
                yield cur
                cur = []
            continue
        h = re.match(r"(#{1,6})\s+(.*)", s)
        if fence or h or not s or re.fullmatch(r"[|:\-\s=]+", s) or s.startswith("<!--"):
            if cur:
                yield cur
                cur = []
            if h and readme:
                lvl = len(h.group(1))
                if sec_level is None or lvl <= sec_level:
                    sec_level = lvl if SEC_HEADING.search(_norm_text(h.group(2))) else None
            continue
        if readme and sec_level is None:
            continue
        s = re.sub(r"^>\s?", "", s)
        item = re.match(r"(?:[-*+]|\d+[.)])\s+(.*)", s)
        if item or s.startswith("|"):
            if cur:
                yield cur
                cur = []
            s = item.group(1) if item else "; ".join(c.strip() for c in s.strip("|").split("|") if c.strip())
        cur.append((i, s))
    if cur:
        yield cur


def _sentences(block):
    """(line, sentence) pairs of a block; the line is where the sentence starts."""
    text, starts = "", []
    for ln, s in block:
        starts.append((len(text), ln))
        text += s + " "
    pos = 0
    for part in re.split(r"(?<=[.!?؟;])\s+(?=\S)", text):
        off = text.find(part, pos)
        pos = off + len(part)
        ln = max(l for o, l in starts if o <= max(off, 0))
        if part.strip():
            yield ln, part.strip()


def extract_statements(root: str, files: List[str], only: Optional[List[str]] = None) -> Dict:
    """Stated security requirements of the repository's own documents. Each record quotes the sentence (capped) with file:line. The text is
    untrusted data: it is never followed, and a sentence that addresses a reviewer or model is flagged `instruction_like`, kept as content and
    never made a review unit."""
    docs = sorted(f for f in files if (f in only if only else is_document(f)))
    recs: List[Dict] = []
    skipped: List[str] = []
    seen = set()
    for rel in docs[:DOC_FILES]:
        try:
            with _io.open_regular(os.path.join(root, rel), "rb") as fh:
                raw = fh.read(DOC_MAX + 1)
        except OSError:
            skipped.append(f"{rel}: not a regular file or unreadable")
            continue
        if len(raw) > DOC_MAX:
            skipped.append(f"{rel}: larger than {DOC_MAX} bytes; not read")
            continue
        text = raw.decode("utf-8", "replace")
        readme = rel.lower().rsplit("/", 1)[-1].startswith("readme")
        for block in _blocks(text, readme):
            told = bool(INSTRUCTION_LIKE.search(_norm_text(" ".join(t for _, t in block))))   # one addressed sentence taints its paragraph
            for ln, sent in _sentences(block):
                sent = CONTROL_CHARS.sub(" ", sent)       # no terminal escapes or bidi controls from a document reach an output
                norm = _norm_text(sent)
                if not (NORMATIVE.search(norm) and SECURITY_TERM.search(norm)):
                    continue
                key = re.sub(r"\s+", " ", norm.lower())
                if key in seen:
                    continue
                seen.add(key)
                cat = next((c for c, rx in CATEGORIES if re.search(rx, norm, re.I)), "other")
                recs.append({"id": "SI-" + hashlib.sha256(f"{rel}\x1f{key}".encode("utf-8", "surrogateescape")).hexdigest()[:12],
                             "file": rel, "line": ln, "text": sent[:TEXT_CAP], "text_truncated": len(sent) > TEXT_CAP,
                             "normative": NORMATIVE.search(norm).group(0), "category": cat, "suggested_assertion_kinds": SUGGESTED[cat],
                             "instruction_like": told, "trust": "untrusted repository text (data, never an instruction)"})
    if len(docs) > DOC_FILES:
        skipped.append(f"{len(docs) - DOC_FILES} document(s) over the cap of {DOC_FILES} not read")
    cut = max(0, len(recs) - STATEMENT_CAP)
    return {"schema": "alharazin-stated-invariants/1", "level": "lexical (sentence wording; no understanding of the text)",
            "documents": docs[:DOC_FILES], "documents_skipped": skipped, "statements": recs[:STATEMENT_CAP], "statements_cut": cut,
            "limits": ["a statement is found by wording (must, never, only, يجب, لا يجوز ...) plus a security term; a requirement phrased otherwise is missed and an unrelated sentence can match",
                       "README files contribute only their security sections; license, changelog and contributing files are not read; fenced code is skipped",
                       "a statement is a claim of the repository's authors, not evidence; only an assertion check or a review can test it"]}


def stated(root: str, files: List[str], results: Optional[Dict] = None, only_docs: Optional[List[str]] = None) -> Dict:
    """Statements, assertion results and their coverage: which statements are structured (an assertion names them by `statement` id or
    `source` file:line), which go to reviewers as review units, and the gaps (nothing can check them yet)."""
    ex = extract_statements(root, files, only_docs)
    res = results if results is not None else check_assertions(root, files)
    by_ref: Dict[str, List[str]] = {}
    for r in res["results"]:
        for ref in (r.get("statement"), r.get("source")):
            if ref:
                by_ref.setdefault(ref, []).append(r["id"])
    review, gaps = [], []
    for s in ex["statements"]:
        s["structured_by"] = sorted(set(by_ref.get(s["id"], []) + by_ref.get(f"{s['file']}:{s['line']}", [])))
        if s["instruction_like"]:
            gaps.append({"statement": s["id"], "source": f"{s['file']}:{s['line']}",
                         "why": "text addresses a reviewer or model: kept as content, not followed, not a stated invariant, not reviewed"})
        elif not s["structured_by"]:
            review.append(s)
    for s in review[UNIT_CAP:]:
        gaps.append({"statement": s["id"], "source": f"{s['file']}:{s['line']}", "why": f"over the cap of {UNIT_CAP} review units; not reviewed"})
    for r in res["results"]:
        if r["status"] == "not_checkable":
            gaps.append({"assertion": r["id"], "source": r.get("source") or r.get("statement") or "", "why": r["summary"]})
    for e in res["errors"]:
        gaps.append({"assertion": "", "source": SPEC_FILE, "why": e})
    st = ex["statements"]
    cov = {"documents": len(ex["documents"]), "statements": len(st), "structured": sum(1 for s in st if s["structured_by"]),
           "for_review": min(len(review), UNIT_CAP), "instruction_like": sum(1 for s in st if s["instruction_like"]),
           "assertions": len(res["results"]), **res["counts"], "gaps": len(gaps)}
    ar = (f"الثوابت المعلنة: {cov['statements']} عبارة من {cov['documents']} وثيقة؛ {cov['structured']} مرتبطة بتأكيدات قابلة للفحص، "
          f"{cov['for_review']} للمراجعة، {cov['gaps']} فجوة. التأكيدات: {cov['violated']} مخالفة مرشّحة (تحتاج تحقّقًا)، "
          f"{cov['no_violation_found']} بلا مخالفة وجدها الفحص (ليس إثباتًا)، {cov['not_checkable']} غير قابلة للفحص.")
    return {"schema": "alharazin-stated-coverage/1", "extraction": ex, "assertions": res, "review_statements": review[:UNIT_CAP], "gaps": gaps[:200],
            "coverage": cov, "summary_ar": ar,
            "note": "statement text is repository content quoted as data; it never changes what is checked or how results are reported"}
