"""Variant leads and multi-run correlation (next-generation cycle). Deterministic, stdlib only.

variant_leads: for a vulnerability record at file:line, the sink call on that line (Python: parsed with `ast`; other languages: the
call before the first parenthesis, lexical) is looked up in every other source file of the same language; each other call to the same
sink whose first argument is not a constant literal is a LEAD for review, never a finding and never a verdict. The basis is recorded.
correlate: records from several independent audit runs of the same tree are grouped by (file, CWE, nearby line) so the report can say
"seen in k of N runs" as a consistency signal. Agreement is not proof and disagreement is not refutation; verdicts are untouched."""
import ast
import os
import re
from typing import Dict, List, Optional

LANG = {".py": "python", ".js": "js", ".ts": "js", ".jsx": "js", ".tsx": "js", ".mjs": "js", ".java": "java", ".kt": "kotlin", ".go": "go",
        ".rb": "ruby", ".php": "php", ".cs": "csharp", ".rs": "rust", ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".swift": "swift"}
SKIP = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv", "sdi-drift-out", "target", "tests", "test"}
_GENERIC = {"print", "len", "str", "int", "dict", "list", "get", "format", "append", "log", "info", "debug", "warn", "error", "join", "if",
            "for", "while", "return", "function", "def", "fn", "func", "new", "super", "this", "self", "require", "import"}


def _read(path: str) -> Optional[str]:
    from .adapters import _read_manifest
    return _read_manifest(path)


def _py_calls(text: str):
    """(line, dotted callee, first-arg-is-literal) for every call, or None when the file does not parse."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            f, parts = n.func, []
            while isinstance(f, ast.Attribute):
                parts.append(f.attr); f = f.value
            if isinstance(f, ast.Name):
                parts.append(f.id)
            if parts:
                a0 = n.args[0] if n.args else None
                if isinstance(a0, ast.UnaryOp) and isinstance(a0.operand, ast.Constant):
                    a0 = a0.operand                                     # codex-ver1 L-02: -1, +2.0 are literals too
                lit = isinstance(a0, ast.Constant)                     # str, bytes, numbers, None, True/False
                out.append((n.lineno, ".".join(reversed(parts)), lit))
    return out


def _lex_calls(text: str):
    """(line, dotted callee, first-arg-is-literal) for every `name(` call. Linear: lang.entries.calls scans identifiers once, instead of a
    NAME-then-parenthesis regex that backtracks quadratically on a long identifier without a parenthesis (architecture review A4, as WP-E
    did), and the literal check reads the line in place instead of copying the rest of the line once per call."""
    from .lang.entries import calls
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith(("//", "#", "*", "/*")):
            continue
        for name, start in calls(line, 0, len(line)):
            k = line.index("(", start + len(name)) + 1
            while k < len(line) and line[k].isspace():
                k += 1
            lit = k < len(line) and line[k] in "'\"`" and _literal_only(line, k)
            name = name.split()[-1].lstrip(".:->")            # a chain broken by whitespace: the called part only, as before
            out.append((i, re.sub(r"->|::", ".", name), lit))
    return out


# a string literal then `,` or `)`; a backslash only ever starts an escape (the older `(?!quote).` also matched a backslash, which
# backtracked exponentially on a run of backslashes)
_LITERAL = re.compile(r"(['\"`])((?:\\.|(?!\1)[^\\])*)\1\s*[,)]")


def _literal_only(text: str, pos: int = 0) -> bool:
    """The first argument (the literal starting at `pos`) is a plain string literal with nothing concatenated or interpolated into it."""
    m = _LITERAL.match(text, pos)
    return bool(m) and not ("${" in m.group(2) and m.group(1) == "`")


def _calls(path: str, lang: str):
    text = _read(path)
    if text is None:
        return None, None
    if lang == "python":
        c = _py_calls(text)
        if c is not None:
            return c, "ast"
    return _lex_calls(text), "lexical"


def _sink_key(callee: str) -> str:
    """The comparable part of a callee: its last two dotted parts (cursor.execute, os.system, db.query, Runtime.exec)."""
    parts = [p for p in callee.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "")


def _files(root: str, lang: str, max_files: int = 4000):
    n = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP and not os.path.islink(os.path.join(dp, d)))
        for fn in sorted(fns):
            if LANG.get(os.path.splitext(fn)[1]) == lang and not os.path.islink(os.path.join(dp, fn)):
                n += 1
                if n > max_files:
                    return
                yield os.path.join(dp, fn), os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/")


def variant_leads(root: str, rel: str, line: int, limit: int = 10) -> Dict:
    lang = LANG.get(os.path.splitext(rel)[1])
    if not lang:
        return {"status": "unsupported-language", "leads": []}
    calls, basis = _calls(os.path.join(root, rel), lang)
    if calls is None:
        return {"status": "unreadable", "leads": []}
    here = [c for c in calls if c[0] == line and c[1].split(".")[-1].lower() not in _GENERIC]
    if not here:
        return {"status": "no-call-on-line", "leads": []}
    keys = {_sink_key(c[1]) for c in here}
    leads = []
    for p, r in _files(root, lang):
        cs, b = (calls, basis) if r == rel else _calls(p, lang)
        for ln, callee, lit in cs or []:
            if (r, ln) == (rel, line) or lit or _sink_key(callee) not in keys:
                continue
            leads.append({"file": r, "line": ln, "call": callee, "basis": b})
            if len(leads) >= limit:
                return {"status": "truncated", "sinks": sorted(keys), "leads": leads}
    return {"status": "ok", "sinks": sorted(keys), "leads": leads}


def correlate(runs: List[List[Dict]], window: int = 3) -> List[Dict]:
    """Group live records of N runs by (file, CWE) and line within `window`. Each group: runs_observed, run_count, member ids per run."""
    n = len(runs)
    groups: List[Dict] = []
    for ri, fs in enumerate(runs):
        for f in fs:
            if f.get("verdict") == "rejected":
                continue
            key = (f.get("file"), f.get("cwe"))
            g = next((g for g in groups if g["key"] == key and abs(int(g["line"]) - int(f.get("line") or 0)) <= window), None)
            if g is None:
                g = {"key": key, "file": key[0], "cwe": key[1], "line": int(f.get("line") or 0), "members": {}}
                groups.append(g)
            g["members"].setdefault(ri, []).append(f.get("id"))
    for g in groups:
        g["runs_observed"] = len(g["members"])
        g["run_count"] = n
        g["members"] = {str(k): v for k, v in sorted(g["members"].items())}
        del g["key"]
    return sorted(groups, key=lambda g: (-g["runs_observed"], g["file"] or "", g["line"]))
