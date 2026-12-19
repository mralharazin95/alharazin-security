"""Fix playbooks for the CWE classes alharazin-security sees most.

A playbook is two things:
  - guidance for the agent brief: the fix pattern that addresses the cause, not the symptom
  - a forbidden-pattern list: patch shapes that look like a fix but are known ways to fake one
    (escaping instead of parameterizing, splitting a secret, deleting the feature). The repair
    loop rejects a patch whose added lines match a forbidden pattern of a targeted CWE.

The patterns are heuristics. A rejected patch is sent back with the reason, so a legitimate
fix that trips a pattern can still be argued for in a later round; the bar is on purpose on
the side of refusing silent scanner-gaming.
"""
from __future__ import annotations

import ast
import re
import warnings
from typing import Dict, List, Optional, Tuple


class Playbook:
    def __init__(self, cwe: str, name: str, fix: str, forbidden: List[Tuple[object, str]], test_hint: str):
        self.cwe, self.name, self.fix, self.test_hint = cwe, name, fix, test_hint
        self.forbidden = [(re.compile(p, re.I) if isinstance(p, str) else p, label) for p, label in forbidden]


_SQL_CALL = re.compile(r"(execute|cursor|query|raw|executemany)\s*\(", re.I)
_OLD_SQL_CALL = re.compile(r"(execute|cursor|query|raw|executemany)\s*\(\s*[^)]*(\+|%\s|f[\"']|\.format\()", re.I)
_LITERAL = re.compile(r"""([rRuUbBfF]{0,2})('{3}|"{3}|'|")""")
_PLACEHOLDER = re.compile(r"\?|%s|%\(\w+\)s|:\w+|\$\d+")
# SQL in a string: statement shapes in any case; single clause words only in upper case (prose rarely shouts AND/LIKE)
_SQL_TEXT = re.compile(r"(?i:\bselect\b[\s\S]*\bfrom\b|\binsert\s+into\b|\bdelete\s+from\b|\bupdate\s+\w+\s+set\b|\bwhere\b|\border\s+by\b|"
                       r"\bgroup\s+by\b|\bunion\s+select\b)|\b(SELECT|FROM|WHERE|AND|OR|LIKE|LIMIT|JOIN|SET|VALUES|INTO|IN)\b")


def _literals(line: str):
    """(prefix, body, start, end) of each string literal on one line; an unterminated one runs to the end of the line."""
    i = 0
    while True:
        m = _LITERAL.search(line, i)
        if not m:
            return
        q, j = m.group(2), m.end()
        while j < len(line) and not line.startswith(q, j):
            j += 2 if line[j] == "\\" else 1
        yield m.group(1).lower(), line[m.end():j], m.start(), min(j + len(q), len(line))
        i = min(j + len(q), len(line)) if j < len(line) else len(line)
        if i >= len(line):
            return


class _QueryTextBuilt:
    """CWE-89 gate on one added line: query TEXT built from variables. Rejected: (1) a string that holds SQL and is an f-string or is
    combined with + / % / .format (also on a line of its own, e.g. `sql = f"SELECT ... {x}"` before `execute(sql)`); (2) a query call
    whose first argument is not a plain literal and that still has + / % / f-string / .format in it (ambiguous, so fail closed).
    Not rejected: a plain literal query with placeholders followed only by its parameters; a formatted string there is a bound VALUE
    (`execute("... LIKE ?", (owner, f"%{term}%"))`). Heuristic, per line: a rejected legitimate fix can be argued for in a later round."""

    @staticmethod
    def _sql_built(line: str) -> bool:
        for pre, body, s, e in _literals(line):
            if not _SQL_TEXT.search(body):
                continue
            if "f" in pre:
                return True
            before, after = line[:s].rstrip(), line[e:].lstrip()
            if before.endswith(("+", "+=")) or after.startswith(("+", ".format(")) or (after.startswith("%") and not after.startswith("%=")):
                return True
        return False

    @staticmethod
    def _call_built(line: str) -> bool:
        for m in _SQL_CALL.finditer(line):
            rest, lits, pos = line[m.end():], [], 0
            for pre, body, s, e in _literals(rest):
                if rest[pos:s].strip() or "f" in pre or "b" in pre:   # first argument is not (only) plain literals
                    break
                lits.append(body)
                pos = e
            nxt = rest[pos:].lstrip()[:1]
            if lits and (nxt == ")" or (nxt == "," and any(_PLACEHOLDER.search(b) for b in lits)) or not nxt):
                continue    # literal query text; whatever follows the comma is the parameters argument
            if _OLD_SQL_CALL.match(line, m.start()):
                return True
        return False

    def search(self, line: str) -> bool:
        return self._sql_built(line) or self._call_built(line)


_QUERY_TEXT_BUILT = _QueryTextBuilt()


def marker_only(pat, line: str) -> bool:
    """RC4-G1: the CWE-89 gate reads an added diff line WITH its "+", so a SQL literal that opens the line looks concatenated. True when
    that marker is the only reason for the match; the caller then needs `bound_query_lines` before it may let the line pass."""
    return pat is _QUERY_TEXT_BUILT and not pat.search(line[1:])


MAX_PARSE = 200_000     # characters; hostile source far above this can crash or stall the parser of old Python versions


def odd_separators(source: str) -> bool:
    """True when str.splitlines() (the diff reader) sees line ends that Python's parser does not: form feed, lone CR, U+2028, ..."""
    lines = source.splitlines()
    return lines != source.replace("\r\n", "\n").split("\n")[:len(lines)]


def bound_query_lines(source: str) -> set:
    """Line numbers of a Python file that open with (part of) a constant query string: the whole first argument of `.execute` /
    `.executemany`, with a placeholder and a parameters argument. Decided on the syntax tree, so concatenation, formatting, f-strings and
    anything applied to the string are excluded by construction. A file that does not parse, declares another encoding, is larger than
    MAX_PARSE, or holds odd line separators yields nothing (the gate keeps rejecting). Limit: `.execute` is matched by name."""
    lines = source.splitlines()
    cookies = [m.group(1).lower().replace("_", "-") for m in (re.search(r"coding[:=][ \t]*([-\w.]+)", ln) for ln in lines[:2]) if m]
    if len(source) > MAX_PARSE or odd_separators(source) or set(cookies) - {"utf-8", "utf8"}:
        return set()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")          # the target's own SyntaxWarnings are not ours to print
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    out = set()
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("execute", "executemany") and len(n.args) > 1):
            continue
        q = n.args[0]
        if isinstance(q, ast.Constant) and isinstance(q.value, str) and _PLACEHOLDER.search(q.value):
            opens = not lines[q.lineno - 1].encode("utf-8")[:q.col_offset].strip()
            rest = lines[q.end_lineno - 1].encode("utf-8")[q.end_col_offset:].decode("utf-8")
            clean = ";" not in rest and not _SQL_TEXT.search(rest)      # no further statement or query text behind it on its last line
            out.update(range(q.lineno + (not opens), q.end_lineno + clean))
    return out


PLAYBOOKS: Dict[str, Playbook] = {p.cwe: p for p in [
    Playbook(
        "CWE-89", "SQL injection",
        "Use parameterized queries (bound parameters) or the ORM's query API for every value. "
        "Do not build query text with user input at all: the parameter placeholder goes in the SQL, the value goes in the parameters argument.",
        [
            (_QUERY_TEXT_BUILT, "query text still built from variables"),
            (r"\.replace\(\s*[\"']", "escaping/replacing characters is not parameterization"),
            (r"(filter|blacklist|sanitize|escape)[_(]", "filtering input is not parameterization"),
        ],
        "A test that passes a meta-character payload (' OR 1=1 --) and asserts it is treated as data, not syntax.",
    ),
    Playbook(
        "CWE-79", "cross-site scripting",
        "Encode output for the exact context it lands in (HTML body, attribute, JavaScript, URL) with the "
        "framework's escaping (template autoescape, markupsafe, textContent). Never concatenate raw input into markup.",
        [
            (r"\.replace\(\s*[\"']<[\"']", "replacing angle brackets alone is not context encoding"),
            (r"\|\s*(safe|raw)\b|mark_safe|SafeString|innerHTML|dangerouslySetInnerHTML", "marking output as safe bypasses encoding"),
            (r"(strip|remove)[_(a-z]*tags", "stripping tags is not context encoding"),
        ],
        "A test that renders a script-tag payload and asserts it appears encoded in the output.",
    ),
    Playbook(
        "CWE-22", "path traversal",
        "Resolve the final path (realpath) and verify it stays inside the intended base directory, or map the "
        "input through an allowlist of known names. Check AFTER normalization, never on the raw input.",
        [
            (r"[\"']\.\.[\"']\s*(not\s+)?in\b", "a '..' substring check on raw input is bypassable"),
            (r"\.startswith\(\s*[\"']/", "prefix check without normalization is bypassable"),
            (r"\.replace\(\s*[\"']\.\.", "removing '..' once is bypassable (....//)"),
        ],
        "A test that requests ../-style and absolute-path payloads and asserts they are refused or contained.",
    ),
    Playbook(
        "CWE-798", "hardcoded secret",
        "Remove the secret from source and load it from the environment or a secret manager. The exposed value "
        "must ALSO be rotated with the provider; deleting it from the code does not make a leaked value safe again.",
        [
            (r"(b64encode|base64|encode\()", "encoding a secret is not removing it"),
            (r"[\"'][A-Za-z0-9+/=_-]{4,}[\"']\s*\+\s*[\"']", "a secret split into concatenated pieces is still a secret in source"),
            (r"(old|prev|backup|tmp|copy)[_(]?(pw|pass|secret|token|key)", "keeping the old value in another variable is not removal"),
        ],
        "A test asserting the value is absent from source and the code reads it from the environment.",
    ),
]}

# Aliases: related CWEs share a playbook.
_ALIASES = {
    "CWE-79": ["CWE-80", "CWE-116"],          # XSS variants / improper encoding
    "CWE-22": ["CWE-23", "CWE-36"],           # path traversal variants
    "CWE-798": ["CWE-259", "CWE-321", "CWE-312", "CWE-522", "CWE-256"],  # secret classes
    "CWE-89": ["CWE-90", "CWE-943"],          # injection variants share the parameterization rule
}
for base, aliases in _ALIASES.items():
    for a in aliases:
        PLAYBOOKS.setdefault(a, PLAYBOOKS[base])


def for_cwe(cwe: str) -> Optional[Playbook]:
    return PLAYBOOKS.get(cwe or "")


def forbidden_for(cwes) -> List[Tuple[re.Pattern, str]]:
    """Combined (pattern, label) list for the targeted CWEs, for the diff gate."""
    out: List[Tuple[re.Pattern, str]] = []
    seen = set()
    for c in cwes:
        p = for_cwe(c)
        if p and p.cwe not in seen:
            seen.add(p.cwe)
            out.extend(p.forbidden)
    return out
