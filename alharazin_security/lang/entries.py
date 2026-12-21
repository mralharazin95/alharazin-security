"""HTTP entry-point inventory for JavaScript/TypeScript, Go, Java, PHP and Ruby (0.6.0 WP-E). LEVEL: lexical. Stdlib only.

Frameworks: Express, Fastify, Koa router, Next.js (app-router route handlers, pages/api, middleware.ts matcher); Go net/http, gorilla/mux,
gin, echo, chi; Spring MVC mapping annotations, method-security annotations and SecurityFilterChain matchers; Laravel route files and
controller middleware; Symfony #[Route]/#[IsGranted] attributes and security.yaml access_control; Rails config/routes.rb with controller
before_action / skip_before_action / allow_unauthenticated_access and controller inheritance.

Method: comments are blanked and every string literal is replaced by a numbered placeholder (line numbers kept), so text inside comments
and strings is never read as code. Routes, middleware, decorators/annotations and explicit checks are matched on that masked text, with
brace scopes (Ruby: do/end) for router-level middleware and groups. Each entry carries file, line, method, path, handler, its guard
signals (name, class authentication|authorization, how applied, file:line) and `public` (why it is public by design, or None).
Every entry is a lead for a reviewer, never a finding. See LIMITS.
"""
from __future__ import annotations

import bisect
import os
import re
from typing import Dict, List, Optional, Tuple

from .. import _io

LEVEL = "lexical"
LIMITS = [
    "LEVEL lexical: comments and strings are masked, then regexes and bracket matching run over the rest; there is no parser, type, call graph or data flow",
    "a guard is a NAME signal: a middleware, decorator, filter or call named like requireAuth is not proven to enforce anything, and an oddly named guard is missed",
    "routers mounted from another file, route tables built at runtime, NestJS, Kotlin, PHP docblock annotations, Fastify register prefixes and Ruby blocks other than do/end are not resolved",
    "regular expressions taken from the target (Next.js matcher, Symfony access_control, Spring regexMatchers) are never compiled; only their literal prefix or simple wildcards are used",
    "a route marked public by design (explicit allow annotation, a public route list, permitAll, a conventional login/health path) is listed with its reason and not compared with its peers",
]
MAX_BYTES = 400_000
MAX_FILES = 5000
MAX_ENTRIES = 2000
LANG = {".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".go": "go", ".java": "java", ".php": "php", ".rb": "ruby"}
SKIP = {"node_modules", "vendor", "dist", "build", ".next", "test", "tests", "__tests__", "spec", "testdata", ".git"}
STR = re.compile(r"\x02(\d+)\x03")
NAME = r"[A-Za-z_$][\w$]*(?:\s*(?:\.|::|->)\s*[A-Za-z_$][\w$]*)*"
NAME_RX = re.compile(NAME)
CALL_RX = re.compile(r"([A-Za-z_$][\w$]{0,80}(?:\s*(?:\.|::|->)\s*[A-Za-z_$][\w$]{0,80}){0,6})\s*\(")   # only .match() at one position
GUARD = re.compile(r"auth|login|logged|jwt|bearer|api_?key|guard|protect|restrict|permi|role|admin|acl|polic|privileg|owner|granted|"
                   r"signed_?in|current_?user|^(?:get|require|verify|check|ensure|validate|use)_?\w*(?:session|token|user)$|secured|"
                   r"(?-i:^can(?:[A-Z_:]|$))|^gate$", re.I)
AUTHZ = re.compile(r"role|admin|permi|polic|acl|privileg|owner|granted|authori[sz]|restrict|scope|authority|secured|(?-i:^can(?:[A-Z_:]|$))|^gate$", re.I)
NOT_GUARD = re.compile(r"^(?:authors?|author[A-Z_].*|oauth_?callback)$")
PUBLIC_MARK = {"permitall", "anonymousallowed", "public", "allowanonymous", "guest", "skipauth", "noauth"}
CHECK_VERB = re.compile(r"^(?:get|require|verify|check|ensure|assert|validate|is|has|can|authenticate|authori[sz]e|deny|allows?|current|auth$|gate)", re.I)
EXPLICIT_EXTRA = re.compile(r"^(?:getuser|currentuser|current_user|getcurrentuser)$", re.I)
EXPLICIT_PROP = {
    "js": re.compile(r"\b(?:req|request)\s*\.\s*(?:user|auth|isAuthenticated)\b|\bctx\s*\.\s*state\s*\.\s*user\b|\bsession\s*\.\s*user\b"),
    "go": re.compile(r"\.Value\(\s*\w*(?:user|auth|claims|principal)\w*", re.I),
    "java": re.compile(r"\bSecurityContextHolder\b|@AuthenticationPrincipal\b"),
    "php": re.compile(r"\$request\s*->\s*user\s*\(|\bauth\s*\(\s*\)\s*->\s*(?:user|check|id)\s*\("),
}
CONVENTIONAL_PUBLIC = {"login", "signin", "sign_in", "sign-in", "signup", "sign_up", "sign-up", "register", "health", "healthz", "livez",
                       "readyz", "ping", "up", "forgot-password", "forgot_password", "password-reset", "password_reset"}
PUBLIC_VAR = re.compile(r"public|allow(?:ed)?_?(?:list|paths?|routes?|urls?)|allowlist|whitelist|anonymous|unauth|no_?auth|skip_?auth|"
                        r"open_?(?:paths?|routes?)|exempt|unprotected", re.I)
ASSIGN_LIST = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*(?::[^=\n;]{0,80})?(?::=|=)\s*(?:new\s+Set\s*\(\s*|(?:List|Set)\s*\.\s*of\s*|Arrays\s*\.\s*asList\s*|"
                         r"array\s*|map\[[^\]\n]{0,40}\]\w+\s*|\[\]\w+\s*)?([\[\{\(])")


# ----------------------------------------------------------------------------------------------------------------- masking and source
def _blank(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


def mask(text: str, lang: str) -> Tuple[str, List[str]]:
    """(code, strings): comments become spaces, each string literal becomes \\x02<n>\\x03 followed by the newlines it spanned."""
    out: List[str] = []
    strs: List[str] = []
    n, i, prev = len(text), 0, ""
    line_c = ("//", "#") if lang == "php" else ("#",) if lang == "ruby" else ("//",)
    quotes = {"js": "'\"`", "go": "\"`'", "java": "\"'", "php": "'\"", "ruby": "'\""}[lang]
    multiline = {"js": "`", "go": "`", "php": "'\"", "ruby": "'\""}.get(lang, "")
    while i < n:
        c = text[i]
        if lang == "ruby" and c == "=" and text.startswith("=begin", i) and (i == 0 or text[i - 1] == "\n"):
            j = text.find("\n=end", i)
            j = n if j < 0 else j + 5
            out.append(_blank(text[i:j]))
            i = j
            continue
        if lang != "ruby" and c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(_blank(text[i:j]))
            i = j
            continue
        if c in "/#" and any(text.startswith(t, i) for t in line_c) and not (lang == "php" and text.startswith("#[", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
            continue
        if lang == "js" and c == "/" and (prev == "" or prev in "(,=:[!&|?{};"):     # a regex literal, not division
            j, cls = i + 1, False
            while j < n and text[j] != "\n":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    cls = True
                elif text[j] == "]":
                    cls = False
                elif text[j] == "/" and not cls:
                    break
                j += 1
            if j < n and text[j] == "/":
                out.append(" " * (j + 1 - i))
                i, prev = j + 1, "/"
                continue
        if c in quotes:
            if lang == "java" and text.startswith('"""', i):
                end = text.find('"""', i + 3)
                j, body = (n, text[i + 3:]) if end < 0 else (end + 3, text[i + 3:end])
            else:
                j, esc, ml = i + 1, not (lang == "go" and c == "`"), c in multiline
                while j < n:
                    ch = text[j]
                    if esc and ch == "\\":
                        j += 2
                        continue
                    if ch == c or (ch == "\n" and not ml):
                        break
                    j += 1
                body = text[i + 1:j]
                if j < n and text[j] == c:
                    j += 1
            strs.append(body)
            out.append("\x02%d\x03" % (len(strs) - 1) + "\n" * text.count("\n", i, j))
            i, prev = j, "s"
            continue
        out.append(c)
        if not c.isspace():
            prev = c
        i += 1
    return "".join(out), strs


class Src:
    def __init__(self, rel: str, text: str, lang: str):
        self.rel, self.lang = rel, lang
        self.code, self.strs = mask(text, lang)
        self.nl = [i for i, ch in enumerate(self.code) if ch == "\n"]
        self.match: Dict[int, int] = {}
        self.rmatch: Dict[int, int] = {}
        self.bpos: List[int] = []
        self.bdep: List[int] = []
        st: List[int] = []
        d = 0
        for i, ch in enumerate(self.code):
            if ch in "([{":
                st.append(i)
                if ch == "{":
                    d += 1
                    self.bpos.append(i)
                    self.bdep.append(d)
            elif ch in ")]}":
                if st:
                    o = st.pop()
                    self.match[o], self.rmatch[i] = i, o
                if ch == "}":
                    d = max(0, d - 1)
                    self.bpos.append(i)
                    self.bdep.append(d)

    def line(self, p: int) -> int:
        return bisect.bisect_left(self.nl, p) + 1

    def at(self, p: int) -> str:
        return f"{self.rel}:{self.line(p)}"

    def depth(self, p: int) -> int:
        k = bisect.bisect_left(self.bpos, p)
        return self.bdep[k - 1] if k else 0

    def block_end(self, p: int) -> int:
        """End of the innermost brace block that contains position p (end of file at depth 0)."""
        d = self.depth(p)
        for j in range(bisect.bisect_left(self.bpos, p), len(self.bpos)):
            if self.bdep[j] < d:
                return self.bpos[j]
        return len(self.code)

    def strings(self, a: int, b: int) -> List[str]:
        return [self.strs[int(m.group(1))] for m in STR.finditer(self.code, a, b)]

    def str_at(self, a: int, b: int) -> Optional[str]:
        m = STR.fullmatch(self.code[a:b].strip())
        return self.strs[int(m.group(1))] if m else None

    def args(self, op: int) -> Tuple[List[Tuple[int, int]], int]:
        """Top-level argument spans of the call whose '(' is at op, and the index of its ')' (-1 when unclosed)."""
        cl = self.match.get(op, -1)
        if cl < 0:
            return [], -1
        parts, start, j = [], op + 1, op + 1
        while j < cl:
            ch = self.code[j]
            if ch in "([{":
                j = self.match.get(j, cl)
            elif ch == ",":
                parts.append((start, j))
                start = j + 1
            j += 1
        if self.code[start:cl].strip():
            parts.append((start, cl))
        return parts, cl

    def body_after(self, p: int, limit: int = 4000) -> Optional[Tuple[int, int]]:
        """Span of the first '{...}' block at or after p (within `limit` chars), skipping parenthesised groups; None at a ';' first."""
        j, end = p, min(len(self.code), p + limit)
        while j < end:
            ch = self.code[j]
            if ch == "(":
                j = self.match.get(j, end)
            elif ch == "{":
                return j, self.match.get(j, len(self.code))
            elif ch == ";":
                return None
            j += 1
        return None

    def run_start(self, p: int) -> int:
        """Start of the declaration run (annotations/attributes + signature) that contains p: back to the previous ; { or } outside brackets."""
        j = p - 1
        while j >= 0:
            ch = self.code[j]
            if ch in ")]" and j in self.rmatch:
                j = self.rmatch[j] - 1
                continue
            if ch in ";{}":
                return j + 1
            j -= 1
        return 0

    def run_end(self, p: int) -> int:
        """Index of the '{' or ';' that ends the declaration starting at p, skipping bracketed groups (-1 when none)."""
        j = p
        while j < len(self.code):
            ch = self.code[j]
            if ch in "([" and j in self.match:
                j = self.match[j] + 1
                continue
            if ch in "{;":
                return j
            j += 1
        return -1


IDENT = re.compile(r"[A-Za-z_$][\w$]*")
SEP = re.compile(r"\s*(?:\.|::|->)\s*")


def calls(code: str, a: int, b: int) -> List[Tuple[str, int]]:
    """(dotted name, start) of every call `name(` in code[a:b]. Linear: identifiers are scanned once and chained over . :: -> gaps,
    instead of a NAME\\s*\\( regex that backtracks quadratically on a long chain without a parenthesis (hostile input)."""
    out, start, prev = [], a, None
    for m in IDENT.finditer(code, a, b):
        if prev is None or not SEP.fullmatch(code, prev, m.start()):
            start = m.start()
        prev = j = m.end()
        while j < b and code[j] in " \t\n":
            j += 1
        if j < b and code[j] == "(":
            out.append((code[start:m.end()], start))
    return out


def _parts(name: str) -> List[str]:
    return [p for p in re.split(r"\s*(?:\.|::|->)\s*", name.lstrip("$")) if p and p not in ("this", "$this", "self")]


def classify(name: str) -> Optional[str]:
    """'authentication' / 'authorization' when a middleware, decorator, filter or call NAME looks like a guard, else None."""
    ps = _parts(name)
    if not ps or NOT_GUARD.match(ps[-1]) or ps[-1].lower() in PUBLIC_MARK:
        return None
    if not any(GUARD.search(p) for p in ps):
        return None
    return "authorization" if any(AUTHZ.search(p) for p in ps) else "authentication"


def _g(name: str, via: str, at: str, cls: Optional[str] = None) -> Optional[Dict]:
    name = re.sub(r"\s+", "", name)
    cls = cls or classify(name)
    return {"name": name[:120], "class": cls, "via": via, "at": at} if cls else None


def explicit_checks(src: Src, a: int, b: int) -> List[Dict]:
    """Guard calls and well-known identity reads inside a handler body (an explicit check), as guard signals."""
    out = []
    for nm, pos in calls(src.code, a, b):
        ps = _parts(nm)
        if not ps:
            continue
        cls = classify(nm)
        if EXPLICIT_EXTRA.match(ps[-1]) or (cls and any(CHECK_VERB.match(p) and classify(p) for p in ps)):
            out.append(_g(nm, "explicit-check", src.at(pos), cls or "authentication"))
    rx = EXPLICIT_PROP.get(src.lang)
    if rx:
        for m in rx.finditer(src.code, a, b):
            out.append({"name": re.sub(r"\s+", "", m.group(0))[:80], "class": "authentication", "via": "explicit-check", "at": src.at(m.start())})
    return out


def norm_path(p: str) -> str:
    p = (p or "").strip()
    p = re.sub(r"\[\[?\.\.\.(\w+)\]?\]", r"{\1}", p)
    p = re.sub(r"\[(\w+)\]", r"{\1}", p)
    p = re.sub(r"(?<![\w}]):(\w+)[*+?]?", r"{\1}", p)
    p = re.sub(r"<(?:[^<>:]+:)?([^<>]+)>", r"{\1}", p)
    p = re.sub(r"\{([^{}:]+):[^{}]*\}", r"{\1}", p)
    p = re.sub(r"/{2,}", "/", p)
    return p.rstrip("/") or "/"


def join(*ps: str) -> str:
    return "/" + "/".join(s.strip("/") for s in ps if s and s.strip("/"))


def _entry(rel: str, line: int, lang: str, fw: str, method: str, path: str, handler: str, guards: List[Optional[Dict]],
           public: Optional[str] = None, handler_file: Optional[str] = None) -> Dict:
    gs, seen = [], set()
    for g in guards:
        if g and (g["name"], g["via"]) not in seen:
            seen.add((g["name"], g["via"]))
            gs.append(g)
    p = norm_path(path)
    m = method.upper()
    e = {"file": rel, "line": line, "kind": "http-route", "language": lang, "framework": fw, "method": m, "methods": [m], "route_path": p,
         "path": p, "function": handler, "handler": handler, "guards": gs, "authenticated_by": sorted({g["name"] for g in gs}),
         "public": public, "basis": "lexical", "decorators": []}
    if handler_file and handler_file != rel:
        e["handler_file"] = handler_file
    return e


def _lang_of(rel: str) -> str:
    return "typescript" if rel.endswith((".ts", ".tsx")) else "javascript"


# ----------------------------------------------------------------------------------------------------------------- route patterns
def _pat_rx(pat: str) -> Optional[re.Pattern]:
    """Our own regex for a route pattern of the target (never the target's regex itself): Spring ant (**, *, {x}), Next.js (:x*, :x),
    an anchored regex (^literal prefix: Symfony access_control, regexMatchers) and the Next.js look-ahead form '/((?!a|b).*)'."""
    pat = pat.strip()
    if "(?!" in pat:
        m = re.search(r"\(\?!([^)]*)\)", pat)
        alts = [a.strip("/") for a in (m.group(1).split("|") if m else []) if a.strip("/")]
        return re.compile("/(?!" + "|".join(re.escape(a) for a in alts) + ").*") if alts else None
    if pat.startswith("^"):
        lit = re.match(r"[\w/\-.]*", pat[1:].replace("\\/", "/")).group(0).rstrip("/")
        return re.compile(re.escape(lit) + r"(?:/.*)?") if lit else re.compile("/.*")
    out, i = [], 0
    while i < len(pat):
        if pat.startswith("/**", i):
            out.append(r"(?:/.*)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif re.match(r"/:\w+", pat[i:]):
            m = re.match(r"/:(\w+)([*+?]?)", pat[i:])
            out.append({"*": r"(?:/.*)?", "+": r"/.+", "?": r"(?:/[^/]+)?"}.get(m.group(2), r"/[^/]+"))
            i += len(m.group(0))
        elif pat[i] == "{" and "}" in pat[i:]:
            i = pat.index("}", i) + 1
            out.append("[^/]+")
        else:
            out.append("/" if pat[i] == "/" else re.escape(pat[i]))
            i += 1
    if sum(t in ("[^/]*", ".*", ".+", "[^/]+", r"(?:/.*)?", r"/.+", r"/[^/]+", r"(?:/[^/]+)?") for t in out) > 3:
        lit = re.match(r"[\w/\-.]*", pat).group(0).rstrip("/")          # many wildcards: literal prefix only (bounded matching cost)
        return re.compile(re.escape(lit) + r"(?:/.*)?") if lit else re.compile("/.*")
    body = "".join(out)
    return re.compile(body[:-1] if body.endswith("/") and len(body) > 1 else (body or "/"))


def _pmatch(rx: Optional[re.Pattern], path: str) -> bool:
    return bool(rx and len(path) <= 300 and rx.fullmatch(path))


def _public_lists(src: Src) -> List[Dict]:
    """Arrays/sets/maps of route paths in variables named like a public/allow list (e.g. PUBLIC_ROUTES = ['/login', '/health'])."""
    out = []
    for m in ASSIGN_LIST.finditer(src.code):
        if not PUBLIC_VAR.search(m.group(1)):
            continue
        cl = src.match.get(m.start(2))
        if cl is None:
            continue
        raw = [s for s in src.strings(m.start(2), cl) if s.startswith("/")][:50]
        if raw:
            out.append({"name": m.group(1).lstrip("$"), "at": src.at(m.start()), "paths": raw, "rx": [_pat_rx(s) for s in raw]})
    return out


# ----------------------------------------------------------------------------------------------------------------- JavaScript / TypeScript
JS_VERBS = {"get", "post", "put", "delete", "patch", "all", "head", "options", "del"}
JS_CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|delete|patch|all|head|options|del|use|addHook|route)\s*\(")
JS_CHAIN = re.compile(r"\s*\.\s*(get|post|put|delete|patch|all|head|options)\s*\(")
JS_INIT = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:new\s+)?(?:express\s*\.\s*Router|Router|express|fastify|Fastify|"
                     r"Koa|KoaRouter|Hono|require\s*\(\s*\x02\d+\x03\s*\)\s*(?:\.\s*Router)?)\s*\(")
JS_REGISTER = re.compile(r"\bregister\s*\(\s*(?:async\s*)?(?:function\s*\w*\s*)?\(\s*([A-Za-z_$][\w$]*)")
JS_HOOKS = {"onRequest", "preHandler", "preValidation", "preParsing"}


def _js_names(src: Src, a: int, b: int) -> List[Tuple[str, int]]:
    """Expression names in a span that are not object keys (fastify options, arrays of middleware, wrapper calls)."""
    out = []
    for m in NAME_RX.finditer(src.code, a, b):
        tail = src.code[m.end():m.end() + 3].lstrip()
        if (tail.startswith(":") and not tail.startswith("::")) or (m.start() > 0 and src.code[m.start() - 1] in ".$"):
            continue
        out.append((m.group(0), m.start()))
    return out


def _js_guards(src: Src, spans, via: str, skip=()) -> List[Dict]:
    return [g for a, b in spans for n, p in _js_names(src, a, b) if n not in skip for g in [_g(n, via, src.at(p))] if g]


def _js_named_body(src: Src, name: str) -> Optional[Tuple[int, int]]:
    if not re.fullmatch(r"[A-Za-z_$][\w$]*", name or ""):
        return None
    m = re.search(r"(?:function\s*\*?\s*" + re.escape(name) + r"\s*\(|(?<![\w$.])" + re.escape(name) + r"\s*[:=]\s*(?:async\s+)?(?:function\b[^(]{0,200})?\()",
                  src.code)
    return src.body_after(m.end() - 1) if m else None


def _js(src: Src, ctx: Dict) -> List[Dict]:
    code = src.code
    routers = {m.group(1) for m in JS_INIT.finditer(code)}
    hosts = {"app", "router", "server", "fastify", "instance", "routes"} | routers | {m.group(1) for m in JS_REGISTER.finditer(code)}
    uses: List[Dict] = []
    mounts: Dict[str, List[Dict]] = {}
    pending: List[Dict] = []

    def active(h: str, p: int, path: str) -> List[Dict]:
        return [dict(g, via="router-level") for u in uses if u["host"] == h and u["start"] < p < u["end"] and path.startswith(u["prefix"])
                for g in u["guards"]]

    for m in JS_CALL.finditer(code):
        host, verb = m.group(1), m.group(2)
        if not (host in hosts or re.search(r"(?i)(?:router|app|server)$", host)):
            continue
        parts, cl = src.args(m.end() - 1)
        if cl < 0 or not parts:
            continue
        first = src.str_at(*parts[0])
        if verb == "use":
            prefix = norm_path(first) if first and first.startswith("/") else ""
            rest = parts[1:] if first is not None else parts
            gs = _js_guards(src, rest, "router-level", routers)
            for a, b in rest:
                if code[a:b].strip() in routers:
                    mounts.setdefault(code[a:b].strip(), []).append({"prefix": prefix, "guards": gs + active(host, m.start(), prefix or "/")})
            if gs:
                uses.append({"host": host, "start": m.start(), "end": src.block_end(m.start()), "prefix": prefix, "guards": gs})
        elif verb == "addHook":
            gs = _js_guards(src, parts[1:], "router-level") if first in JS_HOOKS else []
            if gs:
                uses.append({"host": host, "start": m.start(), "end": src.block_end(m.start()), "prefix": "", "guards": gs})
        elif verb == "route" and first is not None:                       # express app.route('/p').get(mw, h).post(h)
            j = cl + 1
            while True:
                c = JS_CHAIN.match(code, j)
                ps, cc = src.args(c.end() - 1) if c else ([], -1)
                if cc < 0 or not ps:
                    break
                pending.append({"host": host, "pos": c.start(1), "verb": c.group(1), "path": first, "mids": ps[:-1], "last": ps[-1]})
                j = cc + 1
        elif verb == "route" and code[parts[0][0]:parts[0][1]].strip().startswith("{"):   # fastify.route({method, url, preHandler, handler})
            a, b = parts[0]
            obj = code[a:b]
            um = re.search(r"\burl\s*:\s*\x02(\d+)\x03", obj)
            if not um:
                continue
            ms = re.search(r"\bmethod\s*:\s*(\x02\d+\x03|\[[^\]]*\])", obj)
            hm = re.search(r"\bhandler\s*:\s*([A-Za-z_$][\w$.]*)", obj)
            hooks = [g for hk in re.finditer(r"\b(?:onRequest|preHandler|preValidation|preParsing)\s*:\s*", obj)
                     for g in _js_guards(src, [(a + hk.end(), min(b, a + hk.end() + 300))], "middleware")]
            for meth in ([src.strs[int(x)] for x in STR.findall(ms.group(1))] if ms else []) or ["ANY"]:
                pending.append({"host": host, "pos": m.start(), "verb": meth.lower(), "path": src.strs[int(um.group(1))], "mids": [], "last": (a, b),
                                "extra": hooks, "hname": hm.group(1) if hm else "<inline>"})
        elif verb in JS_VERBS and first is not None and (first.startswith("/") or first == "*") and len(parts) >= 2:
            pending.append({"host": host, "pos": m.start(), "verb": verb, "path": first, "mids": parts[1:-1], "last": parts[-1]})

    out = []
    for it in pending:
        guards = _js_guards(src, it["mids"], "middleware") + it.get("extra", [])
        a, b = it["last"]
        hname = it.get("hname")
        if hname is not None:
            body = (a, b) if hname == "<inline>" else _js_named_body(src, hname)
        elif code[a:b].lstrip().startswith(("function", "async")) or "=>" in code[a:b]:
            hname, body = "<inline>", (a, b)
        else:
            nm = NAME_RX.match(code[a:b].strip())
            hname = re.sub(r"\s+", "", nm.group(0)) if nm else code[a:b].strip()[:60]
            guards += [g for w, _ in calls(code, a, b) for g in [_g(w, "wrapper", src.at(a))] if g]
            body = _js_named_body(src, hname)
        if body:
            guards += explicit_checks(src, *body)
        verb = {"all": "ANY", "del": "DELETE"}.get(it["verb"], it["verb"])
        for mt in mounts.get(it["host"]) or [{"prefix": "", "guards": []}]:
            gs = guards + active(it["host"], it["pos"], norm_path(it["path"])) + [dict(g, via="mounted-router-level") for g in mt["guards"]]
            out.append(_entry(src.rel, src.line(it["pos"]), _lang_of(src.rel), "express/koa/fastify", verb, join(mt["prefix"], it["path"]),
                              hname, gs))
    return out + _next(src, ctx)


def _next(src: Src, ctx: Dict) -> List[Dict]:
    rel, code, out = src.rel, src.code, []
    lang = _lang_of(rel)
    m = re.search(r"(?:^|/)app((?:/[^/]+)*?)/route\.(?:js|jsx|ts|tsx|mjs)$", rel)
    if m:
        segs = [s for s in m.group(1).split("/") if s and not (s.startswith("(") and s.endswith(")")) and not s.startswith("@")]
        path = "/" + "/".join(segs)
        for f in re.finditer(r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(", code):
            body = src.body_after(src.match.get(f.end() - 1, f.end()))
            out.append(_entry(rel, src.line(f.start()), lang, "next.js app router", f.group(1), path, f.group(1), explicit_checks(src, *body) if body else []))
        for f in re.finditer(r"\bexport\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=\s*", code):
            nxt = re.compile(r"\bexport\b").search(code, f.end())
            w = CALL_RX.match(code, f.end())
            gs = [_g(w.group(1), "wrapper", src.at(f.start()))] if w else []
            out.append(_entry(rel, src.line(f.start()), lang, "next.js app router", f.group(1), path, f.group(1),
                              gs + explicit_checks(src, f.end(), nxt.start() if nxt else len(code))))
        hm = re.search(r"\bexport\s+const\s*\{([^}]*)\}\s*=\s*([A-Za-z_$][\w$.]*)", code)
        if hm:
            for verb in re.findall(r"\b(GET|POST)\b", hm.group(1)):
                out.append(_entry(rel, src.line(hm.start()), lang, "next.js app router", verb, path, verb, [],
                                  public=f"authentication library route handlers ({hm.group(2)}) at {src.at(hm.start())}"))
    m = re.search(r"(?:^|/)pages/api/(.*)\.(?:js|jsx|ts|tsx)$", rel)
    d = re.search(r"\bexport\s+default\s+", code) if m else None
    if d:
        path = "/api/" + re.sub(r"(?:^|/)index$", "", m.group(1))
        gs, hname, body = [], "default", None
        fn = re.compile(r"(?:async\s+)?function\b[^(]*\(").match(code, d.end())
        w = CALL_RX.match(code, d.end())
        if fn:
            body = src.body_after(src.match.get(fn.end() - 1, fn.end()))
        elif w:
            gs.append(_g(w.group(1), "wrapper", src.at(d.start())))
            inner = NAME_RX.match(code, w.end())
            hname = inner.group(0) if inner else "default"
            body = _js_named_body(src, hname)
        else:
            nm = NAME_RX.match(code, d.end())
            hname = nm.group(0) if nm else "default"
            body = _js_named_body(src, hname)
        out.append(_entry(rel, src.line(d.start()), lang, "next.js pages/api", "ANY", path, hname, gs + (explicit_checks(src, *body) if body else [])))
    if re.fullmatch(r"(?:src/)?middleware\.(?:js|ts|mjs)", rel):
        exported = re.findall(r"\bexport\s+(?:default\s+|\{\s*)(" + NAME + ")", code)
        guarded = bool(explicit_checks(src, 0, len(code))) or any(classify(n) for n in exported) or \
            any(re.search(r"login|signin|sign-in", s, re.I) for s in src.strings(0, len(code)))
        if guarded:
            mm = re.search(r"\bmatcher\s*:\s*(\x02\d+\x03|\[[^\]]*\])", code)
            pats = [src.strs[int(x)] for x in STR.findall(mm.group(1))] if mm else ["/:path*"]
            ctx["rules"].append({"langs": {"javascript", "typescript"}, "group": "next", "first_match": False, "name": "next.js middleware",
                                 "effect": "authentication", "at": src.at(mm.start() if mm else 0), "rx": [_pat_rx(p) for p in pats], "method": None})
    return out


# ----------------------------------------------------------------------------------------------------------------- Go
GO_VERB = re.compile(r"\.\s*(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|Get|Post|Put|Delete|Patch|Head|Options|Use|Route)\s*\(")
GO_GROUP = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\s*\.\s*Group\s*\(")
GO_NOT_MW = {"http.HandlerFunc", "http.StripPrefix", "http.TimeoutHandler"}


def _go_receiver(src: Src, dot: int) -> Tuple[str, List[Tuple[int, int]]]:
    """Base receiver name before '.Verb(' and the argument spans of any '.With(...)' in the chain (chi)."""
    code, j, withs = src.code, dot - 1, []
    for _ in range(8):
        while j >= 0 and code[j].isspace():
            j -= 1
        if j < 0:
            break
        if code[j] != ")":
            nm = re.search(r"([A-Za-z_]\w*)$", code[max(0, j - 80):j + 1])
            return (nm.group(1) if nm else ""), withs
        o = src.rmatch.get(j)
        nm = re.search(r"([A-Za-z_]\w*)\s*$", code[max(0, o - 80):o]) if o is not None else None
        if not nm:
            break
        if nm.group(1) == "With":
            withs += src.args(o)[0]
        j = o - len(nm.group(0)) - 1
        while j >= 0 and code[j].isspace():
            j -= 1
        if j < 0 or code[j] != ".":
            return nm.group(1), withs
        j -= 1
    return "", withs


def _go_body(src: Src, name: str) -> Optional[Tuple[int, int]]:
    if not re.fullmatch(r"[A-Za-z_]\w*", name or ""):
        return None
    m = re.search(r"\bfunc\s+(?:\([^)]{0,200}\)\s*)?" + re.escape(name) + r"\s*\(", src.code)
    cl = src.match.get(m.end() - 1) if m else None
    return src.body_after(cl + 1, 400) if cl else None


def _go_mw(src: Src, spans) -> List[Tuple[str, int]]:
    return [(re.sub(r"\(.*", "", src.code[a:b].strip(), flags=re.S), a) for a, b in spans]


def _go(src: Src, ctx: Dict) -> List[Dict]:
    """Pre-pass: router-level Use (brace-scoped per receiver), chi Route prefixes, gin/echo group variables; then one route pass."""
    code = src.code
    imps = " ".join(s for s in src.strs if "/" in s)
    fw = "echo" if "labstack/echo" in imps else "gin" if "gin-gonic/gin" in imps else "chi" if "go-chi/chi" in imps else \
        "gorilla/mux" if "gorilla/mux" in imps else "net/http"
    uses: List[Dict] = []
    scopes: List[Dict] = []
    groups: Dict[str, Dict] = {}
    for m in GO_VERB.finditer(code):
        if m.group(1) not in ("Use", "Route"):
            continue
        host, _ = _go_receiver(src, m.start())
        parts, cl = src.args(m.end() - 1)
        if cl < 0:
            continue
        if m.group(1) == "Use":
            gs = [g for n, p in _go_mw(src, parts) for g in [_g(n, "router-level", src.at(p))] if g]
            if gs:
                uses.append({"host": host, "start": m.start(), "end": src.block_end(m.start()), "guards": gs})
        else:
            p0 = src.str_at(*parts[0]) if parts else None
            blk = src.body_after(parts[1][0]) if len(parts) > 1 else None
            if p0 is not None and blk:
                scopes.append({"start": blk[0], "end": blk[1], "prefix": p0})

    def active(h: str, p: int) -> List[Dict]:
        return [g for u in uses if u["host"] == h and u["start"] < p < u["end"] for g in u["guards"]]

    for gm in GO_GROUP.finditer(code):
        parts, cl = src.args(gm.end() - 1)
        if cl < 0 or not parts:
            continue
        par = groups.get(gm.group(2), {"prefix": "", "guards": []})
        gs = [g for n, p in _go_mw(src, parts[1:]) for g in [_g(n, "router-level", src.at(p))] if g]
        groups[gm.group(1)] = {"prefix": join(par["prefix"], src.str_at(*parts[0]) or ""), "guards": par["guards"] + active(gm.group(2), gm.start()) + gs}

    out = []
    for m in GO_VERB.finditer(code):
        verb = m.group(1)
        if verb in ("Use", "Route"):
            continue
        host, withs = _go_receiver(src, m.start())
        parts, cl = src.args(m.end() - 1)
        path = src.str_at(*parts[0]) if parts else None
        if cl < 0 or path is None or len(parts) < 2:
            continue
        if verb in ("HandleFunc", "Handle"):
            mm = re.match(r"([A-Z]+)\s+(/.*)", path)
            method, path = (mm.group(1), mm.group(2)) if mm else ("ANY", path)
            ch = re.compile(r"\s*\.\s*Methods\s*\(").match(code, cl + 1)
            if ch:
                ms = src.strings(ch.end(), src.match.get(ch.end() - 1, ch.end()))
                method = ms[0] if ms else method
            a, b = parts[1]
            called = [re.sub(r"\s+", "", c) for c, _ in calls(code, a, b)]
            plain = [re.sub(r"\s+", "", n.group(0)) for n in NAME_RX.finditer(code, a, b)]
            plain = [n for n in plain if n not in called]
            handler = plain[-1] if plain else (called[-1] if called else "?")
            mids = [(c, a) for c in called if c not in GO_NOT_MW]
            body = _go_body(src, handler.split(".")[-1])
        else:
            method = "ANY" if verb == "Any" else verb.upper()
            hspan, mspans = (parts[1], parts[2:]) if fw == "echo" or verb in ("Get", "Post", "Put", "Delete", "Patch", "Head", "Options") \
                else (parts[-1], parts[1:-1])
            handler = re.sub(r"\s+", "", code[hspan[0]:hspan[1]])[:80]
            inline = handler.startswith("func(")
            handler = "<inline>" if inline else handler
            mids = _go_mw(src, mspans)
            body = src.body_after(hspan[0], 400) if inline else _go_body(src, handler.split(".")[-1])
        mids += _go_mw(src, withs)
        grp = groups.get(host, {"prefix": "", "guards": []})
        guards = [_g(n, "middleware", src.at(p)) for n, p in mids]
        guards += [dict(g, via="router-level") for g in grp["guards"] + active(host, m.start())]
        if body:
            guards += explicit_checks(src, *body)
        full = join(grp["prefix"], *[s["prefix"] for s in scopes if s["start"] < m.start() < s["end"]], path)
        out.append(_entry(src.rel, src.line(m.start()), "go", fw, method, full, handler, guards))
    return out


# ----------------------------------------------------------------------------------------------------------------- Java (Spring)
JAVA_MAP = re.compile(r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b")
JAVA_SECURITY = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed"}
SPRING_RULE = re.compile(r"\b(requestMatchers|antMatchers|mvcMatchers|regexMatchers|anyRequest)\s*\(")
SPRING_EFFECT = re.compile(r"\s*\.\s*(permitAll|anonymous|authenticated|fullyAuthenticated|rememberMe|hasRole|hasAnyRole|hasAuthority|"
                           r"hasAnyAuthority|access|denyAll|hasIpAddress)\b")


def _annots(src: Src, a: int, b: int, at: str = "@") -> List[Tuple[str, Optional[Tuple[int, int]], int]]:
    out = []
    rx = re.compile(r"@([A-Za-z_][\w.]*)" if at == "@" else r"#\[\s*\\?([A-Za-z_][\w\\]*)")
    for m in rx.finditer(src.code, a, b):
        j = m.end()
        while j < b and src.code[j] in " \t\n":
            j += 1
        span = (j + 1, src.match[j]) if j < b and src.code[j] == "(" and j in src.match else None
        out.append((m.group(1).split(".")[-1].split("\\")[-1], span, m.start()))
    return out


def _sec_annot(src: Src, name: str, span, pos: int, via: str) -> Tuple[Optional[Dict], Optional[str]]:
    """(guard, public reason) for one annotation/attribute."""
    txt = " ".join(src.strings(*span)) if span else ""
    at = src.at(pos)
    if name.lower() in PUBLIC_MARK:
        return None, f"@{name} at {at}"
    if name in JAVA_SECURITY or name in ("IsGranted", "Security"):
        if re.search(r"permitAll|PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY", txt):
            return None, f"{name}({txt[:60]}) at {at}"
        authn = re.fullmatch(r"\s*(?:isAuthenticated\(\)|isFullyAuthenticated\(\)|IS_AUTHENTICATED\w*|is_granted\(\s*'IS_AUTHENTICATED\w*'\s*\))\s*", txt)
        return {"name": f"{name}({txt[:60]})" if txt else name, "class": "authentication" if authn else "authorization", "via": via, "at": at}, None
    return _g(name, via, at), None


def _java(src: Src, ctx: Dict) -> List[Dict]:
    code = src.code
    for m in SPRING_RULE.finditer(code):
        parts, cl = src.args(m.end() - 1)
        em = SPRING_EFFECT.match(code, cl + 1) if cl >= 0 else None
        if not em:
            continue
        pats = src.strings(m.end(), cl) or (["/**"] if m.group(1) == "anyRequest" else [])
        if m.group(1) == "regexMatchers":
            pats = [p if p.startswith("^") else "^" + p for p in pats]
        eff = em.group(1)
        effect = "public" if eff in ("permitAll", "anonymous") else "authentication" if eff in ("authenticated", "fullyAuthenticated", "rememberMe") \
            else "authorization"
        if m.group(1) == "anyRequest" and effect == "public":
            effect = "default-permit"            # a catch-all default is not a per-route public-by-design decision
        meths = {x.upper() for x in re.findall(r"HttpMethod\s*\.\s*(\w+)", code[m.end():cl])}
        ctx["rules"].append({"langs": {"java"}, "group": "spring", "first_match": True, "name": f"{m.group(1)}(...).{eff}()", "effect": effect,
                             "at": src.at(m.start()), "rx": [_pat_rx(p) for p in pats], "method": meths or None})
    cm = re.search(r"\bclass\s+(\w+)", code)
    if not cm or not re.search(r"@(?:Rest)?Controller\b", code):
        return []
    cls_ann = _annots(src, src.run_start(cm.start()), cm.start())
    prefix, cls_guards, cls_public = "", [], None
    for name, span, pos in cls_ann:
        if name == "RequestMapping" and span:
            prefix = (_java_paths(src, span) or [""])[0]
        else:
            g, pub = _sec_annot(src, name, span, pos, "class-annotation")
            cls_guards += [g] if g else []
            cls_public = cls_public or pub
    out = []
    for m in JAVA_MAP.finditer(code):
        if m.start() < cm.start():
            continue
        a, end = src.run_start(m.start()), src.run_end(m.start())
        if end < 0:
            continue
        names = [x for x in re.finditer(r"(?<![@\w.])([A-Za-z_]\w*)\s*\(", code[a:end])]
        if not names:
            continue
        mname = names[-1].group(1)
        guards, public = list(cls_guards), cls_public
        paths, methods = [""], ["ANY"]
        for name, span, pos in _annots(src, a, end):
            if name.endswith("Mapping"):
                if span:
                    paths = _java_paths(src, span) or [""]
                if name == "RequestMapping":
                    rm = re.findall(r"RequestMethod\s*\.\s*(\w+)", code[span[0]:span[1]]) if span else []
                    methods = rm or ["ANY"]
                else:
                    methods = [name[:-7].upper()]
            else:
                g, pub = _sec_annot(src, name, span, pos, "annotation")
                guards += [g] if g else []
                public = pub or public
        body = (end, src.match.get(end, end)) if code[end] == "{" else None
        guards += explicit_checks(src, a, body[1] if body else end)
        for p in paths[:8]:
            for meth in methods:
                out.append(_entry(src.rel, src.line(m.start()), "java", "spring", meth, join(prefix, p), mname, guards, public=public))
    return out


def _java_paths(src: Src, span) -> List[str]:
    txt = src.code[span[0]:span[1]]
    km = re.search(r"\b(?:value|path)\s*=\s*", txt)
    if km:
        j = span[0] + km.end()
        v = src.code[j:]
        if v.startswith("{"):
            return src.strings(j, src.match.get(j, j))
        s = STR.match(v)
        return [src.strs[int(s.group(1))]] if s else []
    first = STR.match(txt.strip())
    if first:
        return [src.strs[int(first.group(1))]]
    if txt.strip().startswith("{"):
        j = span[0] + txt.index("{")
        return src.strings(j, src.match.get(j, j))
    return []


# ----------------------------------------------------------------------------------------------------------------- PHP (Laravel, Symfony)
PHP_CHAIN = re.compile(r"\s*(?:::|->)\s*([A-Za-z_]\w*)\s*\(")
LARAVEL_VERBS = {"get", "post", "put", "patch", "delete", "options", "any", "match"}
LARAVEL_RES = {"index": ("GET", ""), "create": ("GET", "/create"), "store": ("POST", ""), "show": ("GET", "/{id}"), "edit": ("GET", "/{id}/edit"),
               "update": ("PUT", "/{id}"), "destroy": ("DELETE", "/{id}")}


def _php_mw_guards(names: List[str], via: str, at: str) -> Tuple[List[Dict], Optional[str]]:
    gs, pub = [], None
    for n in names:
        base = n.split(":")[0]
        if base.lower() in PUBLIC_MARK:
            pub = f"middleware('{n}') at {at}"
            continue
        c = classify(base)
        if c:
            gs.append({"name": n, "class": "authorization" if base in ("can", "role", "permission") or c == "authorization" else c, "via": via, "at": at})
    return gs, pub


def _php_controller(src: Src, ctx: Dict) -> None:
    code = src.code
    cm = re.search(r"\bclass\s+(\w+)(?:\s+extends\s+([\w\\]+))?", code)
    if not cm or not cm.group(1).endswith("Controller"):
        return
    info = {"file": src.rel, "mw": [], "methods": {}}
    for m in re.finditer(r"\$this\s*->\s*middleware\s*\(", code):
        parts, cl = src.args(m.end() - 1)
        if cl < 0:
            continue
        only = exc = None
        for c in PHP_CHAIN.finditer(code, cl + 1):
            if c.start() != cl + 1 and code[cl + 1:c.start()].strip():
                break
            o = c.end() - 1
            vals = set(src.strings(o, src.match.get(o, o)))
            only, exc = (vals, exc) if c.group(1) == "only" else (only, vals) if c.group(1) == "except" else (only, exc)
            cl = src.match.get(o, o)
        for n in src.strings(m.end(), src.match.get(m.end() - 1, m.end())):
            info["mw"].append({"name": n, "only": only, "except": exc, "at": src.at(m.start())})
    for m in re.finditer(r"\bnew\s+(?:\\?[\w\\]*\\)?Middleware\s*\(", code):
        parts, cl = src.args(m.end() - 1)
        if not parts:
            continue
        name = src.str_at(*parts[0])
        txt = code[m.end():cl]
        only = set(src.strings(m.end() + txt.index("only"), cl)) if re.search(r"\bonly\s*:", txt) else None
        exc = set(src.strings(m.end() + txt.index("except"), cl)) if re.search(r"\bexcept\s*:", txt) else None
        if name:
            info["mw"].append({"name": name, "only": only, "except": exc, "at": src.at(m.start())})
    mf = re.search(r"\bfunction\s+middleware\s*\(\s*\)", code)
    if mf:
        blk = src.body_after(mf.end())
        if blk:
            inner = [(mm.start(), src.match.get(mm.end() - 1, mm.end())) for mm in re.finditer(r"\bMiddleware\s*\(", code[:blk[1]]) if mm.start() > blk[0]]
            for s in STR.finditer(code, blk[0], blk[1]):
                if not any(x <= s.start() <= y for x, y in inner):
                    info["mw"].append({"name": src.strs[int(s.group(1))], "only": None, "except": None, "at": src.at(s.start())})
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", code):
        cl = src.match.get(m.end() - 1)
        body = src.body_after(cl + 1, 300) if cl else None
        info["methods"][m.group(1)] = (src.line(m.start()), explicit_checks(src, *body) if body else [])
    ctx["php_ctrls"][cm.group(1)] = info


def _laravel(src: Src, ctx: Dict) -> List[Dict]:
    code, out, scopes = src.code, [], []
    chains = []
    for m in re.finditer(r"(?<![\w\\$])\\?(?:Illuminate\\Support\\Facades\\)?Route(?=\s*::)", code):
        calls, j = [], m.end()
        while True:
            c = PHP_CHAIN.match(code, j)
            cl = src.match.get(c.end() - 1, -1) if c else -1
            if cl < 0:
                break
            calls.append((c.group(1), c.end() - 1, cl))
            j = cl + 1
        if calls:
            chains.append((m.start(), calls))
    for pos, calls in chains:                                   # groups first: their scopes cover routes that come later in the text
        grp = next((c for c in calls if c[0] == "group"), None)
        if not grp:
            continue
        mw, pfx, without = [], "", []
        for name, o, cl in calls:
            if name == "middleware":
                mw += src.strings(o, cl)
            elif name == "prefix":
                pfx = (src.strings(o, cl) or [""])[0]
            elif name == "withoutMiddleware":
                without += src.strings(o, cl)
        parts, _ = src.args(grp[1])
        if parts and code[parts[0][0]:parts[0][1]].strip().startswith("["):
            arr = code[parts[0][0]:parts[0][1]]
            for km in re.finditer(r"\x02(\d+)\x03\s*=>\s*(\x02\d+\x03|\[[^\]]*\])", arr):
                vals = [src.strs[int(x)] for x in STR.findall(km.group(2))]
                key = src.strs[int(km.group(1))]
                mw += vals if key == "middleware" else []
                pfx = vals[0] if key == "prefix" and vals else pfx
        blk = src.body_after(parts[-1][0]) if parts else None
        if blk:
            at = src.at(pos)
            gs, pub = _php_mw_guards(mw, "router-level", at)
            scopes.append({"start": blk[0], "end": blk[1], "prefix": pfx, "guards": gs, "public": pub, "without": without, "at": at})
    for pos, calls in chains:
        verb, o, cl = calls[0]
        if verb not in LARAVEL_VERBS and verb not in ("resource", "apiResource"):
            continue
        at = src.at(pos)
        sc = [s for s in scopes if s["start"] < pos < s["end"]]
        mw, without, extra = [], [w for s in sc for w in s["without"]], []
        for name, oo, cc in calls[1:]:
            if name == "middleware":
                mw += src.strings(oo, cc)
            elif name == "withoutMiddleware":
                without += src.strings(oo, cc)
            elif name == "can":
                extra.append({"name": "can(" + ",".join(src.strings(oo, cc)) + ")", "class": "authorization", "via": "middleware", "at": at})
        gs, pub = _php_mw_guards(mw, "middleware", at)
        gs = [dict(g) for s in sc for g in s["guards"]] + gs + extra
        pub = pub or next((s["public"] for s in sc if s["public"]), None)
        removed = [w for w in without if classify(w.split(":")[0])]
        gs = [g for g in gs if g["name"].split(":")[0] not in {w.split(":")[0] for w in removed}]
        if removed:
            pub = pub or f"withoutMiddleware('{removed[0]}') at {at}"
        pfx = join(*[s["prefix"] for s in sc])
        parts, _ = src.args(o)
        if verb in ("resource", "apiResource"):
            base = src.str_at(*parts[0]) if parts else None
            ctrl = re.match(r"\s*\\?([\w\\]+)\s*::\s*class", code[parts[1][0]:parts[1][1]]) if len(parts) > 1 else None
            if base is None:
                continue
            acts = [a for a in LARAVEL_RES if verb == "resource" or a not in ("create", "edit")]
            for name, oo, cc in calls[1:]:
                vals = set(src.strings(oo, cc))
                acts = [a for a in acts if a in vals] if name == "only" else [a for a in acts if a not in vals] if name == "except" else acts
            for a in acts:
                meth, suffix = LARAVEL_RES[a]
                out.append(_laravel_entry(src, ctx, pos, meth, join(pfx, base) + suffix, (ctrl.group(1).split("\\")[-1] if ctrl else "?"), a, gs, pub))
            continue
        if verb == "match":
            meths = [x.upper() for x in src.strings(*parts[0])] if parts else []
            parts = parts[1:]
        else:
            meths = ["ANY" if verb == "any" else verb.upper()]
        path = src.str_at(*parts[0]) if parts else None
        if path is None:
            continue
        ctrl, act, closure = "?", "?", None
        if len(parts) > 1:
            a, b = parts[1]
            t = code[a:b]
            cm = re.search(r"\\?([\w\\]+)\s*::\s*class", t)
            ss = src.strings(a, b)
            if cm:
                ctrl, act = cm.group(1).split("\\")[-1], (ss[0] if ss else "__invoke")
            elif ss and "@" in ss[0]:
                ctrl, act = ss[0].split("\\")[-1].split("@", 1)
            elif re.search(r"\bfunction\b|\bfn\b", t):
                closure = (a, b)
        for meth in meths:
            if closure:
                out.append(_entry(src.rel, src.line(pos), "php", "laravel", meth, join(pfx, path), "<closure>", gs + explicit_checks(src, *closure), pub))
            else:
                out.append(_laravel_entry(src, ctx, pos, meth, join(pfx, path), ctrl, act, gs, pub))
    return out


def _laravel_entry(src, ctx, pos, meth, path, ctrl, act, gs, pub) -> Dict:
    info = ctx["php_ctrls"].get(ctrl)
    gs = list(gs)
    hfile = None
    if info:
        hfile = info["file"]
        for mw in info["mw"]:
            if mw["except"] and act in mw["except"] and classify(mw["name"].split(":")[0]):
                pub = pub or f"controller middleware('{mw['name']}') excepts '{act}' at {mw['at']}"
            if (mw["only"] is None or act in mw["only"]) and not (mw["except"] and act in mw["except"]):
                g2, p2 = _php_mw_guards([mw["name"]], "controller-middleware", mw["at"])
                gs += g2
                pub = pub or p2
        gs += info["methods"].get(act, (0, []))[1]
    return _entry(src.rel, src.line(pos), "php", "laravel", meth, path, f"{ctrl}@{act}", gs, pub, handler_file=hfile)


def _symfony(src: Src, ctx: Dict) -> List[Dict]:
    code = src.code
    if "#[" not in code or not re.search(r"#\[\s*\\?(?:[\w\\]*\\)?Route\b", code):
        return []
    cm = re.search(r"\bclass\s+(\w+)", code)
    if not cm:
        return []
    prefix, cls_guards, cls_public = "", [], None
    for name, span, pos in _annots(src, src.run_start(cm.start()), cm.start(), at="#"):
        if name == "Route" and span:
            prefix = (src.strings(*span) or [""])[0]
        else:
            g, pub = _sec_annot(src, name, span, pos, "class-attribute")
            cls_guards += [g] if g else []
            cls_public = cls_public or pub
    out = []
    for fm in re.finditer(r"\bfunction\s+(\w+)\s*\(", code):
        if fm.start() < cm.start():
            continue
        a = src.run_start(fm.start())
        ann = _annots(src, a, fm.start(), at="#")
        route = [x for x in ann if x[0] == "Route" and x[1]]
        if not route:
            continue
        guards, public = list(cls_guards), cls_public
        for name, span, pos in ann:
            if name != "Route":
                g, pub = _sec_annot(src, name, span, pos, "attribute")
                guards += [g] if g else []
                public = pub or public
        cl = src.match.get(fm.end() - 1)
        body = src.body_after(cl + 1, 300) if cl else None
        if body:
            guards += explicit_checks(src, *body)
        _, span, pos = route[0]
        txt = code[span[0]:span[1]]
        pm = re.search(r"\bpath\s*:\s*\x02(\d+)\x03", txt)
        path = src.strs[int(pm.group(1))] if pm else (src.strings(*span) or [""])[0]
        mm = re.search(r"\bmethods\s*:\s*(\[[^\]]*\]|\x02\d+\x03)", txt)
        meths = [src.strs[int(x)] for x in STR.findall(mm.group(1))] if mm else ["ANY"]
        for meth in meths:
            out.append(_entry(src.rel, src.line(pos), "php", "symfony", meth, join(prefix, path), fm.group(1), guards, public=public))
    return out


def _symfony_yaml(root: str, rel: str, ctx: Dict) -> None:
    text = _read(root, rel)
    if not text or "access_control" not in text:
        return
    for i, ln in enumerate(text.splitlines(), 1):
        m = None if len(ln) > 500 else re.search(r"\{[^}]*\bpath:\s*['\"]?([^,'\"}\s]+)['\"]?[^}]*\broles:\s*\[?\s*['\"]?([A-Z_]+)", ln)
        if not m or ln.lstrip().startswith("#"):
            continue
        role = m.group(2)
        effect = "public" if role in ("PUBLIC_ACCESS", "IS_AUTHENTICATED_ANONYMOUSLY") else \
            "authentication" if role.startswith("IS_AUTHENTICATED") else "authorization"
        pat = m.group(1) if m.group(1).startswith("^") else "^" + m.group(1)
        ctx["rules"].append({"langs": {"php"}, "group": "symfony", "first_match": True, "name": f"access_control {m.group(1)} {role}", "effect": effect,
                             "at": f"{rel}:{i}", "rx": [_pat_rx(pat)], "method": None})


# ----------------------------------------------------------------------------------------------------------------- Ruby (Rails)
RB_EXPLICIT = re.compile(r"\b(authorize!?|authenticate_\w+!?|require_\w+!?|authorize_\w+!?|current_user|policy_scope|can\?|admin\?)")
RB_OPEN = re.compile(r"\bdo\s*(?:\|[^|]*\|)?\s*$")
RB_RES_ACTIONS = {"index": ("GET", ""), "new": ("GET", "/new"), "create": ("POST", ""), "show": ("GET", "/{id}"), "edit": ("GET", "/{id}/edit"),
                  "update": ("PATCH", "/{id}"), "destroy": ("DELETE", "/{id}")}


def _rb_list(src: Src, text: str, key: str) -> Optional[set]:
    m = re.search(r"\b" + key + r":\s*(\[[^\]]*\]|%[iw][\[(][^\])]*[\])]|:\w+[!?]?|\x02\d+\x03)", text)
    if not m:
        return None
    v = m.group(1)
    if v.startswith("%"):
        return set(re.findall(r"\w+[!?]?", v[3:-1]))
    return set(re.findall(r":(\w+[!?]?)", v)) | {src.strs[int(x)] for x in STR.findall(v)}


def _rb_controller(src: Src, ctx: Dict) -> None:
    lines = src.code.split("\n")
    info = None
    for i, ln in enumerate(lines, 1):
        m = re.match(r"\s*class\s+([\w:]+)\s*(?:<\s*([\w:]+))?", ln)
        if m and info is None:
            info = {"name": m.group(1), "parent": m.group(2), "file": src.rel, "before": [], "skip": [], "allow": [], "includes": [], "defs": {}}
            continue
        if info is None:
            continue
        at = f"{src.rel}:{i}"
        m = re.match(r"\s*(before_action|prepend_before_action|before_filter|skip_before_action|skip_before_filter)\s+(.*)$", ln)
        if m:
            head = re.split(r"\b(?:only|except|if|unless):", m.group(2))[0]
            for nm in re.findall(r":(\w+[!?]?)", head):
                f = {"name": nm, "only": _rb_list(src, m.group(2), "only"), "except": _rb_list(src, m.group(2), "except"), "at": at,
                     "conditional": bool(re.search(r"\b(?:if|unless):", m.group(2)))}
                info["skip" if m.group(1).startswith("skip") else "before"].append(f)
            continue
        m = re.match(r"\s*allow_unauthenticated_access\b(.*)$", ln)
        if m:
            info["allow"].append({"only": _rb_list(src, m.group(1), "only"), "except": _rb_list(src, m.group(1), "except"), "at": at})
            continue
        m = re.match(r"\s*include\s+([\w:]+)", ln)
        if m:
            info["includes"].append({"name": m.group(1), "at": at})
            continue
        m = re.match(r"(\s*)def\s+(?!self\.)(\w+[!?]?)", ln)
        if m:
            ind, body = len(m.group(1)), []
            for k in range(i, min(len(lines), i + 400)):
                t = lines[k]
                if t.strip() and len(t) - len(t.lstrip()) <= ind and re.match(r"\s*(?:end|def)\b", t):
                    break
                body.append((k + 1, t))
            gs = [_g(x.rstrip("?!") if x.endswith("?") else x, "explicit-check", f"{src.rel}:{k}", "authorization" if x in ("can?", "admin?") else None)
                  for k, t in body for x in RB_EXPLICIT.findall(t)]
            info["defs"][m.group(2)] = (i, [g for g in gs if g])
    if info:
        ctx["rb_ctrls"][re.sub(r"_controller\.rb$", "", src.rel.split("controllers/", 1)[-1])] = info
        ctx["rb_by_class"][info["name"]] = info
        ctx["rb_by_class"].setdefault(info["name"].split("::")[-1], info)


def _applies(f: Dict, action: str) -> bool:
    return (f.get("only") is None or action in f["only"]) and not (f.get("except") and action in f["except"])


def _rails_guards(ctx: Dict, info: Dict, action: str) -> Tuple[List[Dict], Optional[str]]:
    chain, c = [], info
    while c and c not in chain and len(chain) < 8:
        chain.append(c)
        par = c.get("parent")
        c = (ctx["rb_by_class"].get(par) or ctx["rb_by_class"].get(par.split("::")[-1])) if par else None
    guards, public = [], None
    skips = [s for k in chain for s in k["skip"] if _applies(s, action)]
    for k in reversed(chain):
        for f in k["before"]:
            if not _applies(f, action):
                if f.get("except") and action in f["except"] and classify(f["name"]):
                    public = public or f"before_action :{f['name']} except: :{action} at {f['at']}"
                continue
            sk = next((s for s in skips if s["name"] == f["name"]), None)
            if sk:
                public = public or (f"skip_before_action :{f['name']} at {sk['at']}" if classify(f["name"]) else None)
                continue
            g = _g(f["name"], "before_action" + (" (conditional)" if f["conditional"] else ""), f["at"])
            guards += [g] if g else []
        for inc in k["includes"]:
            g = _g(inc["name"], "include", inc["at"])
            guards += [g] if g else []
        for al in k["allow"]:
            if _applies(al, action):
                public = public or f"allow_unauthenticated_access at {al['at']}"
    return guards, public


def _rails(src: Src, ctx: Dict) -> List[Dict]:
    out: List[Dict] = []
    stack: List[Dict] = []
    root = {"abs": "", "module": "", "guards": [], "res": None}

    def emit(line: int, meth: str, path: str, ctrl: str, action: str, guards: List[Dict]) -> None:
        info = ctx["rb_ctrls"].get(ctrl)
        gs, pub, rel, ln = list(guards), None, src.rel, line
        if info:
            g2, pub = _rails_guards(ctx, info, action)
            gs += g2
            if action in info["defs"]:
                rel, ln = info["file"], info["defs"][action][0]
                gs += info["defs"][action][1]
        e = _entry(rel, ln, "ruby", "rails", meth, path, f"{ctrl}#{action}", gs, pub)
        e["route_at"] = f"{src.rel}:{line}"
        out.append(e)

    for i, ln in enumerate(src.code.split("\n"), 1):
        s = ln.strip()
        if not s:
            continue
        if re.match(r"end\b", s):
            if stack:
                stack.pop()
            continue
        cur = stack[-1] if stack else root
        opens = bool(RB_OPEN.search(s))
        strs = lambda t: [src.strs[int(x)] for x in STR.findall(t)]
        frame = dict(cur)
        m = re.match(r"namespace\s+:(\w+)", s)
        if m:
            frame.update(abs=cur["abs"] + "/" + m.group(1), module=cur["module"] + m.group(1) + "/", res=None)
        elif re.match(r"scope\b", s):
            pm = re.search(r"\bpath:\s*\x02(\d+)\x03", s) or STR.search(s.split(",")[0])
            mm = re.search(r"\bmodule:\s*\x02(\d+)\x03", s)
            frame.update(abs=cur["abs"] + ("/" + src.strs[int(pm.group(1))].strip("/") if pm else ""),
                         module=cur["module"] + (src.strs[int(mm.group(1))].strip("/") + "/" if mm else ""))
        elif re.match(r"(?:authenticate|authenticated)\b", s):
            frame.update(guards=cur["guards"] + [{"name": s.split(" do")[0][:60], "class": "authentication", "via": "router-level", "at": f"{src.rel}:{i}"}])
        elif re.match(r"(member|collection)\s+do\b", s) and cur["res"]:
            r = cur["res"]
            frame.update(abs=r["abs"] + ("/{id}" if s.startswith("member") and r["plural"] else ""))
        else:
            m = re.match(r"(resources|resource)\s+:(\w+)(.*)$", s)
            if m:
                plural, name, rest = m.group(1) == "resources", m.group(2), m.group(3)
                cm = re.search(r"\bcontroller:\s*(?:\x02(\d+)\x03|:(\w+))", rest)
                ctrl = cur["module"] + ((src.strs[int(cm.group(1))] if cm.group(1) else cm.group(2)) if cm else (name if plural else name + "s"))
                pm = re.search(r"\bpath:\s*\x02(\d+)\x03", rest)
                res_abs = cur["abs"] + "/" + (src.strs[int(pm.group(1))].strip("/") if pm else name)
                only, exc = _rb_list(src, rest, "only"), _rb_list(src, rest, "except")
                for act, (meth, suffix) in RB_RES_ACTIONS.items():
                    if (only is None or act in only) and not (exc and act in exc):
                        emit(i, meth, res_abs + (suffix if plural else suffix.replace("/{id}", "")), ctrl, act, cur["guards"])
                frame.update(abs=res_abs + ("/{%s_id}" % name.rstrip("s") if plural else ""), res={"ctrl": ctrl, "abs": res_abs, "plural": plural})
            else:
                m = re.match(r"(get|post|put|patch|delete|match|root)\b\s*(.*)$", s)
                if m:
                    verb, rest = m.group(1), m.group(2)
                    to = re.search(r"(?:\bto:|=>)\s*\x02(\d+)\x03", rest)
                    target = src.strs[int(to.group(1))] if to else (strs(rest)[0] if verb == "root" and strs(rest) else "")
                    sym = re.match(r":(\w+)", rest)
                    first = STR.match(rest)
                    if verb == "root":
                        path = cur["abs"] or "/"
                    elif sym:
                        path = cur["abs"] + "/" + sym.group(1)
                    elif first:
                        path = cur["abs"] + "/" + src.strs[int(first.group(1))].strip("/")
                    else:
                        path = None
                    if path is not None:
                        if "#" in target:
                            ctrl, act = target.split("#", 1)
                            ctrl = cur["module"] + ctrl
                        elif cur["res"]:
                            ctrl, act = cur["res"]["ctrl"], (sym.group(1) if sym else path.rstrip("/").split("/")[-1])
                        else:
                            ctrl, act = "?", "?"
                        via = _rb_list(src, rest, "via")
                        meths = [v.upper() for v in sorted(via)] if verb == "match" and via else ["GET" if verb in ("root", "match") else verb.upper()]
                        for meth in meths:
                            emit(i, meth, path, ctrl, act, cur["guards"])
        if opens:
            stack.append(frame)
        elif re.match(r"(?:if|unless|case|while|until|begin)\b", s):
            stack.append(dict(cur))
    return out


# ----------------------------------------------------------------------------------------------------------------- driver
def _read(root: str, rel: str) -> Optional[str]:
    try:
        with _io.open_regular(os.path.join(root, rel), "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_BYTES:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _finish(entries: List[Dict], ctx: Dict) -> None:
    """Router-level rules (first-match groups for Spring and Symfony), public route lists and conventional public paths."""
    for e in entries:
        own = bool(e["guards"])
        path, lang = e["route_path"], e["language"]
        if not own and not e["public"]:
            for pl in ctx["public_lists"]:
                if any(_pmatch(rx, path) for rx in pl["rx"]):
                    e["public"] = f"listed in {pl['name']} at {pl['at']}"
                    break
        for grp in ("spring", "symfony", "next"):
            for r in ctx["rules"]:
                if r["group"] != grp or lang not in r["langs"] or (r["method"] and e["method"] not in r["method"] and e["method"] != "ANY"):
                    continue
                if not any(_pmatch(rx, path) for rx in r["rx"]):
                    continue
                if r["effect"] == "public":
                    if not own and not e["public"]:
                        e["public"] = f"{r['name']} at {r['at']}"
                elif r["effect"] != "default-permit" and not e["public"]:
                    e["guards"].append({"name": r["name"], "class": r["effect"], "via": "router-level", "at": r["at"]})
                if r["first_match"]:
                    break
        if not e["guards"] and not e["public"]:
            hit = [s for s in path.lower().split("/") if s in CONVENTIONAL_PUBLIC]
            if hit:
                e["public"] = f"conventional public path segment '{hit[0]}'"
        e["authenticated_by"] = sorted({g["name"] for g in e["guards"]})


def extract(root: str, files: List[str]) -> Dict:
    """Entry inventory for the non-Python sources among `files` (repo-relative). Never executes, imports or follows target code."""
    ctx: Dict = {"rules": [], "public_lists": [], "php_ctrls": {}, "rb_ctrls": {}, "rb_by_class": {}}
    entries: List[Dict] = []
    later: List[Src] = []
    unread: List[str] = []
    sel = [f for f in sorted(files) if os.path.splitext(f)[1].lower() in LANG and not set(f.split("/")[:-1]) & SKIP and not f.endswith("_test.go")]
    for rel in sel[:MAX_FILES]:
        text = _read(root, rel)
        if text is None:
            unread.append(rel)
            continue
        lang = LANG[os.path.splitext(rel)[1].lower()]
        src = Src(rel, text, lang)
        ctx["public_lists"] += _public_lists(src)
        if lang == "js":
            entries += _js(src, ctx)
        elif lang == "go":
            entries += _go(src, ctx)
        elif lang == "java":
            entries += _java(src, ctx)
        elif lang == "php":
            _php_controller(src, ctx)
            entries += _symfony(src, ctx)
            if re.search(r"\bRoute\s*::", src.code):
                later.append(src)
        elif lang == "ruby":
            if "controllers/" in rel:
                _rb_controller(src, ctx)
            if re.search(r"(?:^|/)config/routes(?:\.rb$|/)", rel):
                later.append(src)
    for rel in sorted(files):
        if rel.endswith((".yaml", ".yml")) and "security" in os.path.basename(rel) and not set(rel.split("/")[:-1]) & SKIP:
            _symfony_yaml(root, rel, ctx)
    for src in later:
        entries += _laravel(src, ctx) if src.lang == "php" else _rails(src, ctx)
    _finish(entries, ctx)
    return {"level": LEVEL, "entries": entries[:MAX_ENTRIES], "truncated": len(entries) > MAX_ENTRIES or len(sel) > MAX_FILES,
            "files_examined": min(len(sel), MAX_FILES) - len(unread), "files_unread": unread[:50], "limits": LIMITS,
            "public_route_lists": [{k: p[k] for k in ("name", "at", "paths")} for p in ctx["public_lists"]][:50],
            "router_rules": [{k: r[k] for k in ("group", "name", "effect", "at")} for r in ctx["rules"]][:100]}
