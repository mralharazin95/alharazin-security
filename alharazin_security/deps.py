"""Structured dependency (SCA) reporting. Deterministic, stdlib only.

What it adds to scanner advisories (owner decision 2026-12-13: direct AND transitive both supported, nothing suppressed):
  * relationship: `direct` (declared in the manifest that owns the scanned file), `transitive` (the owning manifest was read and does not
    declare it, or go.mod marks it `// indirect`, or a pip-compile `# via` names only packages) or `unknown` (no readable owning manifest);
    each with the `relationship_basis` that decided it;
  * dependency paths from the root, where the lockfile carries a graph (package-lock.json v2/v3, pip-compile `# via` annotations);
    elsewhere `paths_status` says why there is no path;
  * grouping: every advisory a tool reports for the same package, resolved version and file becomes ONE record whose
    `observations` keep each original advisory record (ids, aliases, severity, CWE, affected ranges, fixed versions). Nothing is dropped;
  * applicability / reachability / exploitability stated separately. A vulnerable version is not a reachable component and neither is a
    confirmed exploitable vulnerability: records stay `needs_validation`; `confidence` is `advisory-match` and never raises a verdict.
What it does NOT do: resolve dependencies itself, call any network service, or analyse reachability (`reachability: not_analysed`).
Per-package registry privacy (`privacy`): decides for each locked npm, PyPI and crates.io copy whether it comes from the public registry;
a private copy is never handed to a tool that sends names to a public advisory service and becomes a report gap instead.
"""
import json
import os
import re
from typing import Dict, List, Optional, Tuple

SEV = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_LOCK_TO_MANIFEST = {"package-lock.json": ("package.json",), "npm-shrinkwrap.json": ("package.json",), "yarn.lock": ("package.json",),
                     "pnpm-lock.yaml": ("package.json",), "poetry.lock": ("pyproject.toml",), "uv.lock": ("pyproject.toml",),
                     "pdm.lock": ("pyproject.toml",), "Pipfile.lock": ("Pipfile",), "Cargo.lock": ("Cargo.toml",), "Gemfile.lock": ("Gemfile",),
                     "composer.lock": ("composer.json",), "go.sum": ("go.mod",), "gradle.lockfile": ("build.gradle", "build.gradle.kts")}


def _norm(eco: str, name: str) -> str:
    eco = (eco or "").lower()
    if eco in ("pypi", "python"):
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco in ("npm", "go", "maven"):
        return name
    return name.lower()


def _read(path: str) -> Optional[str]:
    from .adapters import _read_manifest     # O_NOFOLLOW, regular files only, 1 MiB cap
    return _read_manifest(path)


def _pom(text: str) -> Optional[Dict[str, str]]:
    """groupId:artifactId -> scope for <project><dependencies> (and <parent>). dependencyManagement, build/plugins and profiles are not
    dependencies. Text-level reader on purpose (no XML parser, so no entity expansion on untrusted input); a pom with a DOCTYPE or ENTITY,
    or without a <project>, is not read: the result is unknown, not empty."""
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I) or not re.search(r"<project[\s>]", text):
        return None
    t = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    t = re.sub(r"<(?:[\w-]+:)?(dependencyManagement|build|profiles|reporting|pluginRepositories|repositories)\b.*?</(?:[\w-]+:)?\1>", "",
               t, flags=re.S)

    def field(block, name):
        m = re.search(rf"<(?:[\w-]+:)?{name}>\s*([^<]*?)\s*</(?:[\w-]+:)?{name}>", block)
        return m.group(1) if m else ""
    out = {}
    par = re.search(r"<(?:[\w-]+:)?parent>(.*?)</(?:[\w-]+:)?parent>", t, flags=re.S)
    if par:
        out[f"{field(par.group(1), 'groupId')}:{field(par.group(1), 'artifactId')}"] = "parent"
    for d in re.findall(r"<(?:[\w-]+:)?dependency>(.*?)</(?:[\w-]+:)?dependency>", t, flags=re.S):
        out[f"{field(d, 'groupId')}:{field(d, 'artifactId')}"] = field(d, "scope") or "compile"
    if not out and re.search(r"<(?:[\w-]+:)?dependenc", t):
        return None                                        # dependencies mentioned but none read: malformed, so unknown, never empty
    return out


def _toml_names(text: str, tables: Tuple[str, ...]) -> Optional[set]:
    """Dependency names from TOML tables (keys) and PEP 621 `dependencies = [...]` arrays. tomllib when present, else a line reader."""
    try:
        import tomllib  # Python 3.11+
        d = tomllib.loads(text)
        names = set()
        for t in tables:
            node = d
            for part in t.split("."):
                node = node.get(part, {}) if isinstance(node, dict) else {}
            if isinstance(node, dict):
                names |= set(node)
        proj = d.get("project", {}) if isinstance(d.get("project"), dict) else {}
        reqs = list(proj.get("dependencies") or []) + [r for v in (proj.get("optional-dependencies") or {}).values() for r in v]
        for t in ("dependency-groups",):
            for v in (d.get(t) or {}).values():
                reqs += [r for r in v if isinstance(r, str)]
        names |= {m.group(0) for r in reqs if isinstance(r, str) for m in [re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", r.strip())] if m}
        return names
    except ImportError:
        pass
    except (ValueError, TypeError, AttributeError):
        return None
    names, table, in_arr = set(), None, False
    for line in text.splitlines():
        s = line.strip()
        h = re.match(r"\[([^\]]+)\]$", s)
        if h:
            table, in_arr = h.group(1).strip(), False
            continue
        if table in tables:
            m = re.match(r'"?([A-Za-z0-9][\w.\-]*)"?\s*=', s)
            if m:
                names.add(m.group(1))
        if (table == "project" and re.match(r"dependencies\s*=\s*\[", s)) or (table in ("project.optional-dependencies", "dependency-groups") and "[" in s):
            in_arr = True
        if in_arr:
            body = s.split("=", 1)[1] if re.match(r"[\w.\-]+\s*=", s) else s          # drop a leading `key =` only, never a version `==`
            names |= {m.group(1) for m in re.finditer(r'["\']([A-Za-z0-9][A-Za-z0-9._-]*)', body)}
            if "]" in re.sub(r'"[^"]*"|\'[^\']*\'', "", body):                        # the array ends at a ] outside quotes (not extras)
                in_arr = False
    return names


def declared(manifest: str) -> Optional[Dict[str, str]]:
    """normalized-name -> how it is declared ('direct' or 'indirect' for go.mod), for one manifest file. None = could not read or parse."""
    text = _read(manifest)
    if text is None:
        return None
    fn = os.path.basename(manifest)
    if fn == "pom.xml":
        p = _pom(text)
        return None if p is None else {k: "direct" for k in p}
    if fn in ("package.json", "composer.json"):
        try:
            d = json.loads(text)
        except ValueError:
            return None
        if not isinstance(d, dict):
            return None
        keys = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies") if fn == "package.json" else ("require", "require-dev")
        return {n: "direct" for k in keys for n in ((d.get(k) or {}) if isinstance(d.get(k), dict) else {})}
    if fn == "go.mod":
        out, block = {}, False
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("require ("):
                block = True; continue
            if block and s == ")":
                block = False; continue
            m = re.match(r"(?:require\s+)?([\w.\-~/]+\.[\w.\-~/]+)\s+v\S+", s) if (block or s.startswith("require ")) else None
            if m:
                out[m.group(1)] = "indirect" if "// indirect" in s else "direct"
        return out
    if fn == "Gemfile":
        return {m.group(1).lower(): "direct" for m in re.finditer(r"""^\s*gem[\s(]+['"]([\w.\-]+)['"]""", text, re.M)}
    if fn == "pyproject.toml":
        ns = _toml_names(text, ("tool.poetry.dependencies", "tool.poetry.dev-dependencies", "tool.poetry.group.dev.dependencies"))
        return None if ns is None else {_norm("pypi", n): "direct" for n in ns if n.lower() != "python"}
    if fn == "Pipfile":
        ns = _toml_names(text, ("packages", "dev-packages"))
        return None if ns is None else {_norm("pypi", n): "direct" for n in ns}
    if fn == "Cargo.toml":
        ns = _toml_names(text, ("dependencies", "dev-dependencies", "build-dependencies"))
        if ns is None:
            return None
        out = {n.lower(): "direct" for n in ns}
        out.update({m.group(1).lower(): "direct" for m in re.finditer(r"^\[(?:dev-|build-)?dependencies\.([\w\-]+)\]", text, re.M)})
        return out
    if fn.endswith(".csproj"):
        return {m.group(1).lower(): "direct" for m in re.finditer(r'PackageReference\s+Include="([\w.\-]+)"', text)}
    if fn in ("build.gradle", "build.gradle.kts"):
        return {f"{m.group(1)}:{m.group(2)}": "direct" for m in re.finditer(r"""["']([\w.\-]+):([\w.\-]+)(?::[^"']*)?["']""", text)}
    if re.match(r"requirements.*\.(txt|in)$", fn):
        return {k: v[0] for k, v in pip_compile(text).items()}
    return None


def pip_compile(text: str) -> Dict[str, Tuple[str, List[str]]]:
    """name -> (relationship, parents) for a requirements file. A `# via` block listing only packages marks the line transitive (pip-compile
    output); `-r file` / `-c file` parents, or no annotation, mean declared here (direct). Parents are read only from a `# via X` line or
    the `#   X` lines that directly follow a bare `# via` (M-17); every name token there is a parent (N-07); any other comment is not an
    annotation."""
    req = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(==|>=|~=|<=|!=|<|>|@|;|$)")
    lines = [ln.strip() for ln in text.splitlines()]
    names = {_norm("pypi", m.group(1)) for s in lines if s and not s.startswith(("#", "-")) for m in [req.match(s)] if m}
    out, cur, via, in_block = {}, None, [], False

    def flush():
        if cur:
            pk = [v for v in via if not v.startswith(("-r", "-c"))]
            out[cur] = ("transitive", pk) if via and len(pk) == len(via) else ("direct", pk)

    def add(tok):
        # inside a `# via` annotation every package-name token is a parent, also one not pinned in this file (an editable `-e` project
        # or a local package): dropping it made the line look "direct" (round-2 review N-07, a regression of the M-17 fix). Ordinary
        # comments never reach here (M-17).
        if tok.startswith(("-r", "-c")) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tok):
            via.append(tok)
    for s in lines:
        m = req.match(s) if s and not s.startswith(("#", "-")) else None
        if m:
            flush()
            cur, via, in_block = _norm("pypi", m.group(1)), [], False
            continue
        v = re.match(r"#\s*via(?:\s+(.*))?$", s)
        if v and cur:
            toks = re.findall(r"-[rc]\s+\S+|\S+", (v.group(1) or "").strip())
            for t in toks:
                add(t)
            in_block = not toks                            # a bare `# via` opens a block of `#   X` lines
            continue
        c = re.match(r"#\s+(-[rc]\s+\S+|[A-Za-z0-9][A-Za-z0-9._-]*)\s*$", s) if in_block else None
        if c and cur:
            add(c.group(1))
            continue
        in_block = False
    flush()
    return out


def owning_manifests(src: str, rel: str) -> List[str]:
    """The manifest file(s) that own a scanned dependency file: the file itself when it is a manifest, else the sibling manifest."""
    d, fn = os.path.dirname(rel), os.path.basename(rel)
    root = os.path.realpath(src)
    if os.path.isabs(rel) or not (os.path.realpath(os.path.join(src, d)) + os.sep).startswith(root + os.sep):
        return []                                      # never look outside the scanned tree
    if fn in _LOCK_TO_MANIFEST:
        names = list(_LOCK_TO_MANIFEST[fn])
    elif fn == "packages.lock.json":
        try:
            names = sorted(x for x in os.listdir(os.path.join(src, d) or ".") if x.endswith(".csproj"))
        except OSError:
            names = []
    else:
        names = [fn]
    return [os.path.join(src, d, n) for n in names if os.path.isfile(os.path.join(src, d, n))]


def npm_paths(lock_text: str, name: str, version: str, limit: int = 3) -> Optional[List[List[str]]]:
    """One shortest dependency path root -> name@version per installed copy, from package-lock.json v2/v3 (`packages`), using node_modules
    resolution. Other routes to the same copy are not listed. None when the lockfile has no graph."""
    try:
        d = json.loads(lock_text)
    except ValueError:
        return None
    pk = d.get("packages") if isinstance(d, dict) else None
    if not isinstance(pk, dict) or "" not in pk:
        return None

    def node_name(k):
        return k.rsplit("node_modules/", 1)[-1] if k else "(root)"

    def resolve(frm, dep):
        base = frm
        while True:
            cand = (base + "/" if base else "") + "node_modules/" + dep
            if cand in pk:
                return cand
            if not base:
                return None
            i = base.rfind("/node_modules/")
            base = base[:i] if i >= 0 else ""

    def deps(k):
        n = pk.get(k) or {}
        keys = ("dependencies", "optionalDependencies", "peerDependencies") + (("devDependencies",) if k == "" else ())
        return sorted({x for kk in keys for x in ((n.get(kk) or {}) if isinstance(n.get(kk), dict) else {})})
    targets = {k for k, v in pk.items() if k and node_name(k) == name and isinstance(v, dict) and v.get("version") == version}
    if not targets:
        return []
    prev, seen, queue, found = {"": None}, {""}, [""], []
    while queue and len(found) < limit:
        nxt = []
        for k in queue:
            for dep in deps(k):
                r = resolve(k, dep)
                if r is None or r in seen:
                    continue
                seen.add(r); prev[r] = k; nxt.append(r)
                if r in targets:
                    path, c = [], r
                    while c:
                        path.append(f"{node_name(c)}@{(pk.get(c) or {}).get('version', '?')}"); c = prev[c]
                    found.append(list(reversed(path)))
        queue = nxt
    return found[:limit]


def _lock_graph(text: str, kind: str) -> Dict[str, Tuple[str, List[str], bool]]:
    """"name@version" -> (version, child node keys, is_workspace_member) from poetry.lock or Cargo.lock (DP-01: nodes are versioned; an
    edge names a version when the lockfile does, and an unqualified edge is resolved only when exactly one version of that name exists:
    otherwise it is dropped and the key "_ambiguous" lists it, so no path is ever invented). A line reader (machine-written files), so it
    works on Python 3.9/3.10 without tomllib."""
    pkgs: List[Dict] = []
    cur: Optional[Dict] = None
    section, in_list = "", False
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            cur, section, in_list = {"deps": []}, "package", False
            pkgs.append(cur)
            continue
        if line.startswith("[") and not in_list:
            section = line.strip("[]")
            continue
        if cur is None:
            continue
        if in_list:
            if line.startswith("]"):
                in_list = False
                continue
            m = re.match(r'"([^"]*)"', line)
            if m:
                cur["deps"].append(m.group(1))
            continue
        m = re.match(r'([A-Za-z0-9_.\-"]+)[ \t]*=[ \t]*(.*)$', line)
        if not m:
            continue
        key, val = m.group(1).strip('"'), m.group(2)
        if section == "package":
            if key in ("name", "version", "source"):
                cur[key] = val.strip().strip('"') if key != "source" else val
            elif key == "dependencies" and kind == "cargo":
                v = val.strip()
                if v.startswith("[") and v.endswith("]"):
                    cur["deps"] += re.findall(r'"([^"]*)"', v)
                elif v == "[":
                    in_list = True
        elif section == "package.dependencies" and kind == "poetry":
            cur["deps"].append(key)
        elif section == "package.source" and kind == "poetry" and key in ("type", "url", "reference"):
            # the copy's source identity (round-2 review M-16 residual: a [package.source] copy collapsed into the plain one)
            cur["source"] = (str(cur.get("source") or "") + f" {key}={val.strip().strip(chr(34))}").strip()
    norm = (lambda n: _norm("pypi", n)) if kind == "poetry" else (lambda n: n.lower())
    nodes = {}
    dup_keys: List[str] = []
    by_name: Dict[str, List[str]] = {}
    count: Dict[str, int] = {}
    for p in pkgs:
        if p.get("name"):
            nv = f"{norm(p['name'])}@{p.get('version', '')}"
            count[nv] = count.get(nv, 0) + 1
    for p in pkgs:
        if not p.get("name"):
            continue
        nv = f"{norm(p['name'])}@{p.get('version', '')}"
        src = (p.get("source") or "").strip().strip('"')
        # same name@version from several sources (codex-orch2 DP-01, M-16): each copy keeps its source in its key, so it is never merged
        k = nv if count[nv] == 1 else f"{nv} ({src or 'default'})"
        by_name.setdefault(norm(p["name"]), []).append(k)  # a copy whose source is not told apart is listed twice, so an edge to it stays
        if k not in nodes:                                 # ambiguous; a duplicate key is recorded, never silently dropped
            nodes[k] = p
        else:
            dup_keys.append(k)
    out: Dict[str, Tuple[str, List[str], bool]] = {}
    amb = []
    for k, p in nodes.items():
        kids = []
        for d in p["deps"]:
            toks = d.split()
            if not toks:
                continue                                              # DP-03: an empty entry is skipped, never indexed
            dn, dv = norm(toks[0]), (toks[1] if len(toks) > 1 else None)
            src = d.split("(", 1)[1].rstrip(")").strip() if "(" in d else None
            if dv is not None:
                ck = f"{dn}@{dv}"
                if count.get(ck, 0) > 1:                  # several sources: only an edge naming the source picks one
                    if src is not None and f"{ck} ({src})" in nodes:
                        kids.append(f"{ck} ({src})")
                    else:
                        amb.append(f"{k}->{d} (same name and version from several sources)")
                elif ck in nodes:
                    kids.append(ck)
                else:
                    amb.append(f"{k}->{d}")
            elif len(by_name.get(dn, [])) == 1:
                kids.append(by_name[dn][0])
            elif by_name.get(dn):
                amb.append(f"{k}->{dn} (several versions or sources)")
        out[k] = (p.get("version", ""), kids, not p.get("source"))
    amb += [f"{k} (two locked copies with the same name, version and source: the second copy's edges were not used)" for k in dup_keys]
    if amb:
        out["_ambiguous"] = ("", amb[:50], False)
    return out


def graph_paths(graph: Dict[str, Tuple[str, List[str], bool]], roots: List[str], name: str, version: str, limit: int = 3) -> List[List[str]]:
    """Shortest paths root -> name@version over a versioned lockfile graph. Roots are node keys or plain names (all versions)."""
    want = f"{name.lower()}@{version}" if version else None
    keys = [k for k in graph if k != "_ambiguous"]
    start = [k for r in roots for k in keys if k == r or k.split("@")[0] == r]
    out = []
    for r in sorted(set(start)):
        prev, seen, q = {r: None}, {r}, [r]
        while q and len(out) < limit:
            nxt = []
            for k in q:
                for d in graph.get(k, ("", [], False))[1]:
                    if d in seen or d not in graph:
                        continue
                    seen.add(d); prev[d] = k; nxt.append(d)
                    if d == want or (want and d.startswith(want + " (")) or (want is None and d.split("@")[0] == name.lower()):
                        p, c = [], d
                        while c:
                            p.append(c); c = prev[c]
                        out.append(list(reversed(p)))
            q = nxt
    return sorted(out, key=len)[:limit]


def go_paths(text: str, name: str, version: str, module: str, limit: int = 3) -> Optional[List[List[str]]]:
    """Paths from `go mod graph` output ("parent[@v] child@v" per line; the main module has no version). The only root is `module`, the
    owning go.mod's module path (M-14): a graph whose unversioned parents are anything else (another module, or a go.work workspace with
    several main modules) is not this module's graph and gives None. Each edge is a MINIMUM version a module requires (the requirement
    graph); the version minimal version selection picks for the build can be higher, so a path is not a statement about the build list."""
    edges: Dict[str, List[str]] = {}
    for line in text.splitlines()[:500_000]:
        parts = line.split()
        if len(parts) != 2:
            continue
        a, b = parts
        if "@" not in a and a != module:
            return None
        edges.setdefault(a, []).append(b)
    want = f"{name}@{version}" if version else None
    out = []
    prev, seen, q = {module: None}, {module}, [module]
    while q and len(out) < limit:
        nxt = []
        for k in q:
            for d in edges.get(k, []):
                if d in seen:
                    continue
                seen.add(d); prev[d] = k; nxt.append(d)
                if d == want or (want is None and d.split("@")[0] == name):
                    p, c = [], d
                    while c:
                        p.append(c); c = prev[c]
                    out.append(list(reversed(p)))
        q = nxt
    return sorted(out, key=len)[:limit]


TREE_FILES = ("dependency-tree.txt",)
_TREE_LINE = re.compile(r"([ \t|+\\`-]*)(.*)")
_LOG_PREFIX = re.compile(r"^\[(?:INFO|WARNING|DEBUG)\][ \t]?")


def _tree_node(content: str) -> Tuple[Optional[str], Optional[str], bool]:
    """(group:artifact, resolved version, counts) for one resolver line. counts False for constraints, omitted/unresolved entries."""
    c = content.strip()
    if c.endswith(("(c)", "(n)")) or "FAILED" in c:
        return None, None, False
    if c.startswith("project "):
        return c, "", False
    coord = c.split()[0] if c else ""
    parts = coord.split(":")
    sub = re.search(r"->[ \t]*([\w.\-]+:[\w.\-]+(?::[\w.\-]+)?)", c)
    if sub:                                              # gradle module substitution: the replacement coordinate is what resolved
        rp = sub.group(1).split(":")
        return (f"{rp[0]}:{rp[1]}", rp[2], True) if len(rp) == 3 else (None, None, False)
    res = re.search(r"->[ \t]*([\w.\-]+)", c)
    if len(parts) == 2 and res:                         # gradle g:a -> v
        return f"{parts[0]}:{parts[1]}", res.group(1), True
    if len(parts) == 3:                                  # gradle g:a:v [-> v2]
        return f"{parts[0]}:{parts[1]}", (res.group(1) if res else parts[2]), True
    if len(parts) >= 5:                                  # maven g:a:type[:classifier]:v:scope
        return f"{parts[0]}:{parts[1]}", parts[-2], True
    if len(parts) == 4:                                  # maven root g:a:type:v
        return f"{parts[0]}:{parts[1]}", parts[3], True
    return None, None, False


def _pom_coords(pom: str) -> Optional[Tuple[str, str]]:
    """(groupId, artifactId) of the <project> itself, read structurally (M-15) by tracking element nesting: only project/groupId,
    project/artifactId and, for an inherited groupId, project/parent/groupId count, never a <dependency>'s. No XML parser (no entity
    expansion on untrusted input, Bandit B314); DOCTYPE, ENTITY, CDATA, unbalanced tags, a second root or a repeated coordinate: None."""
    if re.search(r"<!(DOCTYPE|ENTITY)|<!\[CDATA\[", pom, re.I):
        return None
    t = re.sub(r"<!--.*?-->|<\?.*?\?>", "", pom, flags=re.S)
    want = ("project/groupId", "project/artifactId", "project/parent/groupId")
    stack: List[str] = []
    found: Dict[str, str] = {}
    open_at, rooted = None, False
    for m in re.finditer(r"<(/?)(?:[\w.\-]+:)?([\w.\-]+)[^<>]*?(/?)>", t):   # [^<>]: linear (round-2 review N-06: [^>] was quadratic)
        close, tag, empty = m.groups()
        if close:
            if not stack or stack[-1] != tag:
                return None
            path = "/".join(stack)
            if open_at is not None and path in want:
                if path in found:
                    return None
                found[path] = t[open_at:m.start()].strip()
            stack.pop()
            open_at = None
            continue
        if not stack and (tag != "project" or rooted):
            return None
        rooted = True
        if empty:
            continue
        stack.append(tag)
        open_at = m.end() if "/".join(stack) in want else None
    g = found.get("project/groupId") or found.get("project/parent/groupId", "")
    a = found.get("project/artifactId", "")
    return (g, a) if not stack and g and a and not re.search(r"[\s$&<]", g + a) else None


def _tree_matches_pom(tree: str, pom: str) -> bool:
    """Every project section of the Maven tree (each line without tree drawing) must be THIS pom's groupId:artifactId (M-15): one
    unrelated or unparseable section line rejects the whole file, because ancestry under it would be ambiguous."""
    c = _pom_coords(pom)
    if c is None:
        return False
    seen = False
    for line in tree.splitlines()[:200_000]:
        m = _TREE_LINE.match(_LOG_PREFIX.sub("", line[:2000], count=1))
        if not m.group(2).strip():
            continue
        if m.group(1).strip(" \t"):
            if not seen:
                return False                              # a dependency line before any project line: no root
            continue
        if not m.group(2).strip().startswith(f"{c[0]}:{c[1]}:"):
            return False
        seen = True
    return seen


def tree_paths(text: str, name: str, version: str, limit: int = 3) -> List[List[str]]:
    """Paths from `mvn dependency:tree` or `gradle dependencies` output saved as dependency-tree.txt next to the manifest. Every tree
    line, recognised or not, takes its place in the indentation stack (DP-02), so a child is never attributed to a sibling; constraints
    and unresolved entries are never matched; a line without tree drawing starts a new section (a new configuration)."""
    stack: List[Tuple[int, Optional[str]]] = []
    out = []
    for line in text.splitlines()[:200_000]:
        if not line.strip():
            continue
        m = _TREE_LINE.match(_LOG_PREFIX.sub("", line[:2000], count=1))
        prefix, content = m.group(1), m.group(2)
        ga, ver, counts = _tree_node(content)
        if not prefix.strip(" \t") and ga is None:
            stack = []                                   # a header line ("runtimeClasspath - ...")
            continue
        ind = len(prefix)
        while stack and stack[-1][0] >= ind:
            stack.pop()
        stack.append((ind, f"{ga}@{ver}" if ga and counts else (ga or "?")))
        if counts and ga == name and (not version or ver == version) and len(stack) > 1:
            out.append([x[1] for x in stack])
            if len(out) >= limit:
                break
    return out


IMPORT_NAMES = {"pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "scikit-learn": "sklearn", "python-dateutil": "dateutil",
                "pyjwt": "jwt", "pycryptodome": "Crypto", "python-jose": "jose", "opencv-python": "cv2", "msgpack-python": "msgpack",
                "attrs": "attr", "protobuf": "google.protobuf", "pymysql": "pymysql", "psycopg2-binary": "psycopg2", "markupsafe": "markupsafe"}


def reachability(src: str, eco: str, name: str, max_files: int = 4000) -> Dict[str, object]:
    """Import-level reachability for PyPI and npm packages: is the package imported by name anywhere outside tests and vendored code?
    Being imported is NOT proof that the vulnerable function is reached; not being imported by this name is not proof either (a
    distribution's import name can differ, for example PyYAML -> yaml). Other ecosystems: not_analysed."""
    eco = (eco or "").lower()
    if eco not in ("pypi", "npm"):
        return {"reachability": "not_analysed", "reachability_basis": f"no import-level analysis for {eco or 'this ecosystem'}"}
    if eco == "pypi" and name.lower() in IMPORT_NAMES:          # distribution name != import name (acceptance run: pyyaml -> yaml)
        name = IMPORT_NAMES[name.lower()]
    mod = re.escape(name if eco == "npm" else re.sub(r"[-.]", "_", name).lower())
    rx = re.compile(rf"""(?:require\(\s*['"]{mod}(?:/[^'"]*)?['"]|from\s+['"]{mod}(?:/[^'"]*)?['"]|import\s+['"]{mod}(?:/[^'"]*)?['"])""" if eco == "npm"
                    else rf"^[ \t]*(?:import[ \t]+{mod}\b|from[ \t]+{mod}(?:\.[\w.]+)?[ \t]+import\b)", re.M | re.I)
    exts = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx") if eco == "npm" else (".py",)
    hits, n = [], 0
    for dp, dns, fns in os.walk(src):
        dns[:] = [d for d in dns if d not in ("node_modules", ".git", "vendor", "venv", ".venv", "tests", "test", "__pycache__", "dist", "build")]
        for fn in fns:
            if not fn.endswith(exts):
                continue
            n += 1
            if n > max_files:
                return {"reachability": "unknown", "reachability_basis": "file limit reached before the search finished"}
            t = _read(os.path.join(dp, fn))
            if t and rx.search(t):
                hits.append(os.path.relpath(os.path.join(dp, fn), src))
    if hits:
        return {"reachability": "imported", "reachability_basis": "imported by name (the vulnerable function is not traced)", "imported_in": sorted(hits)[:10],
                "imported_in_count": len(hits), "_imported_all": sorted(hits)}     # the complete list feeds the symbol search, then is dropped
    return {"reachability": "not_imported_by_name", "reachability_basis": "no import of this name outside tests/vendor; the import name may differ from the package name"}


def symbol_reachability(src: str, symbols: List[str], files: List[str], max_files: int = 500) -> Dict[str, object]:
    """When the advisory names vulnerable symbols: does any file that imports the package contain one of their names? A textual name
    match, not symbol resolution: referenced is still not proof that attacker input reaches them; not referenced is not proof of safety
    (dynamic dispatch, re-exports). Every importing file is searched (M-19); more than `max_files`, or an unreadable file, and no match
    found means `unknown`, never "not referenced"."""
    if not symbols:
        return {}
    names = sorted({s.split(".")[-1] for s in symbols if s})
    rx = re.compile(r"\b(?:" + "|".join(re.escape(n) for n in names) + r")\b")
    base = {"symbols": names[:20], "symbol_match": "name match in importing files (textual, not symbol resolution)"}
    if len(files) > max_files:
        return dict(base, reachability="unknown", reachability_basis=f"{len(files)} importing files exceed the {max_files}-file symbol search bound; not searched")
    used, unread = [], 0
    for rel in files:
        t = _read(os.path.join(src, rel))
        if t is None:
            unread += 1
        elif rx.search(t):
            used.append(rel)
    if not used and unread:
        return dict(base, reachability="unknown", reachability_basis=f"{unread} importing file(s) could not be read; the name search is incomplete")
    return dict(base, reachability="symbol-referenced" if used else "imported-symbol-not-referenced", symbol_referenced_in=used[:10],
                reachability_basis=f"advisory symbol names searched in all {len(files)} importing files: a name match is not proof of reachability, "
                                   "no match is not proof of safety")


def remediation(ev: Dict) -> Dict[str, str]:
    """Advice only from what the ranges show (DP-04): `upgrade_to` is the lowest version outside EVERY advisory range; later versions are
    not implied safe (a range can re-open). No upgrade_to but published fixes: the ranges need review. No fixes at all: blocked."""
    up, rel = ev.get("upgrade_to"), ev.get("relationship")
    unevaluable = any(r.get("type") not in ("ECOSYSTEM", "SEMVER") for o in ev.get("observations") or [] for r in o.get("affected_ranges") or [])
    if up and unevaluable:                               # a range we cannot evaluate may still cover `up` (codex-orch2 DP-04)
        return {"remediation": f"{up} is outside the evaluated ranges, but some advisory ranges could not be evaluated; check them before upgrading",
                "remediation_feasibility": "needs-review"}
    if not up:
        if ev.get("fixed_versions"):
            return {"remediation": f"fixed versions are published ({', '.join(map(str, ev['fixed_versions'][:5]))}) but none was shown to be "
                                   "outside every advisory range; check the ranges before choosing one", "remediation_feasibility": "needs-review"}
        return {"remediation": "no fixed version is published in the advisory data; consider removal, replacement or a compensating control",
                "remediation_feasibility": "blocked"}
    note = f"{up} is outside every advisory range in the data; a later version must be checked again"
    kind = update_kind(str(ev.get("ecosystem") or ""), str(ev.get("version") or ""), str(up))
    if kind == "major":                                  # caret rule: 0.12 -> 0.18 is major for npm, Cargo, Composer (f9dc702)
        note += f"; {ev.get('version')} -> {up} is a major update under this ecosystem's version rules, so breaking changes are possible"
    if rel == "direct":
        return {"remediation": f"set the declared version to {up} ({note})", "remediation_feasibility": "direct-upgrade", "upgrade_kind": kind}
    if rel == "transitive":
        return {"remediation": f"upgrade a parent on the dependency path, or force {ev.get('package')} {up} with the ecosystem's override "
                               f"(npm overrides, yarn resolutions, Poetry constraint, cargo update -p, Maven dependencyManagement, Gradle constraints); {note}",
                "remediation_feasibility": "via-parent-or-override", "upgrade_kind": kind}
    return {"remediation": f"{note}; the dependency relationship is unknown", "remediation_feasibility": "unknown", "upgrade_kind": kind}


def advisory_units(records: List[dict]) -> List[Dict[str, str]]:
    """Expand grouped dependency records back to advisory-level evaluation units (ecosystem, package, version, file, advisory id), one per
    preserved observation. An evaluator scores these, never the groups, so grouping cannot change a count."""
    out = []
    for f in records:
        ev = f.get("evidence") or {}
        if f.get("category") != "dependencies" or not ev.get("package"):
            continue
        for o in ev.get("observations") or [{"ids": [f.get("rule_id")]}]:
            ids = sorted({str(x) for x in (o.get("ids") or []) + (o.get("aliases") or []) if x}) or [str(f.get("rule_id"))]
            canon = next((x for x in ids if x.startswith("GHSA-")), None) or next((x for x in ids if x.startswith("CVE-")), ids[0])
            out.append({"ecosystem": ev.get("ecosystem", ""), "package": ev["package"], "version": ev.get("version", ""), "file": f.get("file", ""),
                        "advisory": canon, "aliases": ids, "record": f.get("id", ""), "original_id": o.get("original_id", "")})   # one per observation (DP-05)
    return out


def _poetry_constraints(text: str, name: str) -> List[Optional[str]]:
    """Every constraint declared for the normalised `name` in a pyproject.toml (Poetry tables and PEP 621 lists). An entry is None when
    it cannot be evaluated (git/path/url source, multiple-constraint list, no tomllib on Python < 3.11)."""
    try:
        import tomllib
        d = tomllib.loads(text)
        tool = d.get("tool", {}).get("poetry", {})
        tables = [tool.get("dependencies"), tool.get("dev-dependencies")] + [g.get("dependencies") for g in (tool.get("group") or {}).values()
                                                                             if isinstance(g, dict)]
        out: List[Optional[str]] = []
        for t in tables:
            for k, v in (t.items() if isinstance(t, dict) else ()):
                if _norm("pypi", k) == name:
                    if isinstance(v, dict) and not set(v) & {"git", "path", "url"}:
                        v = v.get("version")
                    out.append(v if isinstance(v, str) else None)
        proj = d.get("project", {})
        reqs = list(proj.get("dependencies") or []) + [r for v in (proj.get("optional-dependencies") or {}).values() for r in v]
        reqs += [r for v in (d.get("dependency-groups") or {}).values() for r in v]
        for r in reqs:
            m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;]*)", r) if isinstance(r, str) else None
            if m and _norm("pypi", m.group(1)) == name:
                out.append(None if m.group(3).strip().startswith("@") else (m.group(3).strip() or "*"))
        return out
    except ImportError:                                   # Python 3.9/3.10 (CI): a line reader for Poetry tables (CI found the gap)
        return _poetry_constraints_lines(text, name)
    except (ValueError, TypeError, AttributeError):
        return [None]


def _poetry_constraints_lines(text: str, name: str) -> List[Optional[str]]:
    """Without tomllib: `name = "constraint"` or `name = {version = "...", ...}` under [tool.poetry.dependencies], [tool.poetry.dev-dependencies]
    or [tool.poetry.group.<g>.dependencies]. Anything else (PEP 621 arrays, multi-line values, git/path/url sources) is None (not evaluated)."""
    out: List[Optional[str]] = []
    in_tbl = False
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("["):
            in_tbl = bool(re.fullmatch(r"\[tool\.poetry\.(?:dependencies|dev-dependencies|group\.[\w.-]+\.dependencies)\]", s))
            continue
        m = re.match(r"""["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=\s*(.+)$""", s) if in_tbl else None
        if not m or _norm("pypi", m.group(1)) != name:
            continue
        v = m.group(2).split("#", 1)[0].strip()
        q = re.fullmatch(r"""["']([^"']*)["']""", v)
        if q:
            out.append(q.group(1))
        elif v.startswith("{") and not re.search(r"\b(?:git|path|url)\s*=", v):
            vm = re.search(r"""\bversion\s*=\s*["']([^"']*)["']""", v)
            out.append(vm.group(1) if vm else None)
        else:
            out.append(None)
    if re.search(r"(?m)^\s*\[project\]", text) and not out:
        out.append(None)                                   # PEP 621 arrays are not parsed here: not evaluated
    return out


def _admits(constraint: str, version: str) -> Optional[bool]:
    """Does a Poetry / PEP 440 constraint admit `version` (PEP 440 ordering)? Handles *, exact, ==, !=, <, <=, >, >=, ^, ~, ~= with `,`
    or space for AND and `||` for OR; anything else (wildcards like 1.*, ===, an unparseable bound or version) is None: not evaluated."""
    v = _vkey(version, "pypi")
    if v is None:
        return None
    alts = []
    for alt in constraint.split("||"):
        ok = True
        for cl in re.split(r"[,\s]+", re.sub(r"(\^|~=|~|==|!=|>=|<=|>|<|=)\s+", r"\1", alt.strip())):
            if cl in ("", "*"):
                continue
            m = re.fullmatch(r"(\^|~=|~|==|!=|>=|<=|>|<|=)?(\d+(?:\.\d+)*)(.*)", cl)
            b = _vkey(m.group(2) + m.group(3), "pypi") if m else None
            if b is None:
                return None
            op, parts = m.group(1) or "==", [int(x) for x in m.group(2).split(".")]
            # PEP 440: a bound without a local segment compares the candidate's public version (2.0.0+cpu matches "2.0.0", and is
            # neither < nor > 2.0.0); round-2 review N-08
            vv = _vkey(version.split("+", 1)[0], "pypi") if "+" in version and "+" not in cl else v
            if op in ("^", "~", "~="):
                if op == "~=" and len(parts) < 2:
                    return None
                i = (next((j for j, x in enumerate(parts) if x), len(parts) - 1) if op == "^" else
                     min(1, len(parts) - 1) if op == "~" else len(parts) - 2)
                ok = ok and b <= vv < _vkey(".".join(map(str, parts[:i] + [parts[i] + 1])), "pypi")
            else:
                ok = ok and {"==": vv == b, "=": vv == b, "!=": vv != b, ">=": vv >= b, "<=": vv <= b, ">": vv > b, "<": vv < b}[op]
        alts.append(ok)
    return any(alts)


def relationship(src: str, f) -> Dict[str, object]:
    """Relationship, basis and paths for one dependency record (an NFinding or a dict with file/evidence)."""
    ev = f.evidence if hasattr(f, "evidence") else f.get("evidence", {})
    rel = f.file if hasattr(f, "file") else f.get("file", "")
    eco, name, ver = ev.get("ecosystem") or "", ev.get("package") or "", ev.get("version") or ""
    if ev.get("pinned_in_manifest"):
        return {"relationship": "direct", "relationship_basis": "exact version pinned in the manifest (no lockfile)",
                "paths_status": "direct declaration"}
    mans = owning_manifests(src, rel)
    if not mans:
        return {"relationship": "unknown", "relationship_basis": f"no readable manifest owns {rel}", "paths_status": "unknown"}
    out = {}
    decl = {}
    read_any = False
    for m in mans:
        d = declared(m)
        if d is not None:
            read_any = True
            decl.update({_norm(eco, k) if eco else k: v for k, v in d.items()})
    key = _norm(eco, name) if eco else name
    keys = {key, key.lower()}
    hit = next((decl[k] for k in decl if k in keys or k.lower() in keys), None)
    mrel = ", ".join(os.path.relpath(m, src) for m in mans)
    if not read_any:
        out = {"relationship": "unknown", "relationship_basis": f"{mrel} could not be read or parsed"}
    elif hit == "direct":
        out = {"relationship": "direct", "relationship_basis": f"declared in {mrel}"}
    elif hit == "indirect":
        out = {"relationship": "transitive", "relationship_basis": f"marked // indirect in {mrel}"}
    elif hit == "transitive":
        out = {"relationship": "transitive", "relationship_basis": f"pip-compile `# via` in {mrel} names only packages"}
    else:
        out = {"relationship": "transitive", "relationship_basis": f"not declared in {mrel}; reported in the resolved dependency set"}
    base = os.path.basename(rel)
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        text = _read(os.path.join(src, rel))
        paths = npm_paths(text, name, ver) if text is not None else None
        out.update({"dependency_paths": paths, "paths_status": "from lockfile graph"} if paths else
                   {"paths_status": "lockfile has no graph for this package (v1 lockfile or not found)"})
    elif re.match(r"requirements.*\.(txt|in)$", base):
        text = _read(os.path.join(src, rel)) or ""
        via = pip_compile(text).get(_norm("pypi", name))
        out.update({"dependency_paths": [[p, f"{name}@{ver}"] for p in via[1]], "paths_status": "pip-compile `# via` (one level)"}
                   if via and via[1] else {"paths_status": "direct declaration" if out["relationship"] == "direct" else "no `# via` annotation"})
    elif base in ("poetry.lock", "Cargo.lock"):
        text = _read(os.path.join(src, rel))
        kind = "poetry" if base == "poetry.lock" else "cargo"
        g = _lock_graph(text, kind) if text else {}
        names = {k.split("@")[0] for k in g if k != "_ambiguous"}
        if kind == "cargo":
            roots = sorted(k for k, v in g.items() if k != "_ambiguous" and v[2])
        else:   # Poetry: a declared name locked at several versions is an ambiguous root, never expanded to all of them
            vers = {}
            for k in g:
                if k != "_ambiguous":
                    vers.setdefault(k.split("@")[0], []).append(k)
            roots = sorted(vers[k][0] for k in decl if len(vers.get(k, [])) == 1)
            if any(len(vers.get(k, [])) > 1 for k in decl):
                g.setdefault("_ambiguous", ("", [], False))[1].append("declared root locked at several versions")
        want = _norm("pypi", name) if kind == "poetry" else name.lower()
        if out["relationship"] == "direct" and kind == "cargo" and g:
            kids = {c for r in roots for c in g.get(r, ("", [], False))[1]}
            if not any(c == f"{want}@{ver}" or c.startswith(f"{want}@{ver} (") for c in kids):               # declared name, but THIS version is not a member's direct dependency
                out.update({"relationship": "transitive",
                            "relationship_basis": out["relationship_basis"] + f"; but {want}@{ver} is not a direct dependency of a workspace member in {base}"})
        if out["relationship"] == "direct" and kind == "poetry":    # M-16: a declared NAME is not a declared VERSION
            pyp = next((m for m in mans if os.path.basename(m) == "pyproject.toml"), None)
            cons = (_poetry_constraints(_read(pyp) or "", want) if pyp else []) or [None]
            seen = [_admits(c, ver) if c is not None else None for c in cons]
            shown = ", ".join(repr(c) for c in cons if c is not None)
            if True in seen:
                out["direct_version_check"] = f"admitted: the declared constraint ({shown}) admits {ver}"
            elif all(x is False for x in seen):
                out.update({"relationship": "unknown", "direct_version_check": f"not admitted: the declared constraint ({shown}) excludes {ver}",
                            "relationship_basis": out["relationship_basis"] + f"; but the declared constraint ({shown}) does not admit the locked "
                                                  f"{ver} (lockfile out of date, or this copy is not the declared one)"})
            else:
                out["direct_version_check"] = "not checked: the declared constraint could not be evaluated (direct by name only)"
        if out["relationship"] == "direct":
            out["paths_status"] = "direct declaration"
        else:
            paths = graph_paths(g, roots, want, ver) if g and roots else []
            amb = " (some edges were ambiguous and were not used)" if "_ambiguous" in g else ""
            out.update({"dependency_paths": paths, "paths_status": f"from {base} graph{amb}"} if paths else
                       {"paths_status": f"not found in the {base} graph from the declared roots (lockfile out of date, a root is unknown, or an edge is ambiguous){amb}"})
    elif base in ("pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile"):
        d = os.path.dirname(os.path.join(src, rel))
        tf = next((os.path.join(d, t) for t in TREE_FILES if os.path.isfile(os.path.join(d, t)) and not os.path.islink(os.path.join(d, t))), None)
        ttext = _read(tf) or "" if tf else ""
        if tf and base == "pom.xml" and not _tree_matches_pom(ttext, _read(os.path.join(src, rel)) or ""):
            ttext = ""
            out["resolver_output_rejected"] = ("dependency-tree.txt is not only this pom's tree: a project section is not this pom's "
                                               "groupId:artifactId, or the pom's own coordinates could not be read")
        paths = tree_paths(ttext, name, ver) if ttext else []
        if out["relationship"] == "direct" and not paths:
            out["paths_status"] = "direct declaration"
        elif paths:
            out.update({"dependency_paths": paths, "paths_status": f"from user-supplied resolver output {os.path.relpath(tf, src)}"})
            if out["relationship"] != "direct" and all(len(p) > 2 for p in paths):
                out["relationship_basis"] += "; resolver output shows it only below another dependency"
        else:
            out["paths_status"] = ("not analysed: Maven/Gradle resolve the graph from remote repositories, which this tool never contacts; save "
                                   "`mvn dependency:tree -DoutputFile=dependency-tree.txt` or `gradle dependencies > dependency-tree.txt` next to the manifest")
    elif base in ("go.mod", "go.sum"):
        gd = os.path.dirname(os.path.join(src, rel))
        gf = os.path.join(gd, "go-mod-graph.txt")
        mm = re.search(r"^\s*module\s+\"?([^\s\"/][^\s\"]*)\"?", _read(os.path.join(gd, "go.mod")) or "", re.M)
        paths = None
        if os.path.isfile(gf) and not os.path.islink(gf):
            paths = go_paths(_read(gf) or "", name, ver, mm.group(1)) if mm else None
            if paths is None:
                out["resolver_output_rejected"] = ("go-mod-graph.txt is not the graph of this go.mod's module "
                                                   f"({mm.group(1) if mm else 'go.mod has no module line'}): another main module is a parent")
        if out["relationship"] == "direct":
            out["paths_status"] = "direct declaration"
        elif paths:
            out.update({"dependency_paths": paths, "paths_status": f"minimum-version requirement edges from user-supplied `go mod graph` output "
                        f"{os.path.relpath(gf, src)} (each edge is the minimum version a module requires; the version selected for the build may be higher)"})
        else:
            out["paths_status"] = ("not analysed: go.mod marks indirect requirements but holds no graph; save `go mod graph > go-mod-graph.txt` "
                                   "next to go.mod (this tool never runs the Go toolchain or downloads modules)")
    elif out["relationship"] == "direct":
        out["paths_status"] = "direct declaration"
    else:
        out["paths_status"] = f"not reconstructed: the scanner reports no dependency graph for {base}"
    return out


def _ranges(v: dict, name: str) -> Tuple[List[dict], List[str]]:
    rng, fixed = [], []
    for a in v.get("affected") or []:
        if not isinstance(a, dict) or (a.get("package") or {}).get("name", name).lower() != name.lower():
            continue
        for r in a.get("ranges") or []:
            ev = [e for e in r.get("events") or [] if isinstance(e, dict)]
            rng.append({"type": r.get("type"), "events": ev})
            fixed += [e["fixed"] for e in ev if "fixed" in e]
        last = (a.get("database_specific") or {}).get("last_known_affected_version_range")
        if last:
            rng.append({"type": "last_known_affected", "range": last})
    return rng, sorted(set(fixed))


_PEP440 = re.compile(r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)"
                     r"(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d+)?)?"
                     r"(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?"
                     r"(?:[-_.]?(dev)[-_.]?(\d+)?)?"
                     r"(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?", re.I)
_SEMVER = re.compile(r"[vV]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_SEMVER_ECOS = ("npm", "go", "crates.io")


def _pep440_key(v: str):
    m = _PEP440.fullmatch(v.strip())
    if not m:
        return None
    ep, rel, pl, pn, post1, post_l, post2, dev, devn, local = m.groups()
    r = [int(x) for x in rel.split(".")]
    while len(r) > 1 and r[-1] == 0:
        r.pop()                                           # 1.2 == 1.2.0
    has_post = post1 is not None or post_l is not None
    post = (0, int(post1 or post2 or 0)) if has_post else (-1,)
    if pl:
        pre = (0, {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(pl.lower(), 2), int(pn or 0))
    else:
        pre = (-1,) if dev and not has_post else (1,)     # 1.0.dev1 < 1.0a1; no pre-release sorts after every pre-release
    loc = tuple((1, int(t), "") if t.isdigit() else (0, 0, t.lower()) for t in re.split(r"[-_.]", local)) if local else ()
    return (int(ep or 0), tuple(r), pre, post, (0, int(devn or 0)) if dev else (1,), loc)


def _semver_key(v: str):
    m = _SEMVER.fullmatch(v.strip())
    if not m:
        return None
    pre = m.group(4)                                      # build metadata (+...) is ignored for precedence
    ids = tuple((0, int(t), "") if t.isdigit() else (1, 0, t) for t in pre.split(".")) if pre else None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), (1,) if ids is None else (0, ids))


def _vkey(v: str, eco: str = "pypi"):
    """Ordering key for a version under its ecosystem's scheme, or None when the version does not parse under it (unevaluated, M-18):
    PyPI = PEP 440 (epoch, release, a/b/rc, post, dev, local); npm, Go and crates.io = SemVer 2.0 precedence (pre-release rules, build
    metadata ignored); any other ecosystem = purely numeric dotted versions only (1.2 == 1.2.0), anything with a qualifier is None."""
    v, e = str(v or ""), (eco or "").lower()
    if e in ("pypi", "python"):
        return _pep440_key(v)
    if e in _SEMVER_ECOS:
        return _semver_key(v)
    if not re.fullmatch(r"\d+(?:\.\d+)*", v.strip()):
        return None
    r = [int(x) for x in v.strip().split(".")]
    while len(r) > 1 and r[-1] == 0:
        r.pop()
    return tuple(r)


COMPARATORS = {"pypi": "pep440 (epoch, release, pre, post, dev and local segments)", "npm": "semver 2.0 precedence (build metadata ignored)",
               "go": "semver 2.0 precedence (v-prefixed, build metadata ignored)", "crates.io": "semver 2.0 precedence (build metadata ignored)",
               "rubygems": "numeric segments only (qualified versions are not evaluated)",
               "packagist": "numeric segments only (qualified versions are not evaluated)"}


def comparator(eco: str, version: str) -> str:
    """Which version comparison applies; 'unverified' when the ecosystem has no comparator here or the version does not parse under it
    (Maven qualifiers, Debian epochs, a non-PEP 440 PyPI version ...): affected/not-affected and upgrade targets are then not evaluated."""
    e = (eco or "").lower()
    if e not in COMPARATORS:                          # round-2 review N-09: the label matches what _vkey actually evaluates
        if _vkey(version, e) is not None:
            return "numeric segments only (generic ordering for this ecosystem; qualified versions are not evaluated)"
        return "unverified: no comparator for this ecosystem and the version is not purely numeric"
    if _vkey(version, e) is None:
        return f"unverified: version does not parse under {COMPARATORS[e].split(' (')[0]}"
    return COMPARATORS[e]


def _bound(b, eco):
    """Key of a range bound; '0' / '' as `introduced` means the beginning of time (False = no lower bound)."""
    return False if b in ("0", "") else _vkey(b, eco)


def affected(version: str, ranges: List[dict], eco: str = "pypi") -> Optional[bool]:
    """True when `version` is inside any ECOSYSTEM/SEMVER interval: [introduced, fixed) or [introduced, last_affected]. None (not
    evaluated) when the version, or a bound that could decide it, does not parse; False only when every interval was evaluated."""
    v = _vkey(version, eco)
    if v is None:
        return None
    unknown = False
    for r in ranges:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        lo = None
        for e in r.get("events") or []:
            if "introduced" in e:
                lo = e["introduced"]
            elif lo is not None and ("fixed" in e or "last_affected" in e):
                lk, hk = _bound(lo, eco), _vkey(e.get("fixed", e.get("last_affected")), eco)
                if lk is None or hk is None:
                    unknown = True
                elif (lk is False or lk <= v) and (v < hk if "fixed" in e else v <= hk):
                    return True
                lo = None
        if lo is not None:
            lk = _bound(lo, eco)
            if lk is None:
                unknown = True
            elif lk is False or lk <= v:
                return True                               # introduced with no end: every later version is affected
    return None if unknown else False


def fix_for(version: str, ranges: List[dict], eco: str = "pypi") -> Optional[str]:
    """The `fixed` event of the ECOSYSTEM/SEMVER range that contains `version`, if the range data has one (None if unevaluable)."""
    v = _vkey(version, eco)
    if v is None:
        return None
    for r in ranges:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        intro = None
        for e in r.get("events") or []:
            if "introduced" in e:
                intro = e["introduced"]
            elif "fixed" in e and intro is not None:
                lk, hk = _bound(intro, eco), _vkey(e["fixed"], eco)
                if lk is not None and hk is not None and (lk is False or lk <= v) and v < hk:
                    return e["fixed"]
                intro = None
    return None


def _symbols(v: dict, name: str) -> List[str]:
    """Vulnerable symbols when the advisory names them (OSV ecosystem_specific.imports[].symbols, used by the Go vulnerability database,
    or database_specific.affected_functions)."""
    out = []
    for a in v.get("affected") or []:
        if not isinstance(a, dict) or (a.get("package") or {}).get("name", name).lower() != name.lower():
            continue
        for imp in ((a.get("ecosystem_specific") or {}).get("imports") or []):
            out += [s for s in (imp.get("symbols") or []) if isinstance(s, str)]
        out += [s for s in ((a.get("database_specific") or {}).get("affected_functions") or []) if isinstance(s, str)]
    return sorted(set(out))[:50]


def observation(ids: List[str], aliases: List[str], severity: str, cwe: str, vulns: List[dict], name: str, rule_id: str = "", fid: str = "") -> dict:
    rng, fixed, syms = [], [], []
    for v in vulns:
        r, f = _ranges(v, name)
        rng += r; fixed += f
        syms += _symbols(v, name)
    return {"ids": sorted(ids), "aliases": sorted(set(aliases)), "severity": severity, "cwe": cwe, "affected_ranges": rng,
            "fixed_versions": sorted(set(fixed)), "summary": next((v.get("summary") for v in vulns if v.get("summary")), "")[:200],
            "original_rule_id": rule_id, "original_id": fid, "symbols": sorted(set(syms))}


def group(findings: list, make_id) -> list:
    """Merge records of the same tool, package, version, ecosystem, file and line into one. Every merged record survives in
    evidence.observations (with its original id); the record takes the strongest observation's severity and CWE. Non-dependency
    records pass through unchanged, in order."""
    from dataclasses import replace
    order, by = [], {}
    for f in findings:
        if f.category != "dependencies" or not f.evidence.get("package"):
            order.append(f); continue
        k = (f.tool, f.evidence.get("ecosystem"), f.evidence["package"], f.evidence.get("version"), f.file, f.line)
        if k not in by:
            by[k] = []; order.append(k)
        by[k].append(f)
    res = []
    for item in order:
        if not isinstance(item, tuple):
            res.append(item); continue
        fs = by[item]
        obs = [dict(o, original_id=o.get("original_id") or f.id) for f in fs for o in (f.evidence.get("observations") or [observation(
            [f.rule_id], list(f.evidence.get("advisories") or []), f.severity, f.cwe, [], f.evidence["package"], f.rule_id, f.id)])]
        top = max(fs, key=lambda f: (SEV.index(f.severity) if f.severity in SEV else 2, f.rule_id))
        g = replace(top, evidence=dict(top.evidence), corroborated_by=sorted({t for f in fs for t in f.corroborated_by}))
        g.id = make_id(g.tool, "dependency-group", g.file, f"{item[1]}:{item[2]}@{item[3]}:{item[5]}")
        g.evidence["advisories"] = sorted({a for f in fs for a in (f.evidence.get("advisories") or [])})
        g.evidence["observations"] = obs
        g.evidence["advisory_count"] = len(obs)
        g.evidence["fixed_versions"] = sorted({v for o in obs for v in o.get("fixed_versions") or []} | {v for f in fs for v in f.evidence.get("fix_versions") or []})
        ver, eco = item[3] or "", str(item[1] or "")
        for o in obs:
            o["fixed_for_resolved_version"] = fix_for(ver, o.get("affected_ranges") or [], eco)
        vk = _vkey(ver, eco)                              # None: the resolved version is not evaluated, so no upgrade is ever proposed (M-18)
        cands = sorted({e["fixed"] for o in obs for r in o.get("affected_ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")
                        for e in r.get("events") or [] if isinstance(e, dict) and "fixed" in e and vk is not None
                        and _vkey(e["fixed"], eco) is not None and _vkey(e["fixed"], eco) > vk}, key=lambda x: _vkey(x, eco))
        clear = [c for c in cands if all(affected(c, o.get("affected_ranges") or [], eco) is False for o in obs)]
        g.evidence["upgrade_to"] = clear[0] if clear else None   # the lowest fixed version shown outside EVERY advisory's ranges, or none
        g.evidence["version_comparison"] = comparator(eco, ver)
        g.evidence["observations_without_fix_data"] = sum(1 for o in obs if not o["fixed_for_resolved_version"])
        n = len(obs)
        g.message = f"{item[2]} {item[3]}: {n} advisor{'y' if n == 1 else 'ies'} (strongest {top.rule_id})"[:300]
        res.append(g)
    return res


ASSESSMENT = {"applicability": "the resolved version is inside an advisory's affected range (advisory database match)",
              "reachability": "not_analysed", "exploitability": "unknown: an advisory match alone never confirms an exploitable vulnerability",
              "confidence": "advisory-match"}


def enrich(findings: list, src: str) -> list:
    """Add relationship, paths and the applicability/reachability/exploitability statement to every dependency record (in place)."""
    for f in findings:
        if f.category != "dependencies" or not f.evidence.get("package"):
            continue
        try:
            f.evidence.update(relationship(src, f))
        except Exception as e:   # a malformed manifest or lockfile never aborts the scan (DP-03)
            f.evidence.update({"relationship": "unknown", "relationship_basis": f"manifest could not be read: {type(e).__name__}",
                               "paths_status": "unknown"})
        try:
            r = reachability(src, f.evidence.get("ecosystem", ""), f.evidence["package"])
            every = r.pop("_imported_all", [])
            f.evidence.update(r)
            syms = sorted({s for o in f.evidence.get("observations") or [] for s in o.get("symbols") or []})
            if syms and f.evidence.get("reachability") == "imported":
                f.evidence.update(symbol_reachability(src, syms, every))
        except Exception as e:
            f.evidence.update({"reachability": "unknown", "reachability_basis": f"search failed: {type(e).__name__}"})
        f.evidence.update(remediation(f.evidence))
        for k, v in ASSESSMENT.items():
            f.evidence.setdefault(k, v)
    return findings


def summary(findings: List[dict]) -> Dict[str, object]:
    live = [f for f in findings if f.get("category") == "dependencies" and f.get("verdict") != "rejected"]
    rel = {"direct": 0, "transitive": 0, "unknown": 0}
    for f in live:
        r = (f.get("evidence") or {}).get("relationship", "unknown")
        rel[r if r in rel else "unknown"] += 1
    return {"package_records": len(live), "advisory_observations": sum(int((f.get("evidence") or {}).get("advisory_count") or 1) for f in live),
            "by_relationship": rel}


# ---------------------------------------------------------------------------------------------------- update size (caret rule, row 22)
# Ecosystems whose ranges treat a change of the left-most non-zero part as breaking (the caret rule of npm, Cargo and Composer):
# 0.12 -> 0.18 and 0.0.3 -> 0.0.4 are major. Dart pub applies it to the 0.x minor only. PyPI, Maven, RubyGems, NuGet and Go keep
# major.minor. Idea from cloudflare/security-audit-skill f9dc702 (deps/scan-deps.cjs behindOf), reimplemented here.
CARET = {"npm": 2, "crates.io": 2, "cargo": 2, "packagist": 2, "pub": 1}


def update_kind(eco: str, current: str, target: str) -> str:
    """How big the update current -> target is for the ecosystem: major (breaking under its version rules), minor, patch or unknown."""
    def parts(v):
        m = re.match(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(v or "").strip())
        return [int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0)] if m else None
    a, b = parts(current), parts(target)
    if not a or not b or b <= a:
        return "unknown"
    if b[0] > a[0]:
        return "major"
    zeros = CARET.get((eco or "").lower(), 0)
    if a[0] == b[0] == 0 and zeros >= 1 and b[1] > a[1]:
        return "major"
    if a[0] == b[0] == 0 and zeros >= 2 and a[1] == b[1] == 0 and b[2] > a[2]:
        return "major"
    return "minor" if b[1] > a[1] else "patch"


# ------------------------------------------------------------------------------------- per-package registry privacy (rows 22 and 23)
# Each locked copy of a package is decided public or private from its own lockfile source and the registry configs of the checkout. A
# private package is never sent to a public advisory service; it is listed as "not checked: private registry". Configs are read as text
# (size caps, no symlinks, no environment expansion, no network); a config or lockfile that cannot be read makes its ecosystem private
# (fail closed). Ideas from cloudflare/security-audit-skill 46ddcb3, 0ef72bb, 73718f0, bbf04c0 (deps/scan-deps.cjs), reimplemented here.
NPM_ORIGINS = ("https://registry.npmjs.org", "https://registry.yarnpkg.com")
PYPI_ORIGINS = ("https://pypi.org", "https://pypi.python.org", "https://files.pythonhosted.org")
CRATES_IO = {"registry": "https://github.com/rust-lang/crates.io-index", "sparse": "https://index.crates.io"}
LOCK_MAX, CONFIG_MAX, WALK_MAX = 32 << 20, 1 << 20, 200_000
DECIDED = ("npm", "PyPI", "crates.io")                     # ecosystems whose privacy is decided here
SENDING_TOOLS = ("osv-scanner", "pip-audit", "npm-audit")  # adapters that send package names to an advisory service (Trivy reads a local DB)
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
PY_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")
OTHER_LOCKS = ("go.mod", "Gemfile.lock", "gems.locked", "composer.lock", "pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile",
               "packages.lock.json", "pubspec.lock", "mix.lock", "conan.lock", "bun.lock", "bun.lockb", "renv.lock", "Package.resolved")
_NPM_CFG = (".npmrc", ".yarnrc", ".yarnrc.yml")
_PY_CFG = ("pip.conf", "pip.ini", "pyproject.toml", "uv.toml", "pdm.toml", ".pdm.toml", "Pipfile")


def _read_capped(path: str, cap: int) -> Optional[str]:
    """Text of a regular file of the untrusted tree (no symlink, no FIFO), or None when unreadable or larger than `cap`."""
    from . import _io
    try:
        with _io.open_regular(path, "rb") as fh:
            data = fh.read(cap + 1)
    except OSError:
        return None
    return None if len(data) > cap else data.decode("utf-8", "replace").lstrip("\ufeff")


def _public_url(raw, origins) -> bool:
    """Is a registry value an https URL on one of `origins` (default port, no credentials)? Anything that does not parse is not public."""
    from urllib.parse import urlsplit
    s = str(raw or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1].strip()
    if not s or any(c.isspace() or ord(c) < 32 for c in s):
        return False
    try:
        u = urlsplit(s)
        port = u.port
    except ValueError:
        return False
    return (u.scheme.lower() == "https" and "@" not in u.netloc and port in (None, 443) and bool(u.hostname)
            and f"https://{u.hostname}" in origins)


def _npm_root(raw) -> bool:
    from urllib.parse import urlsplit
    if not _public_url(raw, NPM_ORIGINS):
        return False
    u = urlsplit(str(raw).strip().strip("\"'").strip())
    return u.path in ("", "/") and not u.query and not u.fragment


def _crates_io(source: str) -> bool:
    m = re.fullmatch(r"(registry|sparse)\+(.*)", source or "")
    return bool(m) and m.group(2).rstrip("/") == CRATES_IO[m.group(1)]


def _pypi_source_private(source: str) -> Optional[str]:
    """A Python package's lockfile source decides it: uv.lock `{ registry = ... }`, poetry.lock [package.source] (type legacy = an index),
    Pipfile.lock index, pdm.lock git/path/url/editable. None = public (PyPI)."""
    def val(k):
        m = re.search(rf'(?:^|[\s{{,]){k}\s*=\s*"([^"]*)"', source)
        return m.group(1) if m else None
    index = val("registry")
    if index is None and val("type") == "legacy":
        index = val("url")
    if index is None:
        return "not from a package index (git, path, url, directory or editable source)"
    return None if _public_url(index, PYPI_ORIGINS) else "from a package index that is not PyPI"


# --- lockfile readers: each returns [{ecosystem, name, version, source}] ---------------------------------------------------------
def _npm_lock(text: str) -> List[Dict]:
    d = json.loads(text)
    if not isinstance(d, dict):
        raise ValueError("not a JSON object")
    out = []
    pk = d.get("packages")
    for key, v in (pk.items() if isinstance(pk, dict) else ()):
        if key and isinstance(v, dict) and (v.get("version") or v.get("resolved")):
            out.append({"ecosystem": "npm", "name": v.get("name") or key.rsplit("node_modules/", 1)[-1], "version": str(v.get("version") or ""),
                        "source": str(v.get("resolved") or "") or ("link" if v.get("link") else "")})
    if not isinstance(pk, dict):
        def walk(deps_):
            for n, v in (deps_.items() if isinstance(deps_, dict) else ()):
                if isinstance(v, dict):
                    out.append({"ecosystem": "npm", "name": n, "version": str(v.get("version") or ""), "source": str(v.get("resolved") or "")})
                    walk(v.get("dependencies"))
        walk(d.get("dependencies"))
    return out


def _yarn_lock(text: str) -> List[Dict]:
    """yarn v1 (`resolved "<url>"`) and Berry (`resolution: "name@npm:1.2.3"`; a non-npm protocol is not a registry copy)."""
    out, names, cur = [], None, None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":") and not line.startswith("#"):
            heads = [h.strip().strip('"') for h in line.rstrip()[:-1].split(",")]
            names = sorted({h[:h.rfind("@")] if h.rfind("@") > 0 else h for h in heads if h and h != "__metadata"})
            cur = []
            for n in names:
                cur.append({"ecosystem": "npm", "name": n, "version": "", "source": ""})
            out += cur
            continue
        if cur is None:
            continue
        m = re.match(r'\s+(version|resolved|resolution):?\s+"?([^"\s]+)"?', line)
        if m:
            for p in cur:
                if m.group(1) == "version":
                    p["version"] = m.group(2)
                elif m.group(1) == "resolved":
                    p["source"] = m.group(2)
                else:
                    r = m.group(2)
                    proto = r[r.rfind("@", 1) + 1:] if r.rfind("@", 1) > 0 else r
                    p["source"] = "" if proto.startswith("npm:") else proto.split(":", 1)[0] + ":"
    return [p for p in out if p["version"]]


def _pnpm_lock(text: str) -> List[Dict]:
    out, section, cur = [], None, None
    for line in text.splitlines():
        if line and not line[0].isspace():
            section, cur = line.split(":", 1)[0], None
            continue
        if section != "packages":
            continue
        m = re.match(r"""^ {2}['"]?/?((?:@[^@/\s'"]+/)?[^@/\s'"(]+)[@/]([^\s'"(:]+)""", line)
        if m:
            ver = m.group(2)
            cur = {"ecosystem": "npm", "name": m.group(1), "version": ver if ver[:1].isdigit() else "", "source": "" if ver[:1].isdigit() else ver + ":"}
            out.append(cur)
            continue
        r = re.match(r"\s+resolution:\s*\{(.*)\}", line) if cur else None
        if r:
            t = re.search(r"tarball:\s*['\"]?([^,'\"}\s]+)", r.group(1))
            if t:
                cur["source"] = t.group(1)
            elif re.search(r"\btype:\s*['\"]?(git|directory)", r.group(1)):
                cur["source"] = "git-or-directory:"
    return out


def _toml_lock(text: str, eco: str) -> List[Dict]:
    """uv.lock, poetry.lock, pdm.lock, Cargo.lock: [[package]] name, version and the copy's source (inline, [package.source] or pdm keys)."""
    out = []
    for chunk in re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]:
        own = re.split(r"(?m)^\[", chunk)[0]

        def field(k):
            m = re.search(rf'(?m)^{k}\s*=\s*"([^"]*)"', own)
            return m.group(1) if m else ""
        src = field("source")
        if not src:
            m = re.search(r"(?m)^source\s*=\s*\{[^}\n]*\}", own)
            tbl = re.search(r"(?m)^\[package\.source\][ \t]*\r?\n((?:[ \t]*[^\s\[].*\r?\n?)*)", chunk)
            pdm = re.search(r"(?m)^(git|path|url|editable)\s*=.*$", own)
            src = (m.group(0) if m else "") or (("[package.source] " + " ".join(tbl.group(1).split())) if tbl else "") or (f"pdm {pdm.group(0)}" if pdm else "")
        if field("name"):
            out.append({"ecosystem": eco, "name": field("name"), "version": field("version"), "source": src})
    return out


def _pipfile_lock(text: str) -> List[Dict]:
    d = json.loads(text)
    if not isinstance(d, dict):
        raise ValueError("not a JSON object")
    srcs = ((d.get("_meta") or {}).get("sources") or []) if isinstance(d.get("_meta"), dict) else []
    srcs = srcs if isinstance(srcs, list) else []

    def url(name):
        s = srcs[0] if name is None and srcs else next((x for x in srcs if isinstance(x, dict) and x.get("name") == name), None)
        return str((s or {}).get("url") or "") if isinstance(s, dict) else ""
    out = []
    for grp in ("default", "develop"):
        for n, v in ((d.get(grp) or {}).items() if isinstance(d.get(grp), dict) else ()):
            if not isinstance(v, dict):
                continue
            local = next((k for k in ("git", "path", "file", "editable") if v.get(k) not in (None, False)), None)
            src = f"pipenv {local}" if local else (f'registry = "{url(v.get("index"))}"' if srcs or "index" in v else "")
            out.append({"ecosystem": "PyPI", "name": n, "version": str(v.get("version") or "").lstrip("="), "source": src})
    return out


def _requirements(text: str) -> List[Dict]:
    out = []
    for raw in text.splitlines():
        s = raw.split(" #", 1)[0].strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*==\s*([0-9][^\s;,]*)\s*(?:;|$|\\|--hash)", s)
        if m:
            out.append({"ecosystem": "PyPI", "name": m.group(1), "version": m.group(3), "source": ""})
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*@\s*\S", s)
        if m:                                              # a direct URL requirement: that name is not from an index
            out.append({"ecosystem": "PyPI", "name": m.group(1), "version": "", "source": "url requirement"})
    return out


def _lock_reader(fn: str):
    if fn in ("package-lock.json", "npm-shrinkwrap.json"):
        return _npm_lock
    if fn == "yarn.lock":
        return _yarn_lock
    if fn == "pnpm-lock.yaml":
        return _pnpm_lock
    if fn in ("uv.lock", "poetry.lock", "pdm.lock"):
        return lambda t: _toml_lock(t, "PyPI")
    if fn == "Cargo.lock":
        return lambda t: _toml_lock(t, "crates.io")
    if fn == "Pipfile.lock":
        return _pipfile_lock
    if re.fullmatch(r"requirements[^/]*\.txt", fn):
        return _requirements
    return None


# --- registry configs ----------------------------------------------------------------------------------------------------------
def _npm_config(fn: str, text: str, out: Dict) -> None:
    """.npmrc (`@scope:registry=`, `registry=`), .yarnrc (space or colon forms, --registry flags), .yarnrc.yml (npmRegistryServer,
    npmScopes.<scope>.npmRegistryServer). A value that is not the public root makes its scope (or all of npm) private."""
    if fn == ".yarnrc.yml":
        in_scopes, scope, scope_ind = False, None, 0
        for raw in text.splitlines():
            if re.match(r"\s*(#|$)", raw):
                continue
            m = re.match(r"""^(\s*)(["']?)([^"':\s]+)\2\s*:\s*(.*?)\s*(\s#.*)?$""", raw)
            ind, key, value = (len(m.group(1)), m.group(3), m.group(4)) if m else (-1, "", "")
            placed = False
            if ind == 0:
                in_scopes, scope = key == "npmScopes", None
                placed = key == "npmRegistryServer"
                if placed and not _npm_root(value):
                    out["all"] = f"{fn}: npmRegistryServer is not the public registry"
                if in_scopes and value:
                    out["all"] = f"{fn}: npmScopes in a form that is not read"
            elif ind > 0 and in_scopes and (scope is None or ind <= scope_ind):
                scope, scope_ind = "@" + key.lstrip("@"), ind
                if value:
                    out["scopes"][scope] = f"{fn}: scope {scope} in a form that is not read"
            elif ind > 0 and scope and key == "npmRegistryServer":
                placed = True
                if not _npm_root(value):
                    out["scopes"][scope] = f"{fn} maps {scope} to another registry"
            if not placed:
                for v in re.findall(r"""npmRegistryServer["']?\s*:\s*("[^"]*"|'[^']*'|[^\s,}#]*)""", raw):
                    if not _npm_root(v):
                        out["all"] = f"{fn}: an npmRegistryServer that is not the public registry"
        return
    sep = r"(?:\s*:|\s)" if fn == ".yarnrc" else r"\s*="
    for line in text.splitlines():
        s = re.match(rf"""^\s*(["']?)(@[^:\s"']+):registry\1{sep}\s*(\S+)""", line)
        if s and not _npm_root(s.group(3)):
            out["scopes"][s.group(2)] = f"{fn} maps {s.group(2)} to another registry"
        r = re.match(rf"""^\s*(["']?)(?:--(?:[\w-]+\.)?)?registry\1{sep}\s*(\S+)""", line)
        if r and not _npm_root(r.group(2)):
            out["all"] = f"{fn} sets a registry that is not the public one"


def _all_pypi(urls: List[str]) -> bool:
    return bool(urls) and all(_public_url(u, PYPI_ORIGINS) for u in urls)


def _pip_options(fn: str, lines: List[str]) -> Optional[str]:
    """requirements: -i/--index-url/--extra-index-url must be PyPI; -f/--find-links, or another option with a URL, is private.
    pip.conf / pip.ini: index-url, extra-index-url (with continuation lines), find-links."""
    if fn.endswith(".txt"):
        for line in lines:
            if re.match(r"\s*(-f|--f)", line):
                return f"{fn} uses find-links"
            ix = re.match(r"\s*(?:-i\s*=?\s*|--(?:i|ex)[\w-]*(?:\s*=\s*|\s+))(\S+)", line)
            if ix:
                if not _all_pypi([ix.group(1)]):
                    return f"{fn} names an index that is not PyPI"
                continue
            if re.match(r"\s*-", line) and "://" in line and not re.match(r"\s*(-e|--ed)", line):
                return f"{fn} has an option with a URL that is not read"
        return None
    for i, line in enumerate(lines):
        m = re.match(r"\s*([A-Za-z_-]+)\s*[=:]\s*(.*)$", line)
        key = m.group(1).lower().replace("_", "-") if m else ""
        if key == "find-links":
            return f"{fn} uses find-links"
        if key not in ("index-url", "extra-index-url"):
            continue
        urls = re.sub(r"(^|\s)[#;].*$", "", m.group(2)).split()
        j = i + 1
        while j < len(lines) and re.match(r"\s+[^\s#;]", lines[j]):
            urls += lines[j].split()
            j += 1
        if not _all_pypi(urls):
            return f"{fn} names an index that is not PyPI"
    return None


_PY_INDEX_LISTS = {"pyproject.toml": r"tool\.(?:uv\.index|poetry\.source|pdm\.source)", "uv.toml": r"index", "pdm.toml": r"", "Pipfile": r"source"}
_PY_INDEX_KEYS = {"pyproject.toml": r"(?:^|\.)tool\.(?:uv|poetry|pdm)(?:\.|$)", "uv.toml": r"", "pdm.toml": r"", "Pipfile": r"^source\."}
_PY_EXPLICIT = r"tool\.uv\.index|tool\.poetry\.source|index"
_TOML_KEY = re.compile(r"""^\s*((?:[A-Za-z0-9_-]+|"[^"]*"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"[^"]*"|'[^']*'))*)\s*=\s*(.*)$""")


def _toml_indexes(base: str, fn: str, lines: List[str], pinned: Dict[str, str]) -> Optional[str]:
    """pyproject.toml ([[tool.uv.index]], [[tool.poetry.source]], [[tool.pdm.source]], tool.uv/poetry/pdm index keys), uv.toml, pdm.toml,
    Pipfile ([[source]]). An index that is not PyPI makes PyPI private unless it is explicit (uv `explicit = true`, poetry
    `priority = "explicit"`): an explicit index serves only the packages pinned to it ([tool.uv.sources]), which go to `pinned`."""
    entries, pins, table, entry, i = [], [], "", None, 0
    while i < len(lines):
        line = lines[i]
        i += 1
        h = re.match(r"\s*(\[\[?)\s*([^\]]+?)\s*\]\]?", line)
        if h:
            table = re.sub(r"""\s+|["']""", "", h.group(2))
            entry = ({"explicit_ok": bool(re.fullmatch(_PY_EXPLICIT, table))}
                     if h.group(1) == "[[" and re.fullmatch(_PY_INDEX_LISTS[base], table) else None)
            if entry is not None:
                entries.append(entry)
            continue
        kv = _TOML_KEY.match(line)
        if not kv:
            continue
        key = re.sub(r"""\s+|["']""", "", kv.group(1))
        full = f"{table}.{key}" if table else key
        value = kv.group(2)
        while value.lstrip().startswith("[") and "]" not in value and i < len(lines):
            value += " " + lines[i]
            i += 1
        strings = [a if a is not None else b for a, b in re.findall(r'"([^"]*)"|\'([^\']*)\'', value)]
        pin = re.fullmatch(r"tool\.uv\.sources\.([^.]+)(\.index)?", full) if base == "pyproject.toml" else None
        if pin:
            ixs = strings[:1] if pin.group(2) else re.findall(r"""\bindex\s*=\s*["']([^"']*)["']""", value)
            pins += [(_norm("pypi", pin.group(1)), x) for x in ixs]
            continue
        if entry is not None:
            if key == "name" and strings:
                entry["name"] = strings[0]
            if entry["explicit_ok"] and ((key == "explicit" and value.strip().startswith("true")) or (key == "priority" and strings[:1] == ["explicit"])):
                entry["explicit"] = True
            if key == "url":
                entry["url"] = "public" if _all_pypi(strings) else "other"
                continue
        if not re.search(_PY_INDEX_KEYS[base], full):
            continue
        last = key.split(".")[-1]
        if last == "find-links" or (_PY_INDEX_LISTS[base] and re.fullmatch(_PY_INDEX_LISTS[base], full)):
            return f"{fn} uses find-links or an inline list of indexes (not read)"
        if last in ("url", "index-url", "extra-index-url") and not _all_pypi(strings):
            return f"{fn} names an index that is not PyPI"
    by_name = {e.get("name"): e for e in entries}
    for name, ix in pins:
        if (by_name.get(ix) or {}).get("url") != "public":
            pinned[name] = f"{fn} pins it to the index {ix!r}, which is not PyPI"
    for e in entries:
        if e.get("explicit"):
            continue
        if (e["url"] == "other") if "url" in e else not re.fullmatch(r"pypi", str(e.get("name")), re.I):
            return f"{fn} names an index that is not PyPI"
    return None


def _private_reason(p: Dict, ctx: Dict) -> Optional[str]:
    eco, name, src, ver = p["ecosystem"], p["name"], p.get("source") or "", p.get("version") or ""
    if eco == "npm":
        if ctx["npm"]["all"]:
            return ctx["npm"]["all"]
        scope = name.split("/")[0] if name.startswith("@") else None
        if scope and scope in ctx["npm"]["scopes"]:
            return ctx["npm"]["scopes"][scope]
        if src and not _public_url(src, NPM_ORIGINS):
            return "resolved from a source that is not the public npm registry"
        if not ver or re.match(r"(git|github|gitlab|bitbucket|file|link|workspace|portal|patch|https?)[:+]", ver):
            return "not a registry version"
        return None
    if eco == "PyPI":
        if src:
            return _pypi_source_private(src)
        if ctx["pypi"]["index"]:
            return ctx["pypi"]["index"]
        return ctx["pypi"]["pinned"].get(_norm("pypi", name))
    if eco == "crates.io":
        return "a path or workspace crate" if not src else (None if _crates_io(src) else "not from crates.io")
    return "privacy is not decided for this ecosystem"


def privacy(src: str) -> Dict:
    """Per-package privacy for the npm, PyPI and crates.io copies in the tree's lockfiles. `restricted` is True when any copy is private
    or a config or lockfile could not be read: then only the public copies may be sent to a public advisory service."""
    src = os.path.abspath(src)
    npm = {"all": None, "scopes": {}}
    pypi = {"index": None, "pinned": {}}
    errors, locks, other, n = [], [], [], 0
    for dp, dns, fns in os.walk(src):
        dns[:] = sorted(d for d in dns if d not in (".git", "node_modules", "sdi-drift-out") and not os.path.islink(os.path.join(dp, d)))
        n += len(fns) + len(dns)
        if n > WALK_MAX:
            errors.append({"file": ".", "reason": f"more than {WALK_MAX} entries in the tree; privacy was not decided for the rest"})
            npm["all"] = pypi["index"] = "the tree is too large for the privacy decision"
            break
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, src).replace(os.sep, "/")
            if fn in _NPM_CFG or fn in _PY_CFG:
                text = _read_capped(p, CONFIG_MAX)
                if text is None:
                    errors.append({"file": rel, "reason": "registry config not read (symlink, not a regular file, or over 1 MiB)"})
                    if fn in _NPM_CFG:
                        npm["all"] = f"{rel} could not be read"
                    else:
                        pypi["index"] = f"{rel} could not be read"
                    continue
                if fn in _NPM_CFG:
                    _npm_config(fn, text, npm)
                elif fn in ("pip.conf", "pip.ini"):
                    pypi["index"] = pypi["index"] or _pip_options(rel, text.splitlines())
                else:
                    pypi["index"] = pypi["index"] or _toml_indexes(fn.lstrip(".") if fn == ".pdm.toml" else fn, rel, text.splitlines(), pypi["pinned"])
            reader = _lock_reader(fn)
            if reader:
                locks.append((rel, p, reader))
                if fn.endswith(".txt"):
                    text = _read_capped(p, CONFIG_MAX)
                    if text is not None:
                        pypi["index"] = pypi["index"] or _pip_options(rel, text.splitlines())
            elif fn in OTHER_LOCKS:
                other.append(rel)
    ctx = {"npm": npm, "pypi": pypi}
    seen: Dict[Tuple[str, str, str], Dict] = {}
    for rel, p, reader in locks:
        text = _read_capped(p, LOCK_MAX)
        try:
            if text is None:
                raise ValueError("not read (symlink, not a regular file, or over 32 MiB)")
            got = reader(text)
        except (ValueError, TypeError, AttributeError, RecursionError) as e:
            eco = "npm" if os.path.basename(rel) in NPM_LOCKS else "crates.io" if rel.endswith("Cargo.lock") else "PyPI"
            errors.append({"file": rel, "ecosystem": eco, "reason": f"lockfile not parsed: {str(e)[:160]}"})
            continue                                       # its packages are unknown: never sent (restricted), listed as a gap
        for q in got:
            k = (q["ecosystem"], _norm(q["ecosystem"], q["name"]), q.get("version") or "")
            e = seen.setdefault(k, {"ecosystem": q["ecosystem"], "name": q["name"], "version": k[2], "files": [], "private": None})
            if rel not in e["files"]:
                e["files"].append(rel)
            e["private"] = e["private"] or _private_reason(q, ctx)     # each copy is decided with its own source; private wins
    pkgs = list(seen.values())          # lockfiles are parsed after the walk, so every config of the tree was read before any decision
    priv_names = {(e["ecosystem"], _norm(e["ecosystem"], e["name"])): e["private"] for e in pkgs if e["private"]}
    for e in pkgs:   # one private copy makes every copy and version of that name private (PyPI names compared normalized)
        r = priv_names.get((e["ecosystem"], _norm(e["ecosystem"], e["name"])))
        if r and not e["private"]:
            e["private"] = f"another copy of this name is private: {r}"
    pkgs.sort(key=lambda e: (e["ecosystem"], _norm(e["ecosystem"], e["name"]), e["version"]))
    restricted = bool(errors) or any(e["private"] for e in pkgs) or bool(npm["all"] or npm["scopes"] or pypi["index"] or pypi["pinned"])
    return {"packages": pkgs, "lockfiles": sorted(r for r, _, _ in locks), "other_lockfiles": sorted(other), "errors": errors,
            "npm": {"all": npm["all"], "scopes": sorted(npm["scopes"])}, "pypi": {"index": pypi["index"], "pinned": sorted(pypi["pinned"])},
            "restricted": restricted}


def is_private(priv: Optional[Dict], eco: str, name: str) -> bool:
    """For a package that is not in a lockfile (a manifest pin): private when any copy of the name is, or its ecosystem's config says so.
    Ecosystems whose privacy is not decided here count as private in restricted mode (fail closed)."""
    if not priv or not priv.get("restricted"):
        return False
    if eco not in DECIDED or eco == "crates.io":
        return True
    key = _norm(eco, name)
    if any(e["private"] and e["ecosystem"] == eco and _norm(eco, e["name"]) == key for e in priv["packages"]):
        return True
    if eco == "npm":
        return bool(priv["npm"]["all"]) or (name.startswith("@") and name.split("/")[0] in priv["npm"]["scopes"])
    return bool(priv["pypi"]["index"]) or key in priv["pypi"]["pinned"]


def ecosystem_private(priv: Optional[Dict], eco: str) -> bool:
    """Does any package of the ecosystem (or its config, or an unread lockfile) need to stay private? Tools that send the whole ecosystem's
    package list to a public service (pip-audit, npm audit) are withheld then."""
    if not priv or not priv.get("restricted"):
        return False
    if eco == "npm" and (priv["npm"]["all"] or priv["npm"]["scopes"]):
        return True
    if eco == "PyPI" and (priv["pypi"]["index"] or priv["pypi"]["pinned"]):
        return True
    return any(e["private"] and e["ecosystem"] == eco for e in priv["packages"]) or any(x.get("ecosystem") == eco for x in priv["errors"])


def privacy_gaps(priv: Optional[Dict]) -> List[Dict]:
    """Report gaps for restricted mode: private packages (not checked: private registry), unread configs/lockfiles, and lockfiles whose
    ecosystem privacy is not decided here (not sent while private registries are configured)."""
    if not priv or not priv.get("restricted"):
        return []
    gaps = []
    by: Dict[str, List[Dict]] = {}
    for e in priv["packages"]:
        if e["private"]:
            by.setdefault(e["ecosystem"], []).append(e)
    for eco, es in sorted(by.items()):
        names = sorted({e["name"] for e in es})
        why = sorted({e["private"] for e in es})
        gaps.append({"kind": "dependency_not_checked_private", "category": "dependencies",
                     "reason": f"not checked: private registry. {len(es)} {eco} package cop{'y' if len(es) == 1 else 'ies'} ({len(names)} name(s): "
                               f"{', '.join(names[:15])}{' ...' if len(names) > 15 else ''}) were never sent to a public advisory service; "
                               f"why: {'; '.join(why[:3])}"[:900]})
    for err in priv["errors"][:20]:
        gaps.append({"kind": "dependency_privacy_unread", "category": "dependencies",
                     "reason": f"{err['file']}: {err['reason']}; its packages were not sent and not checked (privacy could not be decided)"})
    if priv["other_lockfiles"]:
        gaps.append({"kind": "dependency_not_checked_privacy_mode", "category": "dependencies",
                     "reason": "not checked: private registries are configured and package privacy is decided here only for npm, PyPI and "
                               "crates.io, so these files were not sent: " + ", ".join(priv["other_lockfiles"][:20])})
    return gaps


def public_components(priv: Dict, pins: Dict) -> Tuple[List[Dict], Dict[str, Dict]]:
    """CycloneDX components for restricted mode: the public lockfile copies and the public npm manifest pins only. Returns (components,
    purl -> {name, version, ecosystem, locations: [{file, line, pinned}]})."""
    from urllib.parse import quote
    kind = {"npm": "npm", "PyPI": "pypi", "crates.io": "cargo"}
    index: Dict[str, Dict] = {}
    for e in priv["packages"]:
        if e["private"] or not e["version"] or e["ecosystem"] not in kind:
            continue
        nm = _norm("pypi", e["name"]) if e["ecosystem"] == "PyPI" else e["name"]
        purl = f"pkg:{kind[e['ecosystem']]}/{quote(nm, safe='/')}@{quote(e['version'], safe='')}"
        rec = index.setdefault(purl, {"name": e["name"], "version": e["version"], "ecosystem": e["ecosystem"], "locations": []})
        rec["locations"] += [{"file": f, "line": 0, "pinned": False} for f in e["files"]]
    for p in pins.values():
        if p.get("ecosystem") != "npm" or is_private(priv, "npm", p["name"]):
            continue
        purl = f"pkg:npm/{quote(p['name'], safe='/')}@{quote(p['version'], safe='')}"
        rec = index.setdefault(purl, {"name": p["name"], "version": p["version"], "ecosystem": "npm", "locations": []})
        rec["locations"] += [dict(l, pinned=True) for l in p["locations"]]
    comps = [{"type": "library", "name": r["name"], "version": r["version"], "purl": purl} for purl, r in sorted(index.items())]
    return comps, index
