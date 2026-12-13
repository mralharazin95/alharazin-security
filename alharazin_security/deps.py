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
    output); `-r file` / `-c file` parents, or no annotation, mean declared here (direct)."""
    out, cur, via = {}, None, []

    def flush():
        if cur:
            pk = [v for v in via if not v.startswith(("-r", "-c"))]
            out[cur] = ("transitive", pk) if via and len(pk) == len(via) else ("direct", pk)
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(==|>=|~=|<=|!=|<|>|@|;|$)", s) if s and not s.startswith(("#", "-")) else None
        if m:
            flush()
            cur, via = _norm("pypi", m.group(1)), []
            continue
        v = re.match(r"#\s*via\s*(.*)$", s)
        if v and cur:
            via += re.findall(r"-[rc]\s+\S+|\S+", v.group(1).strip())
            continue
        c = re.match(r"#\s+(-[rc]\s+\S+|[A-Za-z0-9][A-Za-z0-9._-]*)\s*$", s)
        if c and cur and via is not None and line.startswith("    #"):
            via.append(c.group(1))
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
    norm = (lambda n: _norm("pypi", n)) if kind == "poetry" else (lambda n: n.lower())
    nodes = {}
    by_name: Dict[str, List[str]] = {}
    dup = set()
    for p in pkgs:
        if not p.get("name"):
            continue
        k = f"{norm(p['name'])}@{p.get('version', '')}"
        if k in nodes:
            dup.add(k)                                    # same name@version from two sources: identity is ambiguous (codex-orch2 DP-01)
            continue
        nodes[k] = p
        by_name.setdefault(norm(p["name"]), []).append(k)
    out: Dict[str, Tuple[str, List[str], bool]] = {}
    amb = []
    for k, p in nodes.items():
        kids = []
        for d in p["deps"]:
            toks = d.split()
            if not toks:
                continue                                              # DP-03: an empty entry is skipped, never indexed
            dn, dv = norm(toks[0]), (toks[1] if len(toks) > 1 else None)
            if dv is not None:
                ck = f"{dn}@{dv}"
                if ck in dup:
                    amb.append(f"{k}->{d} (same name and version from several sources)")
                elif ck in nodes:
                    kids.append(ck)
                else:
                    amb.append(f"{k}->{d}")
            elif len(by_name.get(dn, [])) == 1:
                kids.append(by_name[dn][0])
            elif by_name.get(dn):
                amb.append(f"{k}->{dn} (several versions)")
        out[k] = (p.get("version", ""), kids, not p.get("source"))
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
                    if d == want or (want is None and d.split("@")[0] == name.lower()):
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


def reachability(src: str, eco: str, name: str, max_files: int = 4000) -> Dict[str, object]:
    """Import-level reachability for PyPI and npm packages: is the package imported by name anywhere outside tests and vendored code?
    Being imported is NOT proof that the vulnerable function is reached; not being imported by this name is not proof either (a
    distribution's import name can differ, for example PyYAML -> yaml). Other ecosystems: not_analysed."""
    eco = (eco or "").lower()
    if eco not in ("pypi", "npm"):
        return {"reachability": "not_analysed", "reachability_basis": f"no import-level analysis for {eco or 'this ecosystem'}"}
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
        return {"reachability": "imported", "reachability_basis": "imported by name (the vulnerable function is not traced)", "imported_in": sorted(hits)[:10]}
    return {"reachability": "not_imported_by_name", "reachability_basis": "no import of this name outside tests/vendor; the import name may differ from the package name"}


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
    if rel == "direct":
        return {"remediation": f"set the declared version to {up} ({note})", "remediation_feasibility": "direct-upgrade"}
    if rel == "transitive":
        return {"remediation": f"upgrade a parent on the dependency path, or force {ev.get('package')} {up} with the ecosystem's override "
                               f"(npm overrides, yarn resolutions, Poetry constraint, cargo update -p, Maven dependencyManagement, Gradle constraints); {note}",
                "remediation_feasibility": "via-parent-or-override"}
    return {"remediation": f"{note}; the dependency relationship is unknown", "remediation_feasibility": "unknown"}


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
        roots = sorted(k for k, v in g.items() if k != "_ambiguous" and v[2]) if kind == "cargo" else sorted(k for k in decl if k in names)
        want = _norm("pypi", name) if kind == "poetry" else name.lower()
        if out["relationship"] == "direct" and kind == "cargo" and g:
            kids = {c for r in roots for c in g.get(r, ("", [], False))[1]}
            if f"{want}@{ver}" not in kids:               # declared name, but THIS version is not a member's direct dependency
                out.update({"relationship": "transitive",
                            "relationship_basis": out["relationship_basis"] + f"; but {want}@{ver} is not a direct dependency of a workspace member in {base}"})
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
        paths = tree_paths(_read(tf) or "", name, ver) if tf else []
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
        out["paths_status"] = ("direct declaration" if out["relationship"] == "direct" else
                               "not analysed: go.mod marks indirect requirements but holds no graph; `go mod graph` needs the Go toolchain and module downloads")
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


def _vkey(v: str):
    """A loose ordering key for common version strings: 1.2 == 1.2.0 < 1.2.1 < 1.2.10; a pre-release (1.2.0-rc.1, 1.2rc1, 1.2.0.M1) sorts
    before its release. Not a full PEP 440 or Maven ordering: used only to place versions against advisory ranges; raw ranges are kept."""
    toks = re.findall(r"\d+|[A-Za-z]+", str(v or ""))
    i = 0
    while i < len(toks) and toks[i].isdigit():
        i += 1
    rel = [int(t) for t in toks[:i]]
    while rel and rel[-1] == 0:
        rel.pop()                                         # only the release part is zero-padded
    rest = [(1, int(t), "") if t.isdigit() else (0, 0, t.lower()) for t in toks[i:]]
    return tuple((1, n, "") for n in rel) + (tuple(rest) if rest and rest[0][0] == 0 else ((0, 1, ""),) + tuple(rest))


def affected(version: str, ranges: List[dict]) -> bool:
    """True when `version` is inside any ECOSYSTEM/SEMVER interval: [introduced, fixed) or [introduced, last_affected]."""
    v = _vkey(version)
    for r in ranges:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        lo = None
        for e in r.get("events") or []:
            if "introduced" in e:
                lo = e["introduced"]
            elif lo is not None and ("fixed" in e or "last_affected" in e):
                low_ok = lo in ("0", "") or _vkey(lo) <= v
                if low_ok and ("fixed" in e and v < _vkey(e["fixed"]) or "last_affected" in e and v <= _vkey(e["last_affected"])):
                    return True
                lo = None
        if lo is not None and (lo in ("0", "") or _vkey(lo) <= v):
            return True                                   # introduced with no end: every later version is affected
    return False


def fix_for(version: str, ranges: List[dict]) -> Optional[str]:
    """The `fixed` event of the ECOSYSTEM/SEMVER range that contains `version`, if the range data has one."""
    v = _vkey(version)
    for r in ranges:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        intro = None
        for e in r.get("events") or []:
            if "introduced" in e:
                intro = e["introduced"]
            elif "fixed" in e and intro is not None:
                if (intro in ("0", "") or _vkey(intro) <= v) and v < _vkey(e["fixed"]):
                    return e["fixed"]
                intro = None
    return None


def observation(ids: List[str], aliases: List[str], severity: str, cwe: str, vulns: List[dict], name: str, rule_id: str = "", fid: str = "") -> dict:
    rng, fixed = [], []
    for v in vulns:
        r, f = _ranges(v, name)
        rng += r; fixed += f
    return {"ids": sorted(ids), "aliases": sorted(set(aliases)), "severity": severity, "cwe": cwe, "affected_ranges": rng,
            "fixed_versions": sorted(set(fixed)), "summary": next((v.get("summary") for v in vulns if v.get("summary")), "")[:200],
            "original_rule_id": rule_id, "original_id": fid}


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
        ver = item[3] or ""
        for o in obs:
            o["fixed_for_resolved_version"] = fix_for(ver, o.get("affected_ranges") or [])
        cands = sorted({e["fixed"] for o in obs for r in o.get("affected_ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")
                        for e in r.get("events") or [] if isinstance(e, dict) and "fixed" in e and _vkey(e["fixed"]) > _vkey(ver)}, key=_vkey)
        clear = [c for c in cands if not any(affected(c, o.get("affected_ranges") or []) for o in obs)]
        g.evidence["upgrade_to"] = clear[0] if clear else None   # the lowest fixed version outside EVERY advisory's ranges, or none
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
            f.evidence.update(reachability(src, f.evidence.get("ecosystem", ""), f.evidence["package"]))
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
