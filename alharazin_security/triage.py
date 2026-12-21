"""Context triage of scanner findings (hardening P1, precision). Deterministic, conservative and transparent:

- it never confirms anything and never deletes anything;
- a scanner signal that the code context shows is not a vulnerability location is moved from `findings` to `raw_signals` with the rule that
  decided it and the reason, so findings.json and REPORT.md still show it (state `raw`);
- a signal that is real but filed under the wrong weakness is kept and re-classified, with the original CWE recorded;
- agent/manual findings, confirmed and rejected findings are never moved by T1-T5; files that are not Python, are missing, are symlinks, do not
  parse, or resolve outside the repository are left alone (no context means no decision); when the scanner output does not belong to the
  current source tree (input hash differs) T1-T5 do not run at all.

States of a record: raw (raw_signals) -> needs_validation (findings) -> confirmed (only with verified trusted evidence) / rejected (reviewed).
Rules (version TRIAGE_VERSION, v2 after the independent review of v1, acceptance/hardening/10-qa):
  T1 import-only   Bandit import rules whose import is only a hint for a call-site rule (B403 pickle, B404 subprocess, B405-B410 XML parsers):
                   moved to raw; when a promoted finding in the same file has a related CWE the import is added to its `corroborated_by`.
                   Import rules where the import itself is the weakness (B401, B402, B411-B415) are never moved.
  T2 const-argv    B603/B607 on a `subprocess` call (resolved through the file's imports, exactly one such call on the line) whose argument list
                   is a literal of string constants and that passes no keyword outside a fixed safe set (no executable=, env=, cwd=, **kwargs).
  T3 dashdash      as T2, but every non-constant argument follows a literal "--", and the executable is not a wrapper or interpreter
                   (sh, bash, python, env, xargs, ssh, sudo, ...), for which "--" protects nothing.
  T4 argv-inject   B603 as T3 but with a non-constant argument before any "--" and a non-wrapper executable: kept, CWE-78 -> CWE-88.
  T5 partial-path  B607 on a constant, non-wrapper executable with only safe keywords, when no Python file of the repository (regular files,
                   not followed through symlinks, <= 2 MiB) mentions PATH, putenv or a mutation of os.environ: moved to raw.
  T6 duplicate     two promoted records of SAST or agent origin (bandit, semgrep, sdi-drift-audit; never dependency, secret or IaC tools),
                   not confirmed/rejected, same file, same CWE, same line (line > 0) and either the same rule or one agent claim and one
                   scanner record (two different rules of one origin stay separate): the scanner one (or the later one) moves to raw as a
                   duplicate; the kept record takes the higher severity and lists the other in `corroborated_by`.
"""
import ast
import os
import re
import stat
from typing import Dict, List, Optional, Set

TRIAGE_VERSION = "2"
SCANNERS = ("bandit", "semgrep")
DEDUP_TOOLS = ("bandit", "semgrep", "sdi-drift-audit")
_IMPORT_HINT_RULES = {"B403", "B404", "B405", "B406", "B407", "B408", "B409", "B410"}
_SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}
_SAFE_KW = {"check", "capture_output", "text", "timeout", "stdout", "stderr", "encoding", "errors", "universal_newlines", "close_fds", "bufsize",
            "shell"}                                 # stdin= and input= can feed a program to an interpreter: never "safe" (re-review)
_WRAPPERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "busybox", "env", "xargs", "ssh", "sudo", "su", "doas", "timeout",
             "nice", "nohup", "setsid", "stdbuf", "chroot", "flock", "watch", "time", "exec", "eval", "find", "parallel", "script", "strace",
             "perl", "ruby", "node", "deno", "bun", "php", "lua", "Rscript", "osascript", "powershell", "pwsh", "cmd", "cmd.exe", "awk", "gawk",
             "sed", "git", "make", "docker", "kubectl", "npx", "uv", "pipx"}
# RR-7: "--" and the T4 re-classification are only trusted for executables known not to run other programs or interpret their input
_NON_LAUNCHERS = {"ping", "ping6", "ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "du", "df", "stat", "file", "md5sum", "sha256sum",
                  "sha1sum", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "chmod", "chown", "ln", "tar", "gzip", "gunzip", "zip", "unzip", "convert",
                  "identify", "ffmpeg", "ffprobe", "pdftotext", "dig", "nslookup", "host", "whois", "traceroute", "curl", "wget", "diff", "sort",
                  "uniq", "cut", "tr", "basename", "dirname", "realpath", "readlink", "id", "whoami", "date", "echo", "printf"}
_RELATED = {"pickle": {"CWE-502"}, "subprocess": {"CWE-78", "CWE-88"}, "xml": {"CWE-611", "CWE-776", "CWE-20"}, "lxml": {"CWE-611", "CWE-20"}}
_SEV = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_MAX_PY = 2 << 20


DEP_CWES = ("CWE-1395", "CWE-1104", "CWE-937", "CWE-1035")   # dependency track, whatever the category says

def _safe_file(repo: str, rel: str) -> Optional[str]:
    parts = (rel or "").replace("\\", "/").split("/")
    if not rel or rel.startswith("/") or ".." in parts:
        return None
    root = os.path.realpath(repo)
    cur = root
    for comp in parts:                               # no symlink anywhere below the repository root
        cur = os.path.join(cur, comp)
        if os.path.islink(cur):
            return None
    return cur if os.path.isfile(cur) else None


def _read_at(dfd: int, name: str) -> Optional[str]:
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""                                   # not a regular file (FIFO, device): nothing to read, no signal
        chunks, n = [], 0
        while n <= _MAX_PY:                             # os.read may return fewer bytes than asked: read to the end
            c = os.read(fd, 1 << 16)
            if not c:
                break
            chunks.append(c); n += len(c)
    except OSError:
        return None                                     # unreadable: no rule applies, the finding is kept (never aborts triage)
    finally:
        os.close(fd)
    return None if n > _MAX_PY else b"".join(chunks).decode("utf-8", "replace")


def _read(p: str) -> Optional[str]:
    from . import _io
    try:
        with _io.open_regular(p, "rb") as fh:          # WP-S2: no symlink/FIFO/device, swap refused
            chunks, n = [], 0
            while n <= _MAX_PY:                        # os.read may return fewer bytes than asked: read to the end
                c = os.read(fh.fileno(), 1 << 16)
                if not c:
                    break
                chunks.append(c); n += len(c)
    except OSError:
        return None                                    # unreadable (MR2: an EIO never aborts triage)
    return None if n > _MAX_PY else b"".join(chunks).decode("utf-8", "replace")


class _File:
    def __init__(self, tree: ast.AST):
        self.tree = tree
        self.mod_aliases: Set[str] = set()     # names bound to the subprocess module
        self.func_aliases: Set[str] = set()    # names bound to subprocess functions
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.name == "subprocess":
                        self.mod_aliases.add(a.asname or "subprocess")
            elif isinstance(n, ast.ImportFrom) and n.module == "subprocess":
                for a in n.names:
                    if a.name in _SUBPROCESS_FUNCS:
                        self.func_aliases.add(a.asname or a.name)

    def other_launchers_on(self, line: int) -> bool:
        """RR-8: os.system/os.popen/os.spawn*/os.exec*/pty.spawn or any *Popen on the line besides the subprocess call."""
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call) and getattr(n, "lineno", -1) <= line <= (getattr(n, "end_lineno", None) or -1):
                fn = n.func
                name = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
                if name in ("system", "popen", "Popen", "spawn") or re.match(r"^(spawn|exec)[lvpe]*$", name or ""):
                    if not (isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in self.mod_aliases) and name not in self.func_aliases:
                        return True
        return False

    def calls_on(self, line: int) -> List[ast.Call]:
        out = []
        for n in ast.walk(self.tree):
            if not isinstance(n, ast.Call) or not (getattr(n, "lineno", -1) <= line <= (getattr(n, "end_lineno", None) or -1)):
                continue
            fn = n.func
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in self.mod_aliases and fn.attr in _SUBPROCESS_FUNCS:
                out.append(n)
            elif isinstance(fn, ast.Name) and fn.id in self.func_aliases:
                out.append(n)
        return out


def _read_rel(repo: str, rel: str) -> Optional[str]:
    """RR-12: open every component relative to its parent directory with O_NOFOLLOW (no path-based check-then-use), so a component swapped for
    a symlink between check and use cannot redirect the read outside the repository."""
    parts = (rel or "").replace("\\", "/").split("/")
    if not rel or rel.startswith("/") or ".." in parts or "" in parts:
        return None
    flags_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.path.realpath(repo), flags_dir)
    except OSError:
        return None
    try:
        for comp in parts[:-1]:
            nfd = os.open(comp, flags_dir, dir_fd=fd)
            os.close(fd); fd = nfd
        ffd = os.open(parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=fd)
    except (OSError, ValueError, NotImplementedError):            # NUL in a scanner-supplied name, unsupported dir_fd: no read, no leak
        os.close(fd)
        return None
    os.close(fd)
    try:
        if not stat.S_ISREG(os.fstat(ffd).st_mode):
            return None
        chunks, n = [], 0
        while n <= _MAX_PY:
            c = os.read(ffd, 1 << 16)
            if not c:
                break
            chunks.append(c); n += len(c)
    except OSError:
        return None
    finally:
        os.close(ffd)
    return None if n > _MAX_PY else b"".join(chunks).decode("utf-8", "replace")


def _load(repo: str, rel: str, cache: Dict) -> Optional[_File]:
    if rel not in cache:
        f = None
        src = _read_rel(repo, rel) if (rel or "").endswith(".py") and os.open is not None else None
        if src is not None:
            try:
                f = _File(ast.parse(src))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                f = None
        cache[rel] = f
    return cache[rel]


def _shape(call: ast.Call):
    """('const'|'dashdash'|'inject'|'unknown', detail, executable basename or None)."""
    for k in call.keywords:
        if k.arg is None:
            return "unknown", "**kwargs passed", None
        if k.arg not in _SAFE_KW:
            return "unknown", f"keyword {k.arg}= can change what runs", None
        if k.arg == "shell" and not (isinstance(k.value, ast.Constant) and k.value.value is False):
            return "unknown", "shell argument present", None
    if len(call.args) != 1 or not isinstance(call.args[0], (ast.List, ast.Tuple)):
        return "unknown", "argument list is not a single literal", None
    elts = call.args[0].elts
    if not elts or any(isinstance(e, ast.Starred) for e in elts):
        return "unknown", "empty or starred argument list", None
    e0 = elts[0]
    if not (isinstance(e0, ast.Constant) and isinstance(e0.value, str)):
        return "unknown", "the executable itself is not a constant", None
    exe = os.path.basename(e0.value)
    const = [isinstance(e, ast.Constant) and isinstance(e.value, str) for e in elts]
    if all(const):                                  # no input reaches it: stdin=/input= are not in the safe keyword set
        return "const", "every argument is a string constant", exe
    if exe in _WRAPPERS or re.match(r"^(python|perl|ruby|node|php|pypy)[\d.]*$", exe) or exe not in _NON_LAUNCHERS:
        return "unknown", f"{exe} may run or interpret its arguments (not on the non-launcher allow-list)", exe
    first_var = const.index(False)
    if any(isinstance(e, ast.Constant) and e.value == "--" for e in elts[1:first_var]):
        return "dashdash", f"non-constant arguments start at position {first_var}, after a literal '--'", exe
    return "inject", f"non-constant argument at position {first_var} with no '--' before it", exe


def _path_touched(repo: str, cache: Dict) -> bool:
    """Conservative: any regular .py file mentioning PATH, putenv or mutating os.environ counts; anything unreadable counts as touched."""
    key = "\0path-touched"
    if key not in cache:
        hit, seen = False, 0
        errors = []
        walker = os.fwalk(os.path.realpath(repo), follow_symlinks=False, onerror=errors.append) if hasattr(os, "fwalk") else \
            ((dp, dns, fns, None) for dp, dns, fns in os.walk(os.path.realpath(repo), followlinks=False))
        for dp, dns, fns, dfd in walker:                 # RR-12: fd-based walk, files opened relative to their directory fd
            dns[:] = [d for d in dns if not d.startswith(".") and d not in ("node_modules", "sdi-drift-out")]
            for fn in fns:
                if not fn.endswith(".py"):
                    continue
                seen += 1
                t = _read_at(dfd, fn) if dfd is not None else (None if os.path.islink(os.path.join(dp, fn)) else _read(os.path.join(dp, fn)))
                if t is None or seen > 20000 or re.search(r"""['"]PATH['"]|\bputenv\b|environ\s*(\[|\.update|\.setdefault|\.pop|\|=)|\bos\.environ\s*=""", t):
                    hit = True
                    break
            if hit:
                break
        cache[key] = hit or bool(errors)                # an unreadable folder counts as "PATH may be touched" (conservative)
    return cache[key]


def _to_raw(f: Dict, rule: str, reason: str, **extra) -> Dict:
    r = dict(f)
    r["triage"] = dict({"version": TRIAGE_VERSION, "rule": rule, "reason": reason, "state": "raw"}, **extra)
    return r


def _ev(f: Dict) -> Dict:
    ev = f.get("evidence")
    if not isinstance(ev, dict):
        ev = {}
    else:
        ev = dict(ev)
    f["evidence"] = ev
    return ev


def triage(doc: Dict, repo: str, scan_doc: Optional[Dict] = None) -> List[str]:
    """Mutates doc: moves context-settled scanner signals to doc['raw_signals'], re-classifies T4, merges same-line duplicates. Returns notes."""
    cache: Dict = {}
    keep: List[Dict] = []
    raw: List[Dict] = list(doc.get("raw_signals") or [])
    imports: List[Dict] = []
    counts: Dict[str, int] = {}
    notes: List[str] = []
    context_ok = True
    if scan_doc is not None:
        from .findings import tree_hash, tree_complete
        run = scan_doc.get("run") or {}
        want = run.get("input_hash") or ""
        root = os.path.realpath(repo)
        scanned = os.path.realpath(os.path.join(root, run.get("scan_root") or "."))
        try:
            # RR-9: a truncated/unreadable hash cannot bind the scan to this source; a sub-directory scan is compared on that sub-tree
            context_ok = (tree_complete(want) and (scanned == root or scanned.startswith(root + os.sep)) and want == tree_hash(scanned))
        except OSError:
            context_ok = False
        if not context_ok:
            notes.append("context triage T1-T5 skipped: the scanner output was not produced from the current source tree (input hash differs)")
    for f in doc.get("findings", []):
        if not context_ok or f.get("tool") not in SCANNERS or f.get("verdict") in ("confirmed", "rejected"):
            keep.append(f)
            continue
        rid = str(f.get("rule_id") or "")
        if f.get("tool") == "bandit" and rid in _IMPORT_HINT_RULES:
            imports.append(f)
            continue
        if f.get("tool") == "bandit" and rid in ("B603", "B607"):
            src = _load(repo, f.get("file") or "", cache)
            calls = src.calls_on(int(f.get("line") or 0)) if src is not None else []
            if len(calls) == 1 and not src.other_launchers_on(int(f.get("line") or 0)):
                shape, detail, exe = _shape(calls[0])
                if rid == "B607" and shape in ("const", "dashdash") and _path_touched(repo, cache):
                    shape = "unknown"                 # a partial path is only settled when nothing in the repository controls PATH (re-review)
                if shape == "const":
                    raw.append(_to_raw(f, "T2 const-argv", "no input reaches the command: " + detail)); counts["T2"] = counts.get("T2", 0) + 1
                    continue
                if shape == "dashdash":
                    raw.append(_to_raw(f, "T3 dashdash", "values cannot be read as options: " + detail)); counts["T3"] = counts.get("T3", 0) + 1
                    continue
                if rid == "B607" and shape == "inject" and not _path_touched(repo, cache):
                    raw.append(_to_raw(f, "T5 partial-path", f"`{exe}` named without a path; no Python file in the repository touches PATH or "
                                          "os.environ, so exploiting it needs control of the server's PATH")); counts["T5"] = counts.get("T5", 0) + 1
                    continue
                if rid == "B603" and shape == "inject":
                    from .standards import in_cwe_top25
                    f = dict(f)
                    _ev(f)["triage"] = {"version": TRIAGE_VERSION, "rule": "T4 argv-inject", "reclassified_from": f.get("cwe"),
                                        "reason": "list argv without a shell and a non-wrapper executable: not command injection; option injection "
                                                  "is possible: " + detail}
                    f["cwe"] = "CWE-88"; f["cwe_top25_2025"] = in_cwe_top25("CWE-88"); counts["T4"] = counts.get("T4", 0) + 1
        keep.append(f)
    # T6: same-line duplicates among SAST/agent records; agent claims are kept in preference to scanner records
    seen: List[Dict] = []
    deduped: List[Dict] = []
    order = {id(f): i for i, f in enumerate(keep)}
    for f in sorted(keep, key=lambda x: (x.get("tool") in SCANNERS, order[id(x)])):
        if (f.get("tool") in DEDUP_TOOLS and f.get("verdict") not in ("confirmed", "rejected") and isinstance(f.get("line"), int) and f["line"] > 0
                and _ev(f).get("kind") != "hardening"):     # a hardening note never absorbs, or is absorbed by, a finding (closure review)
            twin = next((s for s in seen if _ev(s).get("kind") != "hardening" and s.get("file") == f.get("file") and s.get("cwe") == f.get("cwe") and s.get("line") == f.get("line")
                         and (s.get("rule_id") == f.get("rule_id") or (s.get("tool") in SCANNERS) != (f.get("tool") in SCANNERS))), None)
            if twin is not None:
                twin["corroborated_by"] = list(twin.get("corroborated_by") or []) + [f"{f.get('tool')}:{f.get('rule_id')}@{f.get('line')}"]
                if _SEV.get(str(f.get("severity")), 0) > _SEV.get(str(twin.get("severity")), 0):
                    _ev(twin)["severity_merged_from"] = {"severity": twin.get("severity"), "raised_by": f.get("id")}
                    twin["severity"] = f.get("severity")
                raw.append(_to_raw(f, "T6 duplicate", f"same file, line and {f.get('cwe')} as {twin.get('id')}", duplicate_of=twin.get("id")))
                counts["T6"] = counts.get("T6", 0) + 1
                continue
            seen.append(f)
        deduped.append(f)
    deduped.sort(key=lambda f: order[id(f)])
    # T1: import-hint rules
    for f in imports:
        mod = str(f.get("message") or "")
        related: Set[str] = set()
        for name, cwes in _RELATED.items():
            if re.search(r"\b" + re.escape(name) + r"\b", mod):
                related |= cwes
        target = next((k for k in deduped if k.get("file") == f.get("file") and k.get("verdict") != "rejected" and k.get("cwe") in related), None)
        if target is not None:
            target["corroborated_by"] = list(target.get("corroborated_by") or []) + [f"{f.get('tool')}:{f.get('rule_id')}@{f.get('line')}"]
            raw.append(_to_raw(f, "T1 import-only", f"module import, not a call site; corroborates {target.get('id')} in the same file", corroborates=target.get("id")))
        else:
            raw.append(_to_raw(f, "T1 import-only", "module import, not a call site; no promoted finding in this file uses it"))
        counts["T1"] = counts.get("T1", 0) + 1
    from . import cwe as _cwe
    for f in deduped:
        if f.get("verdict") != "confirmed":
            _cwe.annotate(f)
    annotate_pipeline(deduped, raw)
    doc["findings"] = deduped
    doc["raw_signals"] = raw
    if counts:
        notes.append(f"context triage v{TRIAGE_VERSION}: " + ", ".join(f"{k} x{v}" for k, v in sorted(counts.items())) +
                     "; moved signals stay in findings.json `raw_signals` and in REPORT.md (nothing deleted, nothing confirmed)")
    return notes


# ---------------------------------------------------------------- detection pipeline annotations (generalization step 3)
# Stages a record passes through. Nothing is ever removed by a stage; a record records the furthest stage it reached.
#   raw         scanner signal kept in raw_signals (not a finding)
#   correlated  a finding corroborated by another tool or rule, or merged duplicates
#   contextual  a finding the context rules looked at and kept (or a scanner finding they could not settle)
#   criticized  an independent reviewer attached a review (verdict kept, rejected with a reason, or unresolved)
#   confirmed   only with verified trusted evidence (never from model confidence)
TRACK_OF_CATEGORY = {"dependencies": "dependency", "secrets": "secrets", "iac": "config", "container": "config"}
_BL = {"CWE-639", "CWE-862", "CWE-863", "CWE-285", "CWE-284", "CWE-566", "CWE-840", "CWE-841", "CWE-362", "CWE-367", "CWE-682", "CWE-1284",
       "CWE-799", "CWE-837"}


def annotate_pipeline(findings: List[Dict], raw: List[Dict]) -> None:
    for r in raw:
        r.setdefault("triage", {})["stage"] = "raw"
    by_loc: Dict = {}
    for f in findings:
        ev = _ev(f)
        track = (TRACK_OF_CATEGORY.get(str(f.get("category") or "").lower())
                 or ("dependency" if f.get("cwe") in DEP_CWES else None)
                 or ("business_logic" if f.get("cwe") in _BL else "code"))
        ev["track"] = track
        if f.get("verdict") == "confirmed":
            stage = "confirmed"
        elif isinstance(ev.get("review"), dict):
            v = ((ev["review"].get("verifier") or {}).get("verdict")) or ""
            stage = "criticized"
            ev["criticism"] = "rejected" if f.get("verdict") == "rejected" else ("kept" if v in ("needs_validation", "supported") else "unresolved")
        elif f.get("corroborated_by"):
            stage = "correlated"
        else:
            stage = "contextual"
        ev["pipeline_stage"] = stage
        if track == "dependency":
            ev.setdefault("applicability", "not analysed: the advisory matches the declared version; reachability of the vulnerable code is unknown")
        if f.get("tool") == "sdi-drift-audit" and f.get("verdict") != "rejected" and int(f.get("line") or 0) > 0:
            key = (f.get("file"), f.get("line"), f.get("cwe"))
            if key in by_loc:
                ev["possible_duplicate_of"] = by_loc[key]   # flagged, never merged: two claims may still be independent issues
            else:
                by_loc[key] = f.get("id")
