"""Scanner adapters. Each adapter runs an external tool you installed (no shell, fixed argument lists), reads its machine output
and returns normalized findings; the one exception is BuiltinInfra, the engine's own lexical IaC checks (infra.py), run in-process.
A tool that is missing is reported as a coverage gap, never as "no findings"."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import re
import shutil
import subprocess
import time
from typing import Dict, List, Optional, Tuple

from . import deps
from .findings import NFinding, ToolRun, make_id, normalize_path
from .sarif import load_sarif, _cwe_from
from .standards import load_data, tag
from . import _io, safegit

DEP_CWE = "CWE-1395"  # Dependency on Vulnerable Third-Party Component, used when an advisory has no CWE


def _sev_from_label(s: Optional[str]) -> str:
    s = (s or "").upper()
    return {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW", "ERROR": "HIGH", "WARNING": "MEDIUM"}.get(s, "MEDIUM")


CONFIDENCE_BY_CATEGORY = {"dependencies": "advisory-match", "secrets": "pattern-match"}


def confidence_of(f: NFinding) -> str:
    """How sure the SOURCE is that the record is real, kept apart from severity (how bad it would be). A tool's own rating (Bandit's
    issue_confidence) is normalised to high/medium/low; otherwise the kind of match (advisory-match, pattern-match) or `unknown`.
    Confidence never changes a verdict: every scanner record stays needs_validation until evidence confirms it."""
    v = str((f.evidence or {}).get("confidence") or "").strip().lower()
    if v in ("high", "medium", "low", "advisory-match", "pattern-match"):
        return v
    return CONFIDENCE_BY_CATEGORY.get(f.category, "unknown")


def _finish(f: NFinding) -> NFinding:
    t = tag(f.cwe)
    f.owasp_top10_2021, f.cwe_top25_2025 = t["owasp_top10_2021"], t["cwe_top25_2025"]
    f.owasp_top10_2025 = t["owasp_top10_2025"]
    f.evidence = dict(f.evidence or {}, confidence=confidence_of(f))
    return f


class Adapter:
    name = ""
    category = "sast"
    binary = ""
    version_args = ["--version"]
    ok_exit = (0, 1)

    def __init__(self, opts: Optional[dict] = None):
        self.opts = opts or {}

    def path(self) -> Optional[str]:
        return shutil.which(self.binary)

    def version(self) -> str:
        try:
            p = subprocess.run([self.path() or self.binary] + self.version_args, capture_output=True, text=True, timeout=60)
            out = (p.stdout or p.stderr).strip().splitlines()
            m = re.search(r"\d+\.\d+(\.\d+)?", out[0] if out else "")
            return m.group(0) if m else (out[0][:40] if out else "unknown")
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    def argv(self, src: str, out: str) -> List[str]:  # pragma: no cover
        raise NotImplementedError

    def targets_present(self, src: str) -> bool:
        return True

    def withheld(self, src: str) -> Optional[str]:
        """A reason not to run at all (privacy: the tool would send private package names to a public service), or None."""
        return None

    def _privacy(self, src: str) -> dict:
        """Per-package registry privacy of the tree (deps.privacy), computed once; scan() shares one result with every adapter."""
        if getattr(self, "privacy", None) is None:
            self.privacy = deps.privacy(src)
        return self.privacy

    def parse(self, out: str, src: str) -> Tuple[List[NFinding], dict]:  # pragma: no cover
        raise NotImplementedError

    def run(self, src: str, workdir: str, timeout: int = 900) -> Tuple[ToolRun, List[NFinding]]:
        run = ToolRun(self.name, self.category)
        exe = self.path()
        if not exe:
            run.status, run.note = "not_installed", f"{self.binary} not found on PATH"
            return run, []
        if not self.targets_present(src):
            run.status, run.note = "skipped", "no inputs this tool can scan in the source tree"
            return run, []
        why = self.withheld(src)
        if why:
            run.status, run.note = "skipped", why
            return run, []
        run.version = self.version()
        out = os.path.join(workdir, f"{self.name}.out")
        argv = self.argv(src, out)
        argv[0] = exe
        run.command = " ".join(argv)
        t0 = time.time()
        try:
            proc = subprocess.run(argv, cwd=src, capture_output=True, text=True, timeout=timeout, env=safegit.env(src))
        except subprocess.TimeoutExpired:
            run.status, run.note = "failed", f"timed out after {timeout}s"
            return run, []
        except (OSError, subprocess.SubprocessError) as e:    # incl. safegit.GitRefused (D-Q2): a failed tool, not a traceback
            run.status, run.note = "failed", str(e)
            return run, []
        run.duration_s = round(time.time() - t0, 2)
        self.stderr = proc.stderr or ""
        if proc.returncode not in self.ok_exit or not os.path.exists(out):
            run.status = "failed"
            run.note = f"exit {proc.returncode}: " + (proc.stderr or proc.stdout).strip()[-300:]
            return run, []
        try:
            findings, info = self.parse(out, src)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            run.status, run.note = "failed", f"could not read tool output: {e}"
            return run, []
        run.ruleset_hash = info.get("ruleset_hash", "")
        run.rules_total = info.get("rules_total", 0)
        run.cwe_coverage = sorted(info.get("cwe_coverage", []))
        run.config_hash = hashlib.sha256((run.command.replace(workdir, "") + json.dumps(self.opts, sort_keys=True)).encode()).hexdigest()[:12]
        run.finding_count = len(findings)
        return run, [_finish(f) for f in findings]


def _is_registry_config(c: str) -> bool:
    """Semgrep config values that make Semgrep fetch rules over the network (registry ids, `auto`, URLs)."""
    return bool(re.match(r"^(p|r)/", c)) or c == "auto" or c.startswith(("http://", "https://"))


def semgrep_config_posture(cfg: List[str]) -> Tuple[str, str]:
    """(network_note, pinned_hash). Local paths must exist (fail closed); registry configs are marked as needing the network."""
    reg = [c for c in cfg if _is_registry_config(c)]
    local = [c for c in cfg if not _is_registry_config(c)]
    h = hashlib.sha256()
    for c in local:
        if not os.path.exists(c):
            raise ValueError(f"semgrep config path does not exist: {c}")
        paths = [c] if os.path.isfile(c) else sorted(os.path.join(d, f) for d, _s, fs in os.walk(c) for f in fs)
        for pth in paths:
            h.update(pth.encode() + b"\0" + _io.oread(pth, "rb"))
    if reg:
        return "network: possible, rules are fetched from the Semgrep registry/URL (" + ", ".join(reg) + "); not established as offline", ""
    return "network: not required by configuration (local pinned rules, sha256 " + h.hexdigest()[:16] + "); offline execution not itself proven", h.hexdigest()[:16]


REPO_SEMGREP_CONFIGS = (".semgrep.yml", ".semgrep.yaml")


def repo_semgrep_config(root: str) -> Tuple[Optional[str], Optional[bytes], str]:
    """(path, bytes, note) of the repository's own Semgrep rule file at its root: a regular file, never a symlink, at most 1 MiB.
    A file that exists but does not qualify is named in the note, never used."""
    for n in REPO_SEMGREP_CONFIGS:
        p = os.path.join(root, n)
        if not os.path.lexists(p):
            continue
        data = _read_manifest(p)   # O_NOFOLLOW, regular files only, size-capped
        if data is None or os.path.islink(p):
            return None, None, f"repository {n} ignored (a symlink, not a regular file, unreadable or larger than {_MANIFEST_MAX} bytes)"
        return p, data.encode("utf-8", "replace"), ""
    return None, None, ""


def _config_name(c: str, root: str) -> str:
    """How a config is recorded in the scan output: registry ids as given, local paths relative to the repository (never absolute)."""
    if _is_registry_config(c):
        return c
    rel = os.path.relpath(os.path.realpath(c), os.path.realpath(root))
    return rel.replace(os.sep, "/") if not rel.startswith("..") else os.path.basename(c.rstrip("/\\"))


class Semgrep(Adapter):
    name, category, binary = "semgrep", "sast", "semgrep"
    DEFAULT_CONFIG = ["p/security-audit", "p/owasp-top-ten"]
    repo_root = ""   # set by `scan`: where the repository's own .semgrep.yml is looked up (default: the scanned directory)

    def argv(self, src, out):
        cfg = self.opts.get("semgrep_config") or self.DEFAULT_CONFIG
        # Semgrep runs with cwd=src: a local rule path given relative to the caller would no longer resolve (exit 7).
        return self._argv(out, [c if _is_registry_config(c) else os.path.abspath(c) for c in cfg])

    def _argv(self, out, cfgs):
        a = [self.binary, "scan", "--sarif", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet", "-o", out]
        for c in cfgs:
            a += ["--config", c]
        return a + ["."]

    def run(self, src, workdir, timeout=900):
        explicit = self.opts.get("semgrep_config")
        cfg = explicit or self.DEFAULT_CONFIG
        posture, _h = semgrep_config_posture(cfg)  # raises ValueError on a missing local ruleset path
        run, findings = super().run(src, workdir, timeout)
        run.note = (run.note + "; " if run.note else "") + posture
        root = self.repo_root or src
        run.configs = [_config_name(c, root) for c in cfg]
        if explicit or run.status in ("not_installed", "skipped"):
            return run, findings     # explicit configs are used exactly as given
        local, data, why = repo_semgrep_config(root)
        if why:
            run.note += "; " + why
        if not local:
            return run, findings
        # The repository's own rules run as an ADDITIONAL, separate invocation: they never replace or alter the default rule sets,
        # and a registry fetch failure (offline) cannot stop them. Each invocation's outcome is recorded.
        rel = os.path.relpath(os.path.realpath(local), os.path.realpath(src)).replace(os.sep, "/")
        lrun, lf = _RepoSemgrep(rel).run(src, workdir, timeout)
        name = _config_name(local, root)
        run.invocations = [{"configs": list(run.configs), "status": run.status, "finding_count": run.finding_count, "note": run.note},
                           {"configs": [name], "status": lrun.status, "finding_count": lrun.finding_count, "note": lrun.note,
                            "command": lrun.command, "config_sha256": hashlib.sha256(data).hexdigest()}]
        run.configs.append(name)
        if run.status == "ok" and lrun.status != "ok":
            run.status = "failed"
        if lrun.status != "ok" or run.status != "ok":
            run.note += f"; invocations: default rule sets {run.invocations[0]['status']}, repository {name} {lrun.status}" + \
                        (f" ({lrun.note})" if lrun.note else "")
        run.command = (run.command + " ; " if run.command else "") + lrun.command
        run.config_hash = hashlib.sha256((run.config_hash + hashlib.sha256(data).hexdigest()).encode()).hexdigest()[:12]
        run.ruleset_hash = hashlib.sha256((run.ruleset_hash + "+" + lrun.ruleset_hash).encode()).hexdigest()[:12] if lrun.ruleset_hash else run.ruleset_hash
        run.rules_total += lrun.rules_total
        run.cwe_coverage = sorted(set(run.cwe_coverage) | set(lrun.cwe_coverage))
        run.duration_s = round(run.duration_s + lrun.duration_s, 2)
        findings = findings + lf
        run.finding_count = len(findings)
        return run, findings

    def parse(self, out, src):
        snap = load_sarif(out, snapshot_id="semgrep", root=src)
        doc = _io.jload(out, encoding="utf-8")
        cov, rules = set(), set()
        for run in doc.get("runs", []):
            for r in (run.get("tool", {}).get("driver", {}).get("rules") or []):
                rules.add(r.get("id", ""))
                c = _cwe_from(list((r.get("properties") or {}).get("tags") or []) + [r.get("id", "")])
                if c:
                    cov.add(int(c.split("-")[1]))
        res = []
        for f in snap.findings.values():
            res.append(NFinding(make_id("semgrep", f.rule_id, f.uri, f.fingerprint), "semgrep", "sast", f.rule_id, f.cwe,
                                f.severity, normalize_path(f.uri), f.line, f.message))
        info = {"rules_total": len(rules), "cwe_coverage": cov,
                "ruleset_hash": hashlib.sha256("\n".join(sorted(rules)).encode()).hexdigest()[:12] if rules else ""}
        return res, info


class _RepoSemgrep(Semgrep):
    """One Semgrep invocation with only the repository's own rule file, given relative to the scanned directory (cwd)."""
    name = "semgrep-repo-config"

    def __init__(self, rel: str):
        super().__init__({})
        self.rel = rel

    def argv(self, src, out):
        return self._argv(out, [self.rel])

    def run(self, src, workdir, timeout=900):
        return Adapter.run(self, src, workdir, timeout)


class Bandit(Adapter):
    name, category, binary = "bandit", "sast", "bandit"

    def targets_present(self, src):
        for _, _, files in os.walk(src):
            if any(f.endswith(".py") for f in files):
                return True
        return False

    def argv(self, src, out):
        return [self.binary, "-r", ".", "-f", "json", "-o", out, "-q"]

    def parse(self, out, src):
        doc = _io.jload(out, encoding="utf-8")
        res = []
        for it in doc.get("results", []):
            cwe = "CWE-%s" % it["issue_cwe"]["id"] if it.get("issue_cwe") else "_UNKNOWN_"
            fn = normalize_path(os.path.relpath(it["filename"], src) if os.path.isabs(it["filename"]) else it["filename"])
            code = re.sub(r"\s+", " ", it.get("code", ""))[:200]
            res.append(NFinding(make_id("bandit", it["test_id"], fn, it.get("code_hash", code)), "bandit", "sast", it["test_id"], cwe,
                                _sev_from_label(it.get("issue_severity")), fn, int(it.get("line_number", 0)), it.get("issue_text", "")[:300],
                                evidence={"confidence": it.get("issue_confidence")}))
        cov = set(load_data("bandit_cwes.json")["cwes"])
        return res, {"cwe_coverage": cov, "ruleset_hash": "bandit-" + load_data("bandit_cwes.json")["version"]}


class Gitleaks(Adapter):
    name, category, binary = "gitleaks", "secrets", "gitleaks"
    version_args = ["version"]

    def argv(self, src, out):
        return [self.binary, "dir", "--report-format", "json", "--report-path", out, "--no-banner", "--redact", "--exit-code", "1", "--no-color", "."]

    def parse(self, out, src):
        items = _io.jload(out, encoding="utf-8") or []
        res = []
        for it in items:
            fn = normalize_path(it.get("File", ""))
            # redacted: never store the secret itself, only where it is and which rule fired
            res.append(NFinding(make_id("gitleaks", it["RuleID"], fn, str(it.get("StartLine"))), "gitleaks", "secrets", it["RuleID"], "CWE-798",
                                "HIGH", fn, int(it.get("StartLine", 0)), (it.get("Description") or "Secret detected")[:200],
                                evidence={"redacted": True, "entropy": it.get("Entropy"), "cwe_source": "adapter_default"}))
        return res, {"cwe_coverage": {798, 259, 321}, "ruleset_hash": "gitleaks-default"}


def _osv_cwe(vuln: dict) -> str:
    ids = (vuln.get("database_specific") or {}).get("cwe_ids") or []
    for i in ids:
        c = _cwe_from([i])
        if c:
            return c
    return DEP_CWE


def _osv_sev(vuln: dict) -> str:
    s = (vuln.get("database_specific") or {}).get("severity")
    return _sev_from_label(s) if s else "MEDIUM"


_EXACT = re.compile(r"^v?(\d+(?:\.\d+){1,3}(?:[-+.][0-9A-Za-z.]+)?)$")


_PIN_ECO = {"gem": "RubyGems", "composer": "Packagist", "npm": "npm", "maven": "Maven", "nuget": "NuGet", "cargo": "crates.io"}
_MANIFESTS = ("Gemfile", "composer.json", "package.json", "build.gradle", "build.gradle.kts", "Cargo.toml")
_MANIFEST_MAX = 1 << 20
_CARGO_ATTRS = {"version", "package", "features", "default-features", "optional", "path", "git", "branch", "tag", "rev", "registry", "workspace",
                "name", "edition", "authors", "license", "description", "resolver", "members"}


def _read_manifest(p: str):
    """A manifest's text, or None: never through a symlink (O_NOFOLLOW) and never more than 1 MiB."""
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None                            # a FIFO or device named like a manifest: never read (it could block)
            data = fh.read(_MANIFEST_MAX + 1)
    except OSError:
        return None
    return None if len(data) > _MANIFEST_MAX else data.decode("utf-8", "replace")


def manifest_pins(src: str) -> dict:
    """Exact version pins from manifests that have no lockfile next to them: purl -> {name, version, ecosystem, file, line, locations}.
    Ranges are ignored (their resolved version is unknown without a lockfile). The same pin in two manifests keeps both locations."""
    out = {}

    def put(kind, name, version, rel, line):
        purl = f"pkg:{kind}/{name.replace(':', '/') if kind == 'maven' else name}@{version}"
        e = out.setdefault(purl, {"name": name, "version": version, "ecosystem": _PIN_ECO[kind], "file": rel, "line": line, "locations": []})
        e["locations"].append({"file": rel, "line": line})

    def sect(d, key):
        v = d.get(key) if isinstance(d, dict) else None
        return v.items() if isinstance(v, dict) else ()

    for dp, dns, fns in os.walk(src):
        dns[:] = [d for d in dns if d not in (".git", "node_modules", "vendor", "sdi-drift-out")]
        for fn in fns:
            if fn not in _MANIFESTS and not fn.endswith(".csproj"):
                continue
            p = os.path.join(dp, fn); rel = normalize_path(os.path.relpath(p, src))
            text = _read_manifest(p)
            if text is None:
                continue
            lines = text.splitlines()
            def line_of(needle):
                return next((i + 1 for i, l in enumerate(lines) if needle in l), 0)
            if fn == "Gemfile" and "Gemfile.lock" not in fns:
                for i, l in enumerate(lines, 1):        # gem 'x', '1.2.3' / gem("x", "= 1.2.3")
                    m = re.match(r"""\s*gem[\s(]+['"]([\w.-]+)['"]\s*,\s*['"](?:=\s*)?(\d[\w.]*)['"]""", l)
                    if m and _EXACT.match(m.group(2)):
                        put("gem", m.group(1), m.group(2), rel, i)
            elif fn == "composer.json" and "composer.lock" not in fns:
                try:
                    d = json.loads(text)
                except ValueError:
                    continue
                for key in ("require", "require-dev"):
                    for name, ver in sect(d, key):
                        m = _EXACT.match(str(ver).strip())
                        if "/" in name and m:
                            put("composer", name, m.group(1), rel, line_of(f'"{name}"'))
            elif fn in ("build.gradle", "build.gradle.kts") and not any(x in fns for x in ("gradle.lockfile", "verification-metadata.xml")):
                for i, l in enumerate(lines, 1):        # implementation("group:artifact:1.2.3") with a literal version only
                    if l.lstrip().startswith(("//", "/*", "*")):
                        continue                         # comment lines only: "//" inside a URL on a code line is not a comment
                    for m in re.finditer(r"""["']([\w.\-]+):([\w.\-]+):(\d[\w.\-]*)["']""", l):
                        if _EXACT.match(m.group(3)):
                            put("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), rel, i)
            elif fn.endswith(".csproj") and "packages.lock.json" not in fns:
                for i, l in enumerate(lines, 1):        # Version="[1.2.3]" is exact; "1.2.3" is a minimum that NuGet resolves to 1.2.3 when it exists
                    m = re.search(r'PackageReference\s+Include="([\w.\-]+)"\s+Version="\[?([^"\],]+)\]?"', l)
                    if m and _EXACT.match(m.group(2)) and ("," not in l.split("Version=", 1)[1].split('"')[1]):
                        put("nuget", m.group(1), m.group(2), rel, i)
            elif fn == "Cargo.toml" and "Cargo.lock" not in fns:
                table = None                             # [dependencies.foo] / [dev-dependencies.foo]: the crate is foo (or its package =)
                tver = tpkg = None; tline = 0
                def flush():
                    if table and tver:
                        put("cargo", tpkg or table, tver, rel, tline)
                for i, l in enumerate(lines + ["[end]"], 1):   # only "=x.y.z" is exact in Cargo; "x.y.z" is a semver range and is skipped
                    h = re.match(r"\s*\[([^\]]+)\]", l)
                    if h:
                        flush()
                        dm = re.fullmatch(r"(?:.*\.)?(?:dev-|build-)?dependencies\.([\w\-]+)", h.group(1).strip())   # incl. target.'cfg(..)'.
                        table, tver, tpkg, tline = (dm.group(1) if dm else None), None, None, 0
                        continue
                    if table:
                        vm = re.match(r'\s*version\s*=\s*"=\s*(\d[\w.\-]*)"', l); pm = re.match(r'\s*package\s*=\s*"([\w\-]+)"', l)
                        if vm: tver, tline = vm.group(1), i
                        if pm: tpkg = pm.group(1)
                        continue
                    m = re.match(r"""\s*([\w\-]+)\s*=\s*(?:"=\s*(\d[\w.\-]*)"|\{([^}]*)\})""", l)
                    if not m or m.group(1) in _CARGO_ATTRS:
                        continue                         # a dependency attribute (version = ...) outside a recognised table is no crate
                    v, name = m.group(2), m.group(1)
                    if m.group(3) is not None:
                        vm = re.search(r'version\s*=\s*"=\s*(\d[\w.\-]*)"', m.group(3))
                        pm = re.search(r'package\s*=\s*"([\w\-]+)"', m.group(3))   # renamed dependency: the crate is `package`
                        v, name = (vm.group(1) if vm else None), (pm.group(1) if pm else name)
                    if v:
                        put("cargo", name, v, rel, i)
            elif fn == "package.json" and not any(x in fns for x in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")):
                try:
                    d = json.loads(text)
                except ValueError:
                    continue
                for key in ("dependencies", "devDependencies", "optionalDependencies"):
                    start = line_of(f'"{key}"')
                    for name, ver in sect(d, key):
                        m = _EXACT.match(str(ver).strip())
                        if m:                            # the line inside this section, so the same pin in two sections keeps two lines
                            ln = next((i + 1 for i, l in enumerate(lines) if i + 1 > start and f'"{name}"' in l), 0) or line_of(f'"{name}"')
                            put("npm", name, m.group(1), rel, ln)
    return out


class OsvScanner(Adapter):
    name, category, binary = "osv-scanner", "dependencies", "osv-scanner"
    ok_exit = (0, 1)

    _LOCK_OF = {"Gemfile": "Gemfile.lock", "composer.json": "composer.lock", "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")}

    def targets_present(self, src):
        names = ("requirements", "package-lock.json", "poetry.lock", "Pipfile.lock", "go.mod", "Cargo.lock", "pom.xml", "yarn.lock", "composer.lock", "Gemfile.lock", "uv.lock", "pnpm-lock.yaml")
        for _, _, files in os.walk(src):
            if any(f.startswith(names[0]) and f.endswith(".txt") or f in names[1:] for f in files):
                return True
        return bool(manifest_pins(src))

    def withheld(self, src):
        priv = self._privacy(src)
        if priv["restricted"] and not deps.public_components(priv, manifest_pins(src))[0]:
            return ("withheld for privacy: private registries are configured and no package was decided public, so nothing was sent to "
                    "the public advisory service")
        return None

    def argv(self, src, out):
        # Manifests without a lockfile (Gemfile, composer.json, package.json) are not scanned by osv-scanner. Their EXACT version pins are
        # written to a CycloneDX SBOM that osv-scanner reads like a lockfile; findings point back at the manifest line (maturity round).
        self._pins = manifest_pins(src)
        self._locked = {}
        priv = self._privacy(src)
        if priv["restricted"]:
            # Privacy mode (row 22): private registries are configured, so osv-scanner never reads the tree. It reads ONE SBOM that holds
            # only the copies decided public; private copies and lockfiles whose privacy is not decided are report gaps (deps.privacy_gaps).
            comps, self._locked = deps.public_components(priv, self._pins)
            self._pins = {}
            self._sbom = out + ".public.cdx.json"
            _io.jdump({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": comps}, self._sbom, "w", encoding="utf-8")
            return [self.binary, "scan", "source", "--format", "json", "--output-file", out, "-L", self._sbom]
        argv = [self.binary, "scan", "source", "-r", "--format", "json", "--output-file", out]
        if self._pins:
            self._sbom = out + ".pins.cdx.json"
            comps = [{"type": "library", "name": p["name"], "version": p["version"], "purl": purl} for purl, p in sorted(self._pins.items())]  # one per purl
            _io.jdump({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": comps}, self._sbom, "w", encoding="utf-8")
            argv += ["-L", self._sbom]
        return argv + ["."]

    def parse(self, out, src):
        doc = _io.jload(out, encoding="utf-8")
        res, seen = [], set()
        pins = getattr(self, "_pins", {}) or {}
        locked = getattr(self, "_locked", {}) or {}
        self.partial_errors = [ln.strip()[:200] for ln in (getattr(self, "stderr", "") or "").splitlines()
                               if re.search(r"(?i)\b(error|failed|unable|could not|cannot)\b", ln)][:10]
        sbom = os.path.realpath(getattr(self, "_sbom", "") or "/nonexistent")
        for r in doc.get("results", []):
            path = r["source"]["path"]
            from_pins = os.path.isabs(path) and os.path.realpath(path) == sbom
            fn = normalize_path(os.path.relpath(os.path.realpath(path), os.path.realpath(src)) if os.path.isabs(path) else path)
            for pk in r.get("packages", []):
                pkg = pk["package"]
                vulns = {v["id"]: v for v in pk.get("vulnerabilities", [])}
                for g in pk.get("groups", []) or [{"ids": list(vulns)}]:
                    ids = g.get("ids", [])
                    vs = [vulns[i] for i in ids if i in vulns]
                    aliases = sorted(set(ids) | {a for v in vs for a in (v.get("aliases") or [])})
                    cwe = next((c for c in (_osv_cwe(v) for v in vs) if c != DEP_CWE), DEP_CWE)
                    published = any(_osv_cwe(v) == cwe and (v.get("database_specific") or {}).get("cwe_ids") for v in vs)
                    sev = max((_osv_sev(v) for v in vs), key=lambda s: ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL").index(s), default="MEDIUM")
                    label = f"{pkg['name']} {pkg['version']}: {ids[0] if ids else 'advisory'}"
                    locs = [(fn, 0, False)]
                    if from_pins:                      # every manifest (or, in privacy mode, lockfile) location of this exact copy
                        eco = pkg.get("ecosystem")
                        hit = [p for p in list(pins.values()) + list(locked.values()) if p.get("ecosystem") == eco and p["version"] == pkg["version"]
                               and deps._norm(eco, p["name"]) == deps._norm(eco, pkg["name"])]
                        locs = [(l["file"], l["line"], l.get("pinned", True)) for p in hit for l in p["locations"]] or locs
                    base = dict(cwe_source="tool" if published else "adapter_default",
                                observations=[deps.observation(ids, aliases, sev, cwe, vs, pkg["name"], ids[0] if ids else "OSV")])
                    for ffn, line, pinned in locs:
                        extra = dict(base, pinned_in_manifest=True, applicability="exact version pinned in the manifest; no lockfile, so "
                                     "transitive dependencies were not analysed") if pinned else base
                        fid = make_id("osv-scanner", ",".join(sorted(ids)), ffn, pkg["name"] + "@" + pkg["version"] + (f":{line}" if pinned else ""))
                        if fid in seen:
                            continue                     # osv-scanner can list the same group twice for one package: one record only
                        seen.add(fid)
                        res.append(NFinding(fid, "osv-scanner", "dependencies", ids[0] if ids else "OSV", cwe, sev, ffn, line, label[:300],
                                            evidence=dict({"package": pkg["name"].lower(), "version": pkg["version"], "ecosystem": pkg.get("ecosystem"),
                                                           "advisories": aliases}, **extra)))
        return res, {"cwe_coverage": {1395, 1104, 1026, 937}, "ruleset_hash": "osv-database-live"}


_WITHHELD = ("withheld for privacy: {eco} packages from a private registry (or an unreadable config or lockfile) are present and {tool} sends "
             "every {eco} package name to a public advisory service; the public {eco} copies are checked by osv-scanner in privacy mode")


class PipAudit(Adapter):
    name, category, binary = "pip-audit", "dependencies", "pip-audit"
    ok_exit = (0, 1)

    def _reqs(self, src):
        out = []
        for root, _, files in os.walk(src):
            for f in files:
                if f.startswith("requirements") and f.endswith(".txt"):
                    out.append(os.path.relpath(os.path.join(root, f), src))
        return sorted(out)

    def targets_present(self, src):
        return bool(self._reqs(src))

    def withheld(self, src):
        return _WITHHELD.format(eco="PyPI", tool="pip-audit") if deps.ecosystem_private(self._privacy(src), "PyPI") else None

    def argv(self, src, out):
        a = [self.binary, "-f", "json", "-o", out, "--progress-spinner", "off"]
        for r in self._reqs(src):
            a += ["-r", r]
        return a

    def parse(self, out, src):
        doc = _io.jload(out, encoding="utf-8")
        res = []
        for d in doc.get("dependencies", []):
            seen = set()
            for v in d.get("vulns", []):
                if v["id"] in seen:
                    continue
                seen.add(v["id"])
                adv = sorted({v["id"], *v.get("aliases", [])})
                res.append(NFinding(make_id("pip-audit", v["id"], "requirements", d["name"] + "@" + d["version"]), "pip-audit", "dependencies", v["id"], DEP_CWE,
                                    "MEDIUM", "requirements.txt", 0, f"{d['name']} {d['version']}: {v['id']}"[:300],
                                    evidence={"package": d["name"].lower(), "version": d["version"], "advisories": adv, "fix_versions": v.get("fix_versions", []),
                                              "cwe_source": "adapter_default"}))
        return res, {"cwe_coverage": {1395, 1104, 1026, 937}, "ruleset_hash": "pypa-advisory-live"}


class NpmAudit(Adapter):
    name, category, binary = "npm-audit", "dependencies", "npm"
    ok_exit = (0, 1)

    def targets_present(self, src):
        return os.path.exists(os.path.join(src, "package-lock.json"))

    def argv(self, src, out):
        return [self.binary, "audit", "--json", "--audit-level=none"]

    def run(self, src, workdir, timeout=900):
        # npm prints JSON on stdout; capture it to a file here so parse() can stay uniform
        run = ToolRun(self.name, self.category)
        exe = self.path()
        if not exe:
            run.status, run.note = "not_installed", "npm not found on PATH"
            return run, []
        if not self.targets_present(src):
            run.status, run.note = "skipped", "no package-lock.json"
            return run, []
        if deps.ecosystem_private(self._privacy(src), "npm"):
            run.status, run.note = "skipped", _WITHHELD.format(eco="npm", tool="npm audit")
            return run, []
        run.version = self.version()
        argv = [exe, "audit", "--json"]
        run.command = " ".join(argv)
        t0 = time.time()
        try:
            p = subprocess.run(argv, cwd=src, capture_output=True, text=True, timeout=timeout, env=safegit.env(src))
        except (OSError, subprocess.SubprocessError) as e:
            run.status, run.note = "failed", str(e)
            return run, []
        run.duration_s = round(time.time() - t0, 2)
        out = os.path.join(workdir, "npm-audit.out")
        _io.owrite(p.stdout, out, "w", encoding="utf-8")
        try:
            findings, info = self.parse(out, src)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            run.status, run.note = "failed", f"could not read npm output: {e}"
            return run, []
        run.ruleset_hash, run.cwe_coverage = info["ruleset_hash"], sorted(info["cwe_coverage"])
        run.config_hash = hashlib.sha256(run.command.encode()).hexdigest()[:12]
        run.finding_count = len(findings)
        return run, [_finish(f) for f in findings]

    def parse(self, out, src):
        doc = _io.jload(out, encoding="utf-8")
        if "error" in doc:
            raise ValueError(str(doc["error"])[:200])
        res = []
        for name, v in (doc.get("vulnerabilities") or {}).items():
            advs = [x for x in v.get("via", []) if isinstance(x, dict)]
            cwes = sorted({c for a in advs for c in (a.get("cwe") or [])})
            cwe = cwes[0] if cwes else DEP_CWE
            urls = sorted({a.get("url", "") for a in advs if a.get("url")})
            res.append(NFinding(make_id("npm-audit", name, "package-lock.json", v.get("range", "")), "npm-audit", "dependencies", name, cwe,
                                _sev_from_label(v.get("severity")), "package-lock.json", 0, f"{name} {v.get('range','')}: {len(advs)} advisories (direct={v.get('isDirect')})"[:300],
                                evidence={"package": name.lower(), "advisories": sorted({u.rsplit('/', 1)[-1] for u in urls}), "fix_available": bool(v.get("fixAvailable")),
                                          "cwe_source": "tool" if cwes else "adapter_default"}))
        return res, {"cwe_coverage": {1395, 1104, 1026}, "ruleset_hash": "npm-advisory-live"}


class Hadolint(Adapter):
    """EXPERIMENTAL. Parser written from hadolint's documented JSON format and tested on a hand-written synthetic fixture only."""
    name, category, binary = "hadolint", "iac", "hadolint"
    ok_exit = (0, 1)

    def targets_present(self, src):
        return any(f == "Dockerfile" or f.startswith("Dockerfile.") or f.endswith(".Dockerfile")
                   for _, _, fs in os.walk(src) for f in fs)

    def _files(self, src):
        return sorted(os.path.relpath(os.path.join(d, f), src) for d, _, fs in os.walk(src) for f in fs
                      if f == "Dockerfile" or f.startswith("Dockerfile.") or f.endswith(".Dockerfile"))[:200]

    def run(self, src, workdir, timeout=900):
        run = ToolRun(self.name, self.category)
        exe = self.path()
        if not exe:
            run.status, run.note = "not_installed", "hadolint not found on PATH"
            return run, []
        if not self.targets_present(src):
            run.status, run.note = "skipped", "no Dockerfile in the source tree"
            return run, []
        run.version = self.version()
        argv = [exe, "--no-fail", "-f", "json"] + self._files(src)
        run.command = " ".join(argv)
        try:
            p = subprocess.run(argv, cwd=src, capture_output=True, text=True, timeout=timeout, env=safegit.env(src))
        except (OSError, subprocess.SubprocessError) as e:
            run.status, run.note = "failed", str(e)[:200]
            return run, []
        out = os.path.join(workdir, "hadolint.out")
        _io.owrite(p.stdout, out, "w", encoding="utf-8")
        if p.returncode not in (0, 1):
            run.status, run.note = "failed", f"exit {p.returncode}: {p.stderr.strip()[-300:]}"
            return run, []
        try:
            fnd, info = self.parse(out, src)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            run.status, run.note = "failed", f"could not read hadolint output: {e}"
            return run, []
        run.ruleset_hash, run.cwe_coverage, run.finding_count = info["ruleset_hash"], [], len(fnd)
        run.config_hash = hashlib.sha256(run.command.encode()).hexdigest()[:12]
        return run, [_finish(f) for f in fnd]

    def parse(self, out, src):
        items = _io.jload(out, encoding="utf-8")
        if not isinstance(items, list):
            raise ValueError("expected a JSON list")
        sev = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "LOW"}
        res = []
        for it in items:
            fn = normalize_path(it.get("file", ""))
            # hadolint rules are best-practice rules with no CWE: stay honest and use the 'unknown' marker
            res.append(NFinding(make_id("hadolint", it["code"], fn, str(it.get("line"))), "hadolint", "iac", it["code"], "_UNKNOWN_",
                                sev.get(str(it.get("level")).lower(), "MEDIUM"), fn, int(it.get("line", 0)), str(it.get("message", ""))[:300]))
        return res, {"ruleset_hash": "hadolint-live"}


class Trivy(Adapter):
    """EXPERIMENTAL. Parser written from Trivy's documented JSON report and tested on a hand-written synthetic fixture only.
    Covers vulnerabilities and misconfigurations from `trivy fs`; secrets are left to gitleaks."""
    name, category, binary = "trivy", "dependencies", "trivy"
    version_args = ["--version"]

    def argv(self, src, out):
        return [self.binary, "fs", "--quiet", "--format", "json", "--output", out, "--scanners", "vuln,misconfig", "--exit-code", "0", "."]

    def parse(self, out, src):
        doc = _io.jload(out, encoding="utf-8")
        res = []
        for r in doc.get("Results") or []:
            tgt = normalize_path(r.get("Target", ""))
            for v in r.get("Vulnerabilities") or []:
                cwes = v.get("CweIDs") or []
                res.append(NFinding(make_id("trivy", v["VulnerabilityID"], tgt, v.get("PkgName", "")), "trivy", "dependencies", v["VulnerabilityID"],
                                    cwes[0] if cwes else DEP_CWE, _sev_from_label(v.get("Severity")), tgt, 0,
                                    f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('Title') or v['VulnerabilityID']}"[:300],
                                    evidence={"package": str(v.get("PkgName", "")).lower(), "fixed_version": v.get("FixedVersion", ""),
                                              "cwe_source": "tool" if cwes else "adapter_default"}))
            for m in r.get("Misconfigurations") or []:
                line = int(((m.get("CauseMetadata") or {}).get("StartLine")) or 0)
                res.append(NFinding(make_id("trivy", m["ID"], tgt, str(line)), "trivy", "iac", m["ID"], "_UNKNOWN_",
                                    _sev_from_label(m.get("Severity")), tgt, line, str(m.get("Title") or m.get("Message", ""))[:300]))
        return res, {"cwe_coverage": set(), "ruleset_hash": "trivy-live"}


class BuiltinInfra(Adapter):
    """Built-in, stdlib-only infrastructure checks (alharazin_security/infra.py): Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions,
    nginx, Caddy. Nothing to install and nothing executed; lexical, so it complements (never replaces) hadolint/Trivy. Each record carries
    evidence.kind: `vulnerability` (a control fails as written) or `hardening` (an optional defence is missing)."""
    name, category, binary = "alharazin-infra", "iac", ""

    def path(self):
        return "builtin"

    def version(self):
        from . import __version__
        return __version__

    def run(self, src, workdir, timeout=900):
        from . import infra
        run = ToolRun(self.name, self.category, version=self.version(), command="builtin: alharazin_security.infra.scan")
        t0 = time.time()
        res = infra.scan(src)
        run.duration_s = round(time.time() - t0, 2)
        if not res["files_checked"]:
            run.status, run.note = "skipped", "no Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions, nginx or Caddy file in the source tree"
            return run, []
        run.note = (f"built-in checks, {infra.LEVEL}; files: " + ", ".join(f"{k}={v}" for k, v in sorted(res["files_checked"].items()))
                    + (f"; {len(res['limits'])} limit(s): " + "; ".join(res["limits"][:3]) if res["limits"] else ""))
        run.rules_total = len(infra.RULES)
        run.ruleset_hash = hashlib.sha256(json.dumps(infra.RULES, sort_keys=True).encode()).hexdigest()[:16]
        run.config_hash = run.ruleset_hash[:12]
        run.cwe_coverage = sorted({int(r[1].split("-")[1]) for r in infra.RULES.values()})
        out = []
        for f in res["findings"]:
            out.append(_finish(NFinding(make_id(self.name, f["rule_id"], f["file"], str(f["line"])), self.name, "iac", f["rule_id"], f["cwe"],
                                        f["severity"], normalize_path(f["file"]), f["line"], f["message"][:300],
                                        evidence={"kind": f["kind"], "family": f["family"], "confidence": "pattern-match", "level": "lexical"})))
        run.finding_count = len(out)
        return run, out


REGISTRY = {c.name: c for c in (Semgrep, Bandit, Gitleaks, OsvScanner, PipAudit, NpmAudit, Hadolint, Trivy, BuiltinInfra)}
BUILTIN_TOOLS = ("alharazin-infra",)   # run in-process; their success alone never means "a scanner ran" (D-Q8)
DEFAULT_TOOLS = ["semgrep", "bandit", "gitleaks", "osv-scanner", "pip-audit", "npm-audit", "alharazin-infra"]
