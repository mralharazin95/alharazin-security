"""Security-control existence and framework defaults (next-generation cycle, hardening vs exploitable). Deterministic, stdlib only.

What it does: finds, from source and configuration text, whether a common defensive control is already in place, either explicitly
(middleware or library wired in, a setting turned on) or as a framework default that nothing in the code turns off, and where the code
opts out of it (exemptions). Each result carries file, line and the basis (`explicit`, `framework-default`, `disabled`, `exemption`).
How it is used: recon publishes it (architecture.json `controls`); audit-report marks a hardening note whose control is already present
for its file as `redundant_with` that evidence, in its own report subsection. Nothing is deleted or rejected automatically, and a
vulnerability is never touched: a framework default does not prove a given path is protected (exemptions, misconfiguration).
What it does NOT do: execute code, resolve configuration across files or environments, or prove a control is adequate. Regex level
(`basis` says so); absence of a signal is `not-found`, never `absent`."""
import os
import re
from typing import Dict, List

from .orgcontext import is_org_document

LEVEL = "lexical (regex over source and configuration text); not a verified configuration"
SKIP = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv", "sdi-drift-out", "target"}
EXTS = (".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".rb", ".php", ".cs", ".go", ".yml", ".yaml", ".properties", ".xml", ".json",
        ".toml", ".cfg", ".ini", ".env.example")

# control -> list of (signal kind, framework, regex). kinds: explicit | default (framework that enables it unless disabled) | disabled | exemption
SIGNALS: Dict[str, List[tuple]] = {
    "csrf": [
        ("default", "django", r"django\.middleware\.csrf\.CsrfViewMiddleware"),
        ("explicit", "flask", r"\bCSRFProtect\s*\("),
        ("explicit", "express", r"\b(?:csurf|doubleCsrf|csrfSync)\s*\(|\blusca\.csrf\s*\("),   # applied, not imported (codex ver2 M-20)
        ("default", "spring-security", r"spring-boot-starter-security|@EnableWebSecurity"),
        ("default", "rails", r"protect_from_forgery|class \w+ < ActionController::Base"),
        ("default", "laravel", r"VerifyCsrfToken"),
        ("explicit", "go", r"\bcsrf\.Protect\s*\(|\.Use\((?:[^\n/]|/(?!/))*\bcsrf\.\w+\s*\("),
        ("disabled", "spring-security", r"csrf\(\)\s*\.\s*disable\(\)|csrf\(\s*(AbstractHttpConfigurer::disable|c\s*->\s*c\.disable\(\))\s*\)"),
        ("disabled", "django", r"^[ \t]*#[ \t]*['\"]django\.middleware\.csrf\.CsrfViewMiddleware"),
        ("exemption", "django", r"@csrf_exempt\b"),
        ("exemption", "rails", r"skip_forgery_protection|skip_before_action\s+:verify_authenticity_token"),
        ("exemption", "flask", r"@csrf\.exempt\b"),
    ],
    "security-headers": [
        ("explicit", "express", r"\bhelmet\s*\("),
        ("explicit", "flask", r"\bTalisman\s*\("),
        ("default", "django", r"django\.middleware\.security\.SecurityMiddleware"),
        ("default", "spring-security", r"spring-boot-starter-security|@EnableWebSecurity"),
        ("explicit", "any", r"Content-Security-Policy|X-Content-Type-Options|X-Frame-Options"),
        ("disabled", "spring-security", r"headers\(\)\s*\.\s*disable\(\)|headers\(\s*(AbstractHttpConfigurer::disable|h\s*->\s*h\.disable\(\))\s*\)"),
    ],
    "rate-limit": [
        ("explicit", "express", r"\b(?:rateLimit|rateLimiter|slowDown)\s*\("),   # a call, not a package name or an import (codex-orch2 FW-01)
        ("explicit", "flask", r"\bLimiter\s*\("),
        ("explicit", "django", r"@ratelimit\b|\bratelimit\s*\(|DEFAULT_THROTTLE_CLASSES|\bthrottle_classes\s*="),
        ("explicit", "fastapi", r"@\w+\.limit\s*\(|add_middleware\(\s*SlowAPI\w*Middleware|\bRateLimiter\s*\("),
        ("explicit", "spring", r"@RateLimiter\s*\(|\.tryConsume\w*\s*\(|[Rr]ate[Ll]imiter\w*\.(?:acquire|tryAcquire|acquirePermission)\s*\(|"
                               r"\bRequestRateLimiter\b|RateLimiter\.decorate\w*\s*\("),
        ("explicit", "rails", r"rack-attack|Rack::Attack"),
        ("explicit", "go", r"[Ll]imiter\w*\.(?:Allow|Wait)\s*\(|\bmgin\.NewMiddleware\s*\(|tollbooth\w*\.Limit\w*\s*\("),
        ("explicit", "laravel", r"throttle:"),
    ],
    "secure-cookies": [
        ("explicit", "django", r"SESSION_COOKIE_SECURE\s*=\s*True"),
        ("explicit", "flask", r"SESSION_COOKIE_SECURE['\"]?\]?\s*[=:]\s*True"),
        ("explicit", "express", r"secure\s*:\s*true"),
        ("explicit", "spring", r"server\.servlet\.session\.cookie\.secure\s*[=:]\s*true"),
        ("disabled", "django", r"SESSION_COOKIE_SECURE\s*=\s*False"),
    ],
    "hsts": [
        ("explicit", "django", r"SECURE_HSTS_SECONDS\s*=\s*[1-9]"),
        ("explicit", "express", r"\bhelmet\s*\(|hsts\s*\("),
        ("explicit", "flask", r"\bTalisman\s*\("),
        ("default", "spring-security", r"spring-boot-starter-security|@EnableWebSecurity"),
        ("explicit", "any", r"Strict-Transport-Security"),
    ],
}
CWE_CONTROL = {"CWE-352": "csrf", "CWE-693": "security-headers", "CWE-1021": "security-headers", "CWE-16": "security-headers",
               "CWE-307": "rate-limit", "CWE-770": "rate-limit", "CWE-799": "rate-limit", "CWE-614": "secure-cookies",
               "CWE-1004": "secure-cookies", "CWE-319": "hsts", "CWE-523": "hsts"}
_COMPILED = {c: [(k, fw, re.compile(rx, re.M)) for k, fw, rx in v] for c, v in SIGNALS.items()}


def _files(root: str, max_files: int = 5000):
    n = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP and not os.path.islink(os.path.join(dp, d)))
        for fn in sorted(fns):
            if fn.endswith(EXTS) or fn in ("pom.xml", "build.gradle", "Gemfile", "package.json", "settings.py"):
                p = os.path.join(dp, fn)
                from .orchestrate import is_secret_path
                rel = os.path.relpath(p, root).replace(os.sep, "/")
                if os.path.islink(p) or is_secret_path(rel) or is_org_document(rel):   # secrets (OR-05) and org data (codex-ver1 M-08) are never evidence
                    continue
                n += 1
                if n > max_files:
                    return
                yield p, os.path.relpath(p, root).replace(os.sep, "/")


_MANIFESTS = {"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile",
              "Pipfile.lock", "composer.json", "composer.lock", "Gemfile", "Gemfile.lock", "go.mod", "go.sum", "pom.xml", "build.gradle",
              "build.gradle.kts", "Cargo.toml", "Cargo.lock"}


def _manifest(rel: str) -> bool:
    b = rel.rsplit("/", 1)[-1]
    return b in _MANIFESTS or b.endswith(".csproj")


def scan_controls(root: str) -> Dict[str, Dict]:
    """control -> {state, evidence[], exemptions[], disabled[]}. state: present (explicit), framework-default, disabled, not-found."""
    hits = {c: {"explicit": [], "default": [], "disabled": [], "exemption": []} for c in SIGNALS}
    from .adapters import _read_manifest                                   # O_NOFOLLOW, regular file, 1 MiB cap
    for p, rel in _files(root):
        text = _read_manifest(p)
        if not text:
            continue
        lines = text.splitlines()
        for c, sigs in _COMPILED.items():
            for kind, fw, rx in sigs:
                for m in rx.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    src = lines[ln - 1].strip() if ln - 1 < len(lines) else ""
                    if kind != "disabled" and src.startswith(("#", "//")):
                        continue                                               # a commented-out control is not a control
                    if kind == "explicit" and _manifest(rel):
                        continue                                               # a declared package is not an applied control (FW-01)
                    hits[c][kind].append({"file": rel, "line": ln, "framework": fw, "match": m.group(0)[:80]})
    out = {}
    for c, h in hits.items():
        state = ("disabled" if h["disabled"] else "present" if h["explicit"] else "framework-default" if h["default"] else "not-found")
        out[c] = {"state": state, "evidence": (h["explicit"] + h["default"])[:10], "disabled": h["disabled"][:10],
                  "exemptions": h["exemption"][:50], "level": LEVEL}
    return out


def control_for(candidate: Dict) -> str:
    """The control a hardening note is about: an explicit `control` field, else from its CWE."""
    c = str(candidate.get("control") or "").strip().lower()
    if c in SIGNALS:
        return c
    cwe = str(candidate.get("cwe") or "")
    m = re.search(r"CWE-?(\d+)", cwe, re.I)
    return CWE_CONTROL.get(f"CWE-{m.group(1)}" if m else "", "")


def redundancy(candidate: Dict, controls: Dict[str, Dict]) -> Dict:
    """For a HARDENING note only: {} when nothing is known, else the control, its state and evidence. `redundant` is True only when the
    control is present or a framework default, it is not disabled, and the note's file has no exemption for it."""
    if candidate.get("kind") != "hardening":
        return {}
    ctl = control_for(candidate)
    info = controls.get(ctl) if ctl else None
    if not info:
        return {}
    f = str(candidate.get("file") or "")
    try:
        line = int(candidate.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    # a decorator exemption (@csrf_exempt) covers the function it decorates: lines just above the candidate; a class- or file-level one
    # (skip_forgery_protection, skip_before_action) covers the whole file. Unknown line: the whole file, conservatively.
    exempt_here = [e for e in info["exemptions"] if e["file"] == f and
                   (not e["match"].startswith("@") or not line or line - 6 <= e["line"] <= line)]
    red = info["state"] in ("present", "framework-default") and not exempt_here
    return {"control": ctl, "control_state": info["state"], "redundant": red, "control_evidence": info["evidence"][:3],
            "exemptions_in_file": exempt_here[:3], "level": LEVEL}
