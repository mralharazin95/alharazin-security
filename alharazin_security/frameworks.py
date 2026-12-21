"""Framework presence and framework-default security controls (next-generation cycle). Deterministic, stdlib only, lexical.

For each detected framework and each control (csrf, security-headers, hsts, rate-limit) the state is one of:
  inherited     the framework turns the control on by default and nothing found in the project turns it off
  present       the project wires the control in explicitly
  overridden    the control is on, but the project exempts part of the application from it (exemption list, skip, ignore attribute)
  disabled      the project turns the framework default off
  ineffective   the project configures the control in a way that does not apply it (imported or registered but never enabled, or a
                setting the framework ignores)
  installed     a package for the control is declared, but nothing in code or configuration applies it (not protection)
  imported      a package for the control is imported or referenced in code, not declared in a scanned manifest, and never applied
                (not protection)
  no-default    the framework has no such default and nothing explicit was found: framework presence is NOT protection
`basis` names the rule; `evidence` gives file:line. Defaults are stated from each framework's documented behaviour for its current major
versions (see DEFAULTS notes); a project on an old major version can differ. Nothing here proves that a specific route is protected.
"""
import os
import re
from typing import Dict, List

from .adapters import _read_manifest
from .orgcontext import is_org_document


def _secret(rel: str) -> bool:
    from .orchestrate import is_secret_path
    return is_secret_path(rel)

LEVEL = "lexical (regex over manifests, source and configuration); framework defaults as documented for current major versions"
SKIP = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv", "sdi-drift-out", "target", "bin", "obj"}
EXTS = (".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".java", ".kt", ".kts", ".rb", ".php", ".cs", ".csproj", ".go", ".yml", ".yaml",
        ".properties", ".xml", ".json", ".toml", ".cfg", ".ini", ".txt", ".gradle")
NAMES = ("Gemfile", "go.mod", "pom.xml", "composer.json", "package.json", "requirements.txt", "pyproject.toml", "Pipfile")
CONTROLS = ("csrf", "security-headers", "hsts", "rate-limit")

DETECT = {
    "nextjs": r'"next"\s*:\s*"',
    "express": r'"express"\s*:\s*"|require\(\s*[\'"]express[\'"]\s*\)|from\s+[\'"]express[\'"]',
    "nestjs": r'"@nestjs/core"\s*:',
    "fastapi": r'^[ \t]*fastapi\b|"fastapi[\s"<>=~]|\bfrom\s+fastapi\s+import\b',
    "flask": r'^[ \t]*flask\b|"flask[\s"<>=~]|\bfrom\s+flask\s+import\b|^[ \t]*import\s+flask\b',
    "django": r'^[ \t]*django\b|"django[\s"<>=~]|\bfrom\s+django[\.\s]',
    "spring-boot": r'spring-boot-starter',
    "aspnetcore": r'Microsoft\.AspNetCore|Microsoft\.NET\.Sdk\.Web|WebApplication\.CreateBuilder',
    "gin": r'github\.com/gin-gonic/gin',
    "echo": r'github\.com/labstack/echo',
    "laravel": r'"laravel/framework"\s*:',
    "symfony": r'"symfony/framework-bundle"\s*:',
    "rails": r'^[ \t]*gem\s+[\'"]rails[\'"]|Rails\.application',
}
# framework -> control -> note when the framework turns the control on by default (absent key: no default)
DEFAULTS = {
    "django": {"csrf": "CsrfViewMiddleware in the default MIDDLEWARE of a new project (only if the project's MIDDLEWARE lists it)",
               "security-headers": "SecurityMiddleware and XFrameOptionsMiddleware in the default MIDDLEWARE (only if listed)"},
    "spring-boot": {"csrf": "spring-boot-starter-security enables CSRF protection for state-changing requests",
                    "security-headers": "spring-boot-starter-security writes X-Content-Type-Options, X-Frame-Options and cache headers",
                    "hsts": "spring-boot-starter-security writes Strict-Transport-Security on HTTPS responses"},
    "rails": {"csrf": "ActionController::Base protects from forgery by default (Rails 5.2+); API-only controllers do not",
              "security-headers": "action_dispatch.default_headers set X-Frame-Options, X-Content-Type-Options and related headers"},
    "laravel": {"csrf": "the web middleware group verifies CSRF tokens by default", "rate-limit": "the api middleware group is throttled in the default skeleton"},
    "symfony": {"csrf": "form CSRF protection is on by default when symfony/security-csrf is installed"},
    "aspnetcore": {"csrf": "Razor Pages validate antiforgery tokens by default; MVC controllers and minimal APIs need it enabled"},
    "nextjs": {"csrf": "Server Actions compare Origin and Host by default (Next.js 14+); API routes and route handlers have no CSRF default"},
}
# (framework or "*", control, state, regex, note). Order matters only for display; state precedence is applied in _decide.
RULES = [
    ("django", "csrf", "disabled", r"^[ \t]*#\s*['\"]django\.middleware\.csrf\.CsrfViewMiddleware", "CSRF middleware commented out"),
    ("django", "csrf", "overridden", r"@csrf_exempt\b", "view exempted from CSRF"),
    ("django", "csrf", "_listed", r"^(?![ \t]*#).*['\"]django\.middleware\.csrf\.CsrfViewMiddleware['\"]", "CSRF middleware listed"),
    ("django", "security-headers", "_listed", r"^(?![ \t]*#).*['\"]django\.middleware\.(security\.SecurityMiddleware|clickjacking\.XFrameOptionsMiddleware)['\"]", "security middleware listed"),
    ("django", "*", "ineffective", r"^[ \t]*MIDDLEWARE_CLASSES\s*=", "MIDDLEWARE_CLASSES is ignored by Django 2.0+ (only MIDDLEWARE is read)"),
    ("django", "hsts", "present", r"SECURE_HSTS_SECONDS\s*=\s*[1-9]", "HSTS seconds set"),
    ("django", "rate-limit", "present", r"@ratelimit\b|\bratelimit\s*\(|DEFAULT_THROTTLE_CLASSES|\bthrottle_classes\s*=", "rate limiting applied or configured"),
    ("django", "rate-limit", "_imported", r"django[_-]ratelimit", "django-ratelimit referenced"),
    ("flask", "csrf", "present", r"\bCSRFProtect\s*\(", "Flask-WTF CSRFProtect constructed"),
    ("flask", "csrf", "_imported", r"\bimport\s+CSRFProtect\b|\bCSRFProtect\b(?!\s*\()", "CSRFProtect referenced"),
    ("flask", "csrf", "disabled", r"WTF_CSRF_ENABLED['\"]?\]?\s*[=:]\s*False", "WTF_CSRF_ENABLED = False"),
    ("flask", "csrf", "overridden", r"@csrf\.exempt\b", "view exempted from CSRF"),
    ("flask", "security-headers", "present", r"\bTalisman\s*\(", "Flask-Talisman"),
    ("flask", "hsts", "present", r"\bTalisman\s*\(", "Flask-Talisman (HSTS by default)"),
    ("flask", "rate-limit", "present", r"\bLimiter\s*\(", "Flask-Limiter"),
    # M-20 (FW-01): a control is present only where it is applied (middleware added, decorator or dependency used, validation called);
    # the package name or an import alone is `_imported`
    ("fastapi", "rate-limit", "present", r"@\w+\.limit\s*\(|add_middleware\(\s*SlowAPI\w*Middleware|\bRateLimiter\s*\(", "rate limit applied (decorator, middleware or dependency)"),
    ("fastapi", "rate-limit", "_imported", r"\bslowapi\b|fastapi[_-]limiter", "slowapi / fastapi-limiter referenced"),
    ("fastapi", "security-headers", "present", r"\bSecWeb\s*\(|\.(?:set_headers(?:_async)?|fastapi|starlette)\s*\(\s*response\b|\.framework\.(?:fastapi|starlette)\s*\(|add_middleware\(\s*\w*Secur\w*",
     "security headers applied to responses"),
    ("fastapi", "security-headers", "_imported", r"\bsecweb\b|\bSecWeb\b|^[ \t]*(?:import|from)\s+secure\b|SecureHeaders", "security-header package referenced"),
    ("fastapi", "csrf", "present", r"add_middleware\(\s*CSRFMiddleware|\.validate_csrf\s*\(|\basgi_csrf\s*\(", "CSRF middleware added or token validated"),
    ("fastapi", "csrf", "_imported", r"fastapi[_-]csrf[_-]protect|\bCsrfProtect\b|starlette[_-]csrf|\bCSRFMiddleware\b|asgi[_-]csrf", "CSRF package referenced"),
    ("express", "security-headers", "present", r"\bhelmet\s*\(", "helmet()"),
    ("express", "hsts", "present", r"\bhelmet\s*\(|\bhsts\s*\(", "helmet()/hsts()"),
    ("express", "security-headers", "_imported", r"require\(\s*['\"]helmet['\"]\s*\)|from\s+['\"]helmet['\"]", "helmet imported"),
    ("express", "csrf", "present", r"\b(csurf|lusca\.csrf|doubleCsrf|csrfSync)\s*\(", "CSRF middleware"),
    ("express", "rate-limit", "present", r"\b(?:rateLimit|rateLimiter|slowDown)\s*\(", "rate limiter applied"),
    ("express", "rate-limit", "_imported", r"express-rate-limit", "express-rate-limit referenced (declared or imported)"),
    ("nestjs", "security-headers", "present", r"\bhelmet\s*\(", "helmet()"),
    ("nestjs", "hsts", "present", r"\bhelmet\s*\(", "helmet()"),
    ("nestjs", "rate-limit", "present", r"ThrottlerModule\.forRoot(?:Async)?\s*\(|useClass\s*:\s*ThrottlerGuard|(?:UseGuards|useGlobalGuards)\([^)]*ThrottlerGuard",
     "@nestjs/throttler configured or guard bound"),
    ("nestjs", "rate-limit", "_imported", r"@nestjs/throttler|\bThrottler(?:Module|Guard)\b", "@nestjs/throttler referenced"),
    ("nestjs", "csrf", "present", r"\b(doubleCsrf|csrfSync|csurf)\s*\(", "CSRF middleware"),
    ("nextjs", "security-headers", "present", r"async\s+headers\s*\(|Content-Security-Policy|X-Frame-Options", "headers() in next.config"),
    ("nextjs", "csrf", "overridden", r"allowedOrigins\s*:", "serverActions.allowedOrigins widens the Origin check"),
    ("spring-boot", "csrf", "disabled", r"csrf\(\)\s*\.\s*disable\(\)|csrf\(\s*(AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\(\))\s*\)", "csrf().disable()"),
    ("spring-boot", "csrf", "overridden", r"ignoringRequestMatchers|ignoringAntMatchers", "CSRF ignored for some paths"),
    ("spring-boot", "security-headers", "disabled", r"headers\(\)\s*\.\s*disable\(\)|headers\(\s*(AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\(\))\s*\)", "headers().disable()"),
    ("spring-boot", "rate-limit", "present", r"@RateLimiter\s*\(|\.tryConsume\w*\s*\(|[Rr]ate[Ll]imiter\w*\.(?:acquire|tryAcquire|acquirePermission)\s*\(|"
     r"\bRequestRateLimiter\b|RateLimiter\.decorate\w*\s*\(", "rate limiter applied"),
    ("spring-boot", "rate-limit", "_imported", r"bucket4j|resilience4j[-.]ratelimiter|\bRateLimiter\b", "rate limiter referenced"),
    ("spring-boot", "*", "_starter_security", r"spring-boot-starter-security", "security starter"),
    ("rails", "csrf", "disabled", r"allow_forgery_protection\s*=\s*false|protect_from_forgery\s+with:\s*:null_session", "forgery protection off / null_session"),
    ("rails", "csrf", "overridden", r"skip_forgery_protection|skip_before_action\s+:verify_authenticity_token", "CSRF skipped for a controller"),
    ("rails", "csrf", "_api_only", r"config\.api_only\s*=\s*true|<\s*ActionController::API\b", "API-only controllers have no CSRF default"),
    ("rails", "csrf", "_base", r"<\s*ActionController::Base\b", "browser controllers (ActionController::Base)"),
    ("rails", "hsts", "present", r"config\.force_ssl\s*=\s*true", "force_ssl (adds HSTS)"),
    ("rails", "rate-limit", "present", r"rack-attack|Rack::Attack|rate_limit\s+to:", "rack-attack / rate_limit"),
    ("laravel", "csrf", "overridden", r"protected\s+\$except\s*=\s*\[\s*['\"]|validateCsrfTokens\(\s*except:", "CSRF exemption list"),
    ("laravel", "csrf", "disabled", r"withoutMiddleware\(\s*\[?\s*\\?\s*(App\\Http\\Middleware\\)?VerifyCsrfToken|withoutMiddleware\(\s*\[?\s*ValidateCsrfToken", "CSRF middleware removed"),
    ("laravel", "rate-limit", "present", r"throttle:", "throttle middleware"),
    ("symfony", "csrf", "disabled", r"csrf_protection\s*:\s*false|'csrf_protection'\s*=>\s*false", "csrf_protection: false"),
    ("symfony", "csrf", "_needs_pkg", r'"symfony/security-csrf"\s*:', "security-csrf installed"),
    ("symfony", "rate-limit", "present", r"->consume\s*\(|login_throttling\s*:", "rate limiter consumed or login throttling configured"),
    ("symfony", "rate-limit", "_imported", r"symfony/rate-limiter|RateLimiterFactory|Symfony\\Component\\RateLimiter", "rate limiter referenced"),
    ("aspnetcore", "csrf", "present", r"AutoValidateAntiforgeryToken|\[ValidateAntiForgeryToken\]|UseAntiforgery\(\)", "antiforgery validation enabled"),
    ("aspnetcore", "csrf", "_registered", r"AddAntiforgery\s*\(", "antiforgery services registered"),
    ("aspnetcore", "csrf", "overridden", r"\[IgnoreAntiforgeryToken|DisableAntiforgery\(\)", "antiforgery ignored for some endpoints"),
    ("aspnetcore", "hsts", "present", r"\bUseHsts\s*\(", "UseHsts()"),
    ("aspnetcore", "rate-limit", "present", r"AddRateLimiter\s*\(|UseRateLimiter\s*\(", "rate limiter"),
    ("gin", "csrf", "present", r"\.Use\((?:[^\n/]|/(?!/))*\bcsrf\.\w+\s*\(|\bcsrf\.Protect\s*\(", "CSRF middleware applied"),
    ("gin", "csrf", "_imported", r"gin-contrib/csrf|utrack/gin-csrf|gorilla/csrf", "CSRF package imported"),
    ("gin", "security-headers", "present", r"\.Use\((?:[^\n/]|/(?!/))*\bsecure\.New\s*\(|\bsecure\w*\.(?:Process|Handler|HandlerFuncWithNext)\s*\(", "secure middleware applied"),
    ("gin", "security-headers", "_imported", r"unrolled/secure|gin-contrib/secure", "secure package imported"),
    ("gin", "rate-limit", "present", r"[Ll]imiter\w*\.(?:Allow|Wait)\s*\(|\.Use\((?:[^\n/]|/(?!/))*(?:[Ll]imit|mgin\.NewMiddleware)|tollbooth\w*\.Limit\w*\s*\(", "rate limiter applied"),
    ("gin", "rate-limit", "_imported", r"x/time/rate|ulule/limiter|tollbooth", "rate limiter package imported"),
    ("echo", "csrf", "present", r"middleware\.CSRF(WithConfig)?\(", "Echo CSRF middleware"),
    ("echo", "security-headers", "present", r"middleware\.Secure(WithConfig)?\(", "Echo Secure middleware"),
    ("echo", "hsts", "present", r"HSTSMaxAge\s*:\s*[1-9]", "HSTSMaxAge set"),
    ("echo", "rate-limit", "present", r"middleware\.RateLimiter\(", "Echo rate limiter"),
]
_DET = {k: re.compile(v, re.M | re.I) for k, v in DETECT.items()}
_RULES = [(fw, c, st, re.compile(rx, re.M), note) for fw, c, st, rx, note in RULES]


def _files(root: str, max_files: int = 5000):
    n = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP and not os.path.islink(os.path.join(dp, d)))
        for fn in sorted(fns):
            if fn.endswith(EXTS) or fn in NAMES:
                p = os.path.join(dp, fn)
                rel = os.path.relpath(p, root).replace(os.sep, "/")
                if os.path.islink(p) or _secret(rel) or is_org_document(rel):   # OR-05 secrets; M-08: org data is never evidence
                    continue
                n += 1
                if n > max_files:
                    return
                yield p, os.path.relpath(p, root).replace(os.sep, "/")


_HASH_COMMENT = (".py", ".rb", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".sh")
_SLASH_COMMENT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".cs", ".php", ".rs", ".swift", ".scala")


def blank_comment_lines(rel: str, text: str) -> str:
    """Full-line comments become empty lines (line numbers kept): a commented-out decorator or middleware is not an applied control
    (round-2 review N-10). Trailing and block comments are not removed (a documented limit)."""
    mark = "#" if rel.endswith(_HASH_COMMENT) else "//" if rel.endswith(_SLASH_COMMENT) else None
    if not mark:
        return text
    return "\n".join("" if ln.lstrip().startswith(mark) else ln for ln in text.split("\n"))


def _hit(rel, text, m, note):
    ln = text.count("\n", 0, m.start()) + 1
    return {"file": rel, "line": ln, "note": note}       # no matched text is kept (it could carry a value)


def scan(root: str) -> Dict:
    found: Dict[str, List[Dict]] = {}
    hits: Dict[tuple, List[Dict]] = {}
    texts = []
    for p, rel in _files(root):
        text = _read_manifest(p)
        if text:
            texts.append((rel, blank_comment_lines(rel, text)))
    for rel, text in texts:
        for fw, rx in _DET.items():
            m = rx.search(text)
            if m:
                found.setdefault(fw, []).append(_hit(rel, text, m, "framework reference"))
    for rel, text in texts:
        for fw, c, st, rx, note in _RULES:
            if fw not in found:
                continue
            for m in rx.finditer(text):
                hits.setdefault((fw, c, st), []).append(_hit(rel, text, m, note))
    matrix = {fw: {c: _decide(fw, c, hits) for c in CONTROLS} for fw in sorted(found)}
    return {"frameworks": {fw: ev[:5] for fw, ev in sorted(found.items())}, "matrix": matrix, "level": LEVEL,
            "note": "framework presence is not protection; 'inherited' is a documented default nothing in the project was seen to turn off"}


def _is_manifest(rel: str) -> bool:
    from .controls import _manifest
    return _manifest(rel) or rel.rsplit("/", 1)[-1] in NAMES


def _decide(fw: str, c: str, hits: Dict) -> Dict:
    h = lambda st: hits.get((fw, c, st), []) + hits.get((fw, "*", st), [])
    default = DEFAULTS.get(fw, {}).get(c)
    ev = lambda *sts: [x for st in sts for x in h(st)][:5]
    if fw == "spring-boot" and not h("_starter_security"):
        default = None                                       # Spring Boot without the security starter has none of these defaults
    if fw == "symfony" and c == "csrf" and not h("_needs_pkg"):
        default = None
    if fw == "rails" and c == "csrf" and h("_api_only") and not h("_base"):
        default = None
    if h("disabled"):
        return {"state": "disabled", "basis": "project turns the control off", "evidence": ev("disabled")}
    if fw == "django" and h("ineffective") and c in ("csrf", "security-headers"):
        return {"state": "ineffective", "basis": "the setting that lists the middleware is ignored", "evidence": ev("ineffective")}
    if fw == "django" and c in ("csrf", "security-headers"):
        if not h("_listed"):
            return {"state": "no-default", "basis": "Django is present but the middleware is not listed in MIDDLEWARE", "evidence": []}
    if fw == "flask" and c == "csrf" and h("_imported") and not h("present"):
        return {"state": "ineffective", "basis": "CSRFProtect is imported but never constructed or initialised", "evidence": ev("_imported")}
    if fw in ("express", "nestjs") and c == "security-headers" and h("_imported") and not h("present"):
        return {"state": "ineffective", "basis": "helmet is imported but never applied", "evidence": ev("_imported")}
    if fw == "aspnetcore" and c == "csrf" and h("_registered") and not h("present"):
        return {"state": "ineffective", "basis": "antiforgery services are registered but validation is not enabled for MVC or minimal APIs", "evidence": ev("_registered")}
    if h("_imported") and not h("present"):    # M-20 (FW-01): declared or imported is never present
        if any(_is_manifest(x["file"]) for x in h("_imported")):
            return {"state": "installed", "basis": "the package is declared as a dependency (and may be imported), but nothing applies it", "evidence": ev("_imported")}
        return {"state": "imported", "basis": "the package is imported or referenced in code or configuration, but nothing applies it", "evidence": ev("_imported")}
    if h("overridden") and (default or h("present")):
        return {"state": "overridden", "basis": "on, with exemptions", "evidence": ev("overridden"), "default": default or ""}
    if h("present"):
        code = [x for x in h("present") if not _is_manifest(x["file"])]
        if code:
            return {"state": "present", "basis": "explicit in the project's code or configuration", "evidence": code[:5]}
        if not default:   # FW-01: a declared package is not an applied control
            return {"state": "installed", "basis": "declared as a dependency, but nothing in code or configuration applies it", "evidence": ev("present")}
    if default:
        return {"state": "inherited", "basis": default, "evidence": ev("_listed", "_starter_security", "_needs_pkg")}
    return {"state": "no-default", "basis": f"{fw} has no {c} default and nothing explicit was found", "evidence": []}


# ---------------------------------------------------------------------------------------------- per-unit framework defaults (WP-D)
DEFAULTS_FILE = "framework_defaults.json"
_PARTS: Dict = {}


def _glob_rx(glob: str):
    """A `files` pattern: without '/' it matches the file name, with '/' the end of the path at a '/'; '*' never crosses '/'."""
    return re.compile(r"(?:^|/)" + "[^/]*".join(re.escape(p) for p in glob.split("*")) + r"\Z")


def defaults_parts() -> Dict:
    """The sections of data/framework_defaults.json, checked once: each needs a name, at least one file pattern and one default, and a
    kind of 'framework' or 'supplement' (a malformed data file raises; it is shipped with the engine, not read from the target)."""
    if not _PARTS:
        import json
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", DEFAULTS_FILE)
        with open(here, encoding="utf-8") as fh:
            doc = json.load(fh)
        secs = []
        for i, s in enumerate(doc["sections"]):
            if not s.get("name") or not s.get("files") or not s.get("defaults") or s.get("kind") not in ("framework", "supplement"):
                raise ValueError(f"{DEFAULTS_FILE}: section {i} is malformed")
            secs.append(dict(s, order=i, rx=[_glob_rx(g) for g in s["files"]]))
        _PARTS.update(intro=doc["intro"], limits=doc["limits"], sections=secs)
    return _PARTS


def _safe_path(rel: str) -> str:
    """A target path shown in guidance text: control characters and backticks replaced, so a file name cannot add lines or close the code span."""
    return re.sub(r"[\x00-\x1f\x7f`]", "?", rel)


def defaults_section(files: Dict[str, bytes], target: str = "unit") -> Dict:
    """Framework/server defaults for the files of one review packet ({rel path: bytes}). A section applies when a file matches one of
    its patterns and, if it lists imports, its text contains one of them. At most `limits.frameworks` frameworks (most matching files
    first, then data-file order) plus `limits.supplements` supplements, within `limits.bytes`: over the cap the supplement goes first,
    then the last framework, then the last defaults of a lone framework. Deterministic. Returns {"text", "chosen"}; text "" when none
    applies. Target text never enters the output: only its path and the engine's own data do."""
    P = defaults_parts()
    lim = P["limits"]
    texts = {f: (b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else str(b or "")) for f, b in files.items()}
    found = []
    for s in P["sections"]:
        hit = sorted(f for f, t in texts.items() if any(r.search(f) for r in s["rx"]) and (not s.get("imports") or any(i in t for i in s["imports"])))
        if hit:
            found.append({"name": s["name"], "order": s["order"], "supplement": s["kind"] == "supplement", "defaults": list(s["defaults"]), "files": hit})
    found.sort(key=lambda p: (-len(p["files"]), p["order"]))
    picks = [p for p in found if not p["supplement"]][:lim["frameworks"]]
    extras = [p for p in found if p["supplement"]][:lim["supplements"]]

    def render():
        if not picks and not extras:
            return ""
        out = ["## Framework and server security defaults", "", P["intro"], ""]
        for p in picks + extras:
            out += [f"### {p['name']}", "", f"Configuration in this {target}: " + ", ".join(f"`{_safe_path(f)}`" for f in p["files"][:8]) + ".", ""] + [f"- {d}" for d in p["defaults"]] + [""]
        return "\n".join(out).strip()

    def shrink(lst):
        if len(lst) == 1 and len(lst[0]["defaults"]) > 1:
            return [dict(lst[0], defaults=lst[0]["defaults"][:-1])]
        return lst[:-1]
    text = render()
    while text and len(text.encode("utf-8")) > lim["bytes"]:
        if extras:
            extras = shrink(extras)
        else:
            picks = shrink(picks)
        text = render()
    chosen = [dict({"framework": p["name"], "files": p["files"][:8], "defaults": len(p["defaults"])}, **({"supplement": True} if p["supplement"] else {}))
              for p in picks + extras]
    return {"text": text, "chosen": chosen}
