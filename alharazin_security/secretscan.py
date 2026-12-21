"""Secret detection with context (next-generation cycle). Deterministic, stdlib only, local only.

Two parts:
  formats   a built-in detector for credential formats whose STRUCTURE is documented (prefix, length, alphabet, PEM headers, JWT shape).
            It is a recall aid next to gitleaks, not a replacement; `basis` says which produced a record.
  context   for any secret record (built-in or gitleaks): is it in a test/fixture/example/docs path, is the value a placeholder or an
            environment/template reference, how random is it, is it a test-mode key. Context lowers or raises confidence; it never deletes.
Rules: nothing is ever sent anywhere (no validity check against a provider: that would transmit the credential); values are never stored
or printed: a record keeps a redacted preview (first 4 characters and the length) and a SHA-256 of the value for de-duplication. History is
scanned only when asked, through the trusted git context, and only for the number of commits given.
"""
import hashlib
import math
import os
import re
from typing import Dict, List, Optional

from . import _io

FORMATS = [  # id, regex (group 1 = the secret), what the structure is
    ("aws-access-key-id", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", "AWS access key id: AKIA/ASIA + 16 upper-case alphanumerics"),
    ("github-token", r"\b(gh[pousr]_[A-Za-z0-9]{36})\b", "GitHub token: gh[pousr]_ + 36 alphanumerics"),
    ("github-fine-grained", r"\b(github_pat_[A-Za-z0-9_]{82})\b", "GitHub fine-grained PAT"),
    ("slack-token", r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b", "Slack token: xox[abprs]-"),
    ("stripe-secret-key", r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b", "Stripe secret/restricted key"),
    ("google-api-key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", "Google API key: AIza + 35"),
    ("private-key", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)", "PEM private key header"),
    ("jwt", r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b", "JSON Web Token (header.payload.signature)"),
    ("generic-assignment", r"""(?i)(?:\b|_)(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"]([^'"\s]{8,})['"]""",
     "a credential-named variable assigned a quoted literal"),
]
_FMT = [(i, re.compile(rx), d) for i, rx, d in FORMATS]
PLACEHOLDER = re.compile(r"^(x{4,}|\*{4,}|changeme|change_me|replace[_-]?me|your[_-]|example|dummy|fake|placeholder|sample|test|todo|"
                         r"<[^>]+>|\{\{.*\}\}|\$\{[^}]+\}|%\([^)]+\)s|\.\.\.)|(example|placeholder|dummy|xxxx)", re.I)
ENV_REF = re.compile(r"(os\.environ|getenv|process\.env|ENV\[|System\.getenv|\$\{[A-Z_]+\}|\$[A-Z_]{3,})", re.I)
TEST_PATH = re.compile(r"(^|/)(tests?|spec|fixtures?|examples?|samples?|docs?|testdata|__tests__|mocks?)(/|$)|(_test|\.test|\.spec|_spec)\.\w+$|\.example$|\.sample$", re.I)
SKIP = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv", "sdi-drift-out", "target"}
MAX_FILE = 1_000_000


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def redact(value: str) -> Dict[str, object]:
    return {"preview": (value[:4] + "…") if len(value) > 4 else "…", "length": len(value), "sha256": hashlib.sha256(value.encode()).hexdigest()}


def context(rel: str, line_text: str, value: str, kind: str = "") -> Dict[str, object]:
    """Signals and the resulting confidence. high: real format, non-test path, not a placeholder; low: placeholder, env reference or a
    test-mode key; medium otherwise. A test path lowers confidence but never removes the record (real keys are committed to tests too)."""
    sig = {"test_or_example_path": bool(TEST_PATH.search(rel)), "placeholder": bool(PLACEHOLDER.search(value)),
           "environment_reference": bool(ENV_REF.search(line_text)),
           "entropy_bits_per_char": round(entropy(value), 2), "test_mode_key": bool(re.match(r"(sk|rk|pk)_test_", value))}
    structured = kind not in ("generic-assignment", "")
    if sig["placeholder"] or sig["test_mode_key"] or sig["environment_reference"] or (kind == "generic-assignment" and sig["entropy_bits_per_char"] < 3.0):
        # codex-ver1 L-04: an environment reference (a default next to os.environ/getenv) lowers confidence as documented
        conf = "low"
    elif structured and not sig["test_or_example_path"]:
        conf = "high"
    else:
        conf = "medium"
    return {"signals": sig, "confidence": conf}


def _redacted_name(rel: str) -> str:
    return "<path redacted sha256:" + hashlib.sha256(rel.encode("utf-8", "surrogateescape")).hexdigest()[:16] + ">"


def _scan_raw(rel: str, text: str, origin: str = "working-tree") -> List[Dict]:
    """Records that still carry the raw value and path (internal: `_raw`, `_path`); finalize() must run before anything is returned."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            continue
        for fid, rx, desc in _FMT:
            for m in rx.finditer(line):
                v = m.group(1)
                ctx = context(rel, line, v, fid)
                out.append({"file": safe_path(rel), "line": i, "format": fid, "format_basis": desc, "origin": origin, "value": redact(v), **ctx,
                            "basis": "built-in format detector", "verdict": "needs_validation",
                            "note": "not checked against the provider (that would transmit it); rotate if real", "_raw": v, "_path": rel})
    return out


def finalize(recs: List[Dict]) -> List[Dict]:
    """Redact every reported path that contains ANY value detected anywhere in the result set (another file, another commit), then drop the
    raw values (codex-orch2 SC-01, codex-ver1 H-07: per-file redaction let a value found in one file show in another file's name)."""
    vals = {r["_raw"] for r in recs if len(r.get("_raw") or "") >= 4}
    for r in recs:
        if any(v in r["_path"] for v in vals):
            r["file"] = _redacted_name(r["_path"])
        r.pop("_raw", None)
        r.pop("_path", None)
    return recs


def scan_text(rel: str, text: str, origin: str = "working-tree") -> List[Dict]:
    return finalize(_scan_raw(rel, text, origin))


def scan(repo: str, history: int = 0) -> List[Dict]:
    """Working tree plus (when asked) history, redacted across the whole result set before anything is returned."""
    raw = _tree_raw(repo) + (_history_raw(repo, history) if history else [])
    return dedupe(finalize(raw))


def scan_tree(root: str, max_files: int = 5000) -> List[Dict]:
    return dedupe(finalize(_tree_raw(root, max_files)))


def _tree_raw(root: str, max_files: int = 5000) -> List[Dict]:
    out, n = [], 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP and not os.path.islink(os.path.join(dp, d)))
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > MAX_FILE:
                continue
            n += 1
            if n > max_files:
                return out
            try:
                data = _io.read_regular(p, MAX_FILE)   # WP-S2: a symlink or FIFO swapped in after the checks above is refused, never read
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue
            out += _scan_raw(os.path.relpath(p, root).replace(os.sep, "/"), data.decode("utf-8", "replace"))
    return out


def safe_path(rel: str) -> str:
    """A path that itself contains a secret-shaped string is never printed (SC-01)."""
    for _, rx, _ in _FMT:
        m = rx.search(rel)
        if m:
            return "<path redacted sha256:" + hashlib.sha256(rel.encode("utf-8", "surrogateescape")).hexdigest()[:16] + ">"
    return rel


def scan_history(repo: str, commits: int, max_blob: int = MAX_FILE) -> List[Dict]:
    return dedupe(finalize(_history_raw(repo, commits, max_blob)))


def _history_raw(repo: str, commits: int, max_blob: int = MAX_FILE) -> List[Dict]:
    """Every file added or modified by the last `commits` commits, read as that commit's blob through the trusted git context (no hooks,
    config, attributes or diff drivers) with NUL-separated, byte-safe names, so no diff text is ever parsed (SC-01, SC-02). Only when the
    user asks (authorized history)."""
    from . import repair as R
    if not isinstance(commits, int) or not 1 <= commits <= 10_000:
        raise ValueError("commits must be 1..10000")
    R.trust_repo(repo)

    def git(args):
        r = R.run_git(args, repo, text=False)
        if r.returncode != 0:
            raise RuntimeError("git failed: " + r.stderr.decode("utf-8", "replace").strip()[:200])
        return r.stdout
    out = []
    for c in git(["rev-list", f"--max-count={commits}", "HEAD"]).decode().split():
        if not re.fullmatch(r"[0-9a-f]{40,64}", c):
            continue
        parents = git(["rev-list", "--parents", "-n", "1", c]).decode().split()[1:]
        rng = [parents[0], c] if parents else ["--root", c]      # merges: against the first parent, so resolutions are scanned (SC-02)
        raw = git(["diff-tree", "--no-commit-id", "-r", "-z", "--no-renames", "--diff-filter=AMT", *rng]).split(b"\0")
        for i in range(0, len(raw) - 1, 2):
            meta, path = raw[i].decode("ascii", "replace").split(), raw[i + 1]
            if len(meta) < 4 or not re.fullmatch(r"[0-9a-f]{40,64}", meta[3]) or meta[1] == "120000" or meta[1].startswith("16"):
                continue
            size = int(git(["cat-file", "-s", meta[3]]).strip() or b"0")
            if size > max_blob:
                continue
            data = git(["cat-file", "blob", meta[3]])
            if b"\0" in data[:4096]:
                continue
            rel = path.decode("utf-8", "surrogateescape")
            out += _scan_raw(rel, data.decode("utf-8", "replace"), origin=f"history:{c[:12]}")
    return out


def dedupe(recs: List[Dict]) -> List[Dict]:
    """One record per (value hash, file); every other location is kept in `also_at`."""
    by: Dict[tuple, Dict] = {}
    for r in recs:
        k = (r["value"]["sha256"], r["file"])
        if k in by:
            by[k].setdefault("also_at", []).append({"line": r["line"], "origin": r["origin"]})
        else:
            by[k] = r
    return list(by.values())


def enrich(finding: Dict, line_text: Optional[str] = None) -> Dict:
    """Context for a gitleaks record already in findings.json (its evidence carries no value: gitleaks runs with --redact)."""
    rel = str(finding.get("file") or "")
    sig = {"test_or_example_path": bool(TEST_PATH.search(rel))}
    return {"secret_context": sig, "secret_confidence": "medium" if sig["test_or_example_path"] else "high",
            "secret_context_basis": "path only (the scanner redacts the value)"}
