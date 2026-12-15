"""Native audit artifact I/O: `audit-submit` and `audit-report`.

Purpose: let a host coding agent (Claude Code, Codex) hand its candidate list to Alharazin Security through ONE narrow,
validated route instead of free-form shell writes. This module is NOT a way around a host permission decision: it
only writes when the caller (the host agent, after whatever authorization the host requires) runs the command.
If the host denies the command, nothing here can or should be retried another way.

Guarantees (tested separately from any host behavior):
  - destinations are fixed names under <repo>/sdi-drift-out/ (default audit dir sdi-drift-out/audit); no caller-chosen file names
  - every path component is opened with O_NOFOLLOW from the repo root via directory file descriptors (no symlink, no `..`, no race
    between check and use); POSIX only, other platforms refuse
  - files are written to an exclusive temp file, fsynced, then linked (no overwrite) or renamed (--force / derived artifacts) in place:
    a reader never sees a partial file, an interrupted write leaves no final file
  - input size and candidate count limits; strict schema; unknown keys rejected
  - no subprocess, no network, no source/config writes
  - a `confirmed` verdict is never believed here: the trusted evidence verifier decides at report time
"""
import hashlib
import json
import os
import re
import stat as _st
import tempfile
from typing import Dict, List, Optional, Tuple
from . import _io

OUT_ROOT = "sdi-drift-out"
DEFAULT_AUDIT_DIR = OUT_ROOT + "/audit"
MAX_CANDIDATES_BYTES = 2 * 1024 * 1024
MAX_NOTES_BYTES = 512 * 1024
MAX_CANDIDATES = 500
MAX_STR = 20000
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
VERDICTS = ("confirmed", "needs_validation", "rejected")
SUBMISSION_SCHEMA = "sdi-audit-candidates/1"
REVIEW_SCHEMA = "sdi-audit-reviews/1"
CAND_KEYS = {"file", "line", "cwe", "severity", "severity_reviewed", "severity_reason", "rule_id", "title", "message", "evidence", "verifier",
             "owasp_top10_2021", "owasp_top10_2025", "discovered_by", "kind"}
KINDS = ("vulnerability", "hardening")          # same rule as the orchestrated path (audit.validate_candidate): a missing recommended control is hardening
AUDIT_KEYS = {"target", "source_ref", "started_at", "validation_environment", "hunted_cwes"}
REVIEW_KEYS = {"id", "severity", "severity_reason", "message", "evidence", "verifier"}
MAX_REVIEWS = 500
COVERAGE_SCHEMA = "sdi-audit-coverage/1"
COVERAGE_KEYS = {"id", "path", "reviewed_paths", "verification_method", "assigned_reviewer", "evidence"}
MAX_COVERAGE = 2000
EVIDENCE_REQUIRED = ("validation_limitations", "reproduction_evidence", "reasoning")
_CWE = re.compile(r"^CWE-\d{1,5}$")
_NAME = re.compile(r"^[A-Za-z0-9._-]+$")


class AuditIOError(Exception):
    """Controlled refusal: message is safe to print."""

    def __init__(self, msg: str, code: int = 2):
        super().__init__(msg)
        self.code = code


# --- schema -----------------------------------------------------------------------------------------------------------------------

def _str(v, where, maxlen=MAX_STR, empty_ok=False):
    if not isinstance(v, str):
        raise AuditIOError(f"{where}: must be a string")
    if not empty_ok and not v.strip():
        raise AuditIOError(f"{where}: must not be empty")
    if len(v) > maxlen:
        raise AuditIOError(f"{where}: longer than {maxlen} characters")
    if "\x00" in v:
        raise AuditIOError(f"{where}: contains a NUL byte")
    return v


def _repo_rel(v, where):
    _str(v, where, 1024)
    p = v.replace("\\", "/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p) or any(s == ".." for s in p.split("/")):
        raise AuditIOError(f"{where}: must be a repo-relative path without '..'")
    return v


def validate_candidates(raw) -> Dict:
    """Strict validation. Returns the normalized submission document or raises AuditIOError."""
    if not isinstance(raw, dict):
        raise AuditIOError("input must be a JSON object with 'audit' and 'candidates'")
    extra = set(raw) - {"audit", "candidates", "schema"}
    if extra:
        raise AuditIOError("unknown top-level key(s): " + ", ".join(sorted(map(str, extra))))
    if "schema" in raw and raw["schema"] != SUBMISSION_SCHEMA:
        raise AuditIOError(f"schema must be {SUBMISSION_SCHEMA!r} when present")
    audit = raw.get("audit")
    if not isinstance(audit, dict):
        raise AuditIOError("'audit' block is required")
    extra = set(audit) - AUDIT_KEYS
    if extra:
        raise AuditIOError("audit: unknown key(s): " + ", ".join(sorted(map(str, extra))))
    _str(audit.get("target"), "audit.target", 1024)
    _str(audit.get("started_at"), "audit.started_at", 64)  # required: keeps the report deterministic
    _str(audit.get("source_ref", ""), "audit.source_ref", 256, empty_ok=True)
    if str(audit.get("validation_environment", "none")).lower() not in ("none", "container"):
        raise AuditIOError("audit.validation_environment must be 'none' or 'container'")
    hc = audit.get("hunted_cwes", [])
    if not isinstance(hc, list) or len(hc) > 200 or not all(isinstance(x, int) and not isinstance(x, bool) and 0 < x < 100000 for x in hc):
        raise AuditIOError("audit.hunted_cwes must be a list of integers")
    cands = raw.get("candidates")
    if not isinstance(cands, list):
        raise AuditIOError("'candidates' must be a list (it may be empty)")
    if len(cands) > MAX_CANDIDATES:
        raise AuditIOError(f"at most {MAX_CANDIDATES} candidates per submission")
    for i, c in enumerate(cands):
        w = f"candidates[{i}]"
        if not isinstance(c, dict):
            raise AuditIOError(f"{w}: must be an object")
        extra = set(c) - CAND_KEYS
        if extra:
            raise AuditIOError(f"{w}: unknown key(s): " + ", ".join(sorted(map(str, extra))))
        _repo_rel(c.get("file"), w + ".file")
        ln = c.get("line")
        if not isinstance(ln, int) or isinstance(ln, bool) or ln < 1 or ln > 10_000_000:
            raise AuditIOError(f"{w}.line: must be a positive integer")
        if not isinstance(c.get("cwe"), str) or not _CWE.match(c["cwe"]):
            raise AuditIOError(f"{w}.cwe: must look like CWE-862")
        if str(c.get("severity", "")).upper() not in SEVERITIES:
            raise AuditIOError(f"{w}.severity: one of {', '.join(SEVERITIES)}")
        _str(c.get("rule_id"), w + ".rule_id", 128)
        _str(c.get("title"), w + ".title", 300)
        if "message" in c:
            _str(c["message"], w + ".message", empty_ok=True)
        if "severity_reviewed" in c:
            if str(c.get("severity_reviewed", "")).upper() not in SEVERITIES:
                raise AuditIOError(f"{w}.severity_reviewed: one of {', '.join(SEVERITIES)}")
            if str(c["severity_reviewed"]).upper() != str(c["severity"]).upper() and not str(c.get("severity_reason", "")).strip():
                raise AuditIOError(f"{w}: changing severity needs severity_reason (NAT-R2-06)")
        elif str(c.get("severity_reason", "")).strip():
            raise AuditIOError(f"{w}: severity_reason without severity_reviewed")
        if "severity_reason" in c:
            _str(c["severity_reason"], w + ".severity_reason", 1000, empty_ok=True)
        _validate_evidence(c.get("evidence"), w)
        ver = c.get("verifier", {})
        if not isinstance(ver, dict) or set(ver) - {"verdict", "notes", "reject_reason", "reviewer_id"}:
            raise AuditIOError(f"{w}.verifier: object with verdict/notes/reject_reason/reviewer_id only")
        if ver.get("verdict", "needs_validation") not in VERDICTS:
            raise AuditIOError(f"{w}.verifier.verdict: one of {', '.join(VERDICTS)}")
        if ver.get("verdict") == "rejected" and not str(ver.get("reject_reason", "")).strip():
            raise AuditIOError(f"{w}: rejected candidate needs verifier.reject_reason")
        if c.get("kind", "vulnerability") not in KINDS:
            raise AuditIOError(f"{w}.kind: one of {', '.join(KINDS)} (a missing recommended control is hardening, not a vulnerability)")
        if c.get("kind") == "hardening" and ver.get("verdict") == "confirmed":
            raise AuditIOError(f"{w}: a hardening recommendation cannot be confirmed as a vulnerability")
        for k in ("notes", "reject_reason", "reviewer_id"):
            if k in ver:
                _str(ver[k], f"{w}.verifier.{k}", empty_ok=True)
        if "discovered_by" in c:
            _str(c["discovered_by"], w + ".discovered_by", 128)
        for tk in ("owasp_top10_2021", "owasp_top10_2025"):
            if tk in c and (not isinstance(c[tk], list) or not all(isinstance(x, str) and len(x) < 64 for x in c[tk])):
                raise AuditIOError(f"{w}.{tk}: list of strings")
    return {"schema": SUBMISSION_SCHEMA, "audit": audit, "candidates": cands}


def _validate_evidence(ev, w):
    """The evidence rules a candidate and a review share (NAT-R2-03): scalar values, and the provenance/limit fields
    that make it a record instead of a claim. Raises AuditIOError."""
    if not isinstance(ev, dict):
        raise AuditIOError(f"{w}.evidence: required object")
    for k, v in ev.items():
        _str(k, w + ".evidence key", 64)
        if not isinstance(v, (str, int, float, bool, type(None))):
            raise AuditIOError(f"{w}.evidence.{k}: only scalar values are allowed")
        if isinstance(v, str):
            _str(v, f"{w}.evidence.{k}", empty_ok=True)
    # provenance and honest limits are mandatory: a record without them is not a record
    for k in EVIDENCE_REQUIRED:
        if not isinstance(ev.get(k), str) or not ev[k].strip():
            raise AuditIOError(f"{w}.evidence.{k}: required (write what is missing instead of leaving it out)")


def _against(raw):
    """Run binding (TR-3): which candidates run a review or coverage submission was written against."""
    against = raw.get("against")
    if against is not None:
        if not isinstance(against, dict) or set(against) - {"target", "started_at", "source_ref"}:
            raise AuditIOError("against: object with target/started_at/source_ref only")
        for k in ("target", "started_at"):
            _str(against.get(k), "against." + k, 1024)
        _str(against.get("source_ref", ""), "against.source_ref", 256, empty_ok=True)
    return against


def validate_coverage(raw) -> Dict:
    """E1: ledger units the auditor reviewed. Each record names a unit by `id` (coverage-ledger.json) or by a source file `path` (every
    planned unit of that file), the paths read, the method, the reviewer and at least one evidence reference. A record without evidence is
    refused: a unit without evidence is not covered. The references are recorded as given; the engine does not verify them."""
    if not isinstance(raw, dict):
        raise AuditIOError("input must be a JSON object with 'units'")
    extra = set(raw) - {"units", "schema", "against"}
    if extra:
        raise AuditIOError("unknown top-level key(s): " + ", ".join(sorted(map(str, extra))))
    if "schema" in raw and raw["schema"] != COVERAGE_SCHEMA:
        raise AuditIOError(f"schema must be {COVERAGE_SCHEMA!r} when present")
    against = _against(raw)
    units = raw.get("units")
    if not isinstance(units, list) or not units or len(units) > MAX_COVERAGE:
        raise AuditIOError(f"'units' must be a non-empty list of at most {MAX_COVERAGE} records")
    for i, u in enumerate(units):
        w = f"units[{i}]"
        if not isinstance(u, dict):
            raise AuditIOError(f"{w}: must be an object")
        extra = set(u) - COVERAGE_KEYS
        if extra:
            raise AuditIOError(f"{w}: unknown key(s): " + ", ".join(sorted(map(str, extra))))
        if ("id" in u) == ("path" in u):
            raise AuditIOError(f"{w}: name the unit by exactly one of 'id' or 'path'")
        _str(u["id"], w + ".id", 64) if "id" in u else _repo_rel(u["path"], w + ".path")
        rp = u.setdefault("reviewed_paths", [u["path"]] if "path" in u else [])
        if not isinstance(rp, list) or not rp or len(rp) > 200:
            raise AuditIOError(f"{w}.reviewed_paths: a non-empty list of the repo-relative paths that were read")
        for j, p in enumerate(rp):
            _repo_rel(p, f"{w}.reviewed_paths[{j}]")
        _str(u.get("verification_method"), w + ".verification_method", 300)
        _str(u.get("assigned_reviewer"), w + ".assigned_reviewer", 128)
        ev = u.get("evidence")
        if not isinstance(ev, list) or not ev or len(ev) > 20:
            raise AuditIOError(f"{w}.evidence: 1 to 20 evidence references (a unit without evidence is not covered)")
        for j, e in enumerate(ev):
            _str(e, f"{w}.evidence[{j}]", 500)
    out = {"schema": COVERAGE_SCHEMA, "units": units}
    if against is not None:
        out["against"] = against
    return out


def _check_bound(doc: Dict, subm: Dict, name: str) -> str:
    """TR-3 at report time: a submission bound to another candidates run is refused; returns the binding state for the inputs table."""
    against = doc.get("against")
    if not against:
        return "WITHOUT run binding (submitted before run binding existed); applied to this candidates run"
    ca = subm.get("audit") or {}
    mism = [k for k in ("target", "started_at") if str(against.get(k, "")) != str(ca.get(k, ""))]
    if against.get("source_ref") and str(against.get("source_ref")) != str(ca.get("source_ref", "")):
        mism.append("source_ref")
    if mism:
        raise AuditIOError(f"{name} was submitted against a different candidates run (" + ", ".join(mism) +
                           f"); refusing to apply a stale {name} (TR-3): resubmit it against the current candidates", 2)
    return "bound to this candidates run"


def validate_reviews(raw) -> Dict:
    """Strict validation of a review submission (schema sdi-audit-reviews/1, NAT-R2-03). A review attaches a full
    structured evidence record to an existing finding by id. It can never claim `confirmed`, and a severity change
    always needs a reason. Returns the normalized document or raises AuditIOError."""
    if not isinstance(raw, dict):
        raise AuditIOError("input must be a JSON object with 'reviews'")
    extra = set(raw) - {"reviews", "schema", "against"}
    if extra:
        raise AuditIOError("unknown top-level key(s): " + ", ".join(sorted(map(str, extra))))
    against = _against(raw)
    if "schema" in raw and raw["schema"] != REVIEW_SCHEMA:
        raise AuditIOError(f"schema must be {REVIEW_SCHEMA!r} when present")
    revs = raw.get("reviews")
    if not isinstance(revs, list) or not revs:
        raise AuditIOError("'reviews' must be a non-empty list")
    if len(revs) > MAX_REVIEWS:
        raise AuditIOError(f"at most {MAX_REVIEWS} reviews per submission")
    seen = set()
    for i, r in enumerate(revs):
        w = f"reviews[{i}]"
        if not isinstance(r, dict):
            raise AuditIOError(f"{w}: must be an object")
        extra = set(r) - REVIEW_KEYS
        if extra:
            raise AuditIOError(f"{w}: unknown key(s): " + ", ".join(sorted(map(str, extra))))
        _str(r.get("id"), w + ".id", 64)
        if r["id"] in seen:
            raise AuditIOError(f"{w}: duplicate review for finding id {r['id']}")
        seen.add(r["id"])
        if "severity" in r:
            if str(r["severity"]).upper() not in SEVERITIES:
                raise AuditIOError(f"{w}.severity: one of {', '.join(SEVERITIES)}")
            if not str(r.get("severity_reason", "")).strip():
                raise AuditIOError(f"{w}: a severity review needs severity_reason (NAT-R2-06)")
        if "severity_reason" in r:
            _str(r["severity_reason"], w + ".severity_reason", 1000, empty_ok=True)
        if "message" in r:
            _str(r["message"], w + ".message", empty_ok=True)
        _validate_evidence(r.get("evidence"), w)
        ver = r.get("verifier", {})
        if not isinstance(ver, dict) or set(ver) - {"verdict", "notes", "reject_reason", "reviewer_id"}:
            raise AuditIOError(f"{w}.verifier: object with verdict/notes/reject_reason/reviewer_id only")
        if ver.get("verdict", "needs_validation") not in VERDICTS:
            raise AuditIOError(f"{w}.verifier.verdict: one of {', '.join(VERDICTS)}")
        if ver.get("verdict") == "confirmed":
            raise AuditIOError(f"{w}: a review can never set 'confirmed' (only trusted evidence can)")
        if ver.get("verdict") == "rejected" and not str(ver.get("reject_reason", "")).strip():
            raise AuditIOError(f"{w}: rejected review needs verifier.reject_reason")
        for k in ("notes", "reject_reason", "reviewer_id"):
            if k in ver:
                _str(ver[k], f"{w}.verifier.{k}", empty_ok=True)
    out = {"schema": REVIEW_SCHEMA, "reviews": revs}
    if against is not None:
        out["against"] = against
    return out


# --- plain-text submission format (NAT-R2-07) -----------------------------------------------------------------------------------------
#
# One `key: value` per line; a line starting with exactly two spaces continues the previous value. `== candidate`
# (or `== review`) starts a new block. Dashes in keys are underscores; `evidence.*` and `verifier-*` route into
# their objects. The parsed dict goes through the same validate_candidates/validate_reviews as the JSON route and
# is stored through the same canonical writer, so candidates.json is byte-identical whichever route produced it.

_TEXT_KEY = re.compile(r"^[a-z0-9_.-]+$")
_LIST_KEYS = {"hunted_cwes", "owasp_top10_2021", "owasp_top10_2025"}


def _text_typed(key: str, val: str, w: str):
    if key == "line":
        try:
            return int(val)
        except ValueError:
            raise AuditIOError(f"{w}: line must be an integer")
    if key in _LIST_KEYS:
        parts = [p.strip() for p in val.split(",") if p.strip()]
        if key == "hunted_cwes":
            try:
                return [int(p) for p in parts]
            except ValueError:
                raise AuditIOError(f"{w}: hunted-cwes must be comma-separated integers")
        return parts
    return val


def parse_text_submission(text: str, kind: str) -> Dict:
    """Parse the plain-text format into the raw dict the JSON route would have carried. Raises AuditIOError."""
    block_kw = {"candidates": "candidate", "review": "review"}.get(kind)
    if block_kw is None:
        raise AuditIOError("the text format exists for --kind candidates and --kind review")
    header: Dict = {}
    items: List[Dict] = []
    cur: Optional[Dict] = None
    last_target: Optional[Tuple[Dict, str]] = None
    for ln, raw_line in enumerate(text.split("\n"), 1):
        w = f"line {ln}"
        if not raw_line.strip():
            continue
        if raw_line.startswith("  "):
            if last_target is None:
                raise AuditIOError(f"{w}: continuation line without a preceding key")
            tgt, k = last_target
            tgt[k] = str(tgt[k]) + "\n" + raw_line[2:]
            continue
        if raw_line.strip() == "== " + block_kw:
            cur = {}
            items.append(cur)
            last_target = None
            continue
        if raw_line.startswith("=="):
            raise AuditIOError(f"{w}: unknown block {raw_line.strip()!r} (expected '== {block_kw}')")
        m = re.match(r"^([a-z0-9_.-]+)\s*:\s*(.*)$", raw_line)
        if not m or not _TEXT_KEY.match(m.group(1)):
            raise AuditIOError(f"{w}: expected 'key: value' or '== {block_kw}'")
        key, val = m.group(1).replace("-", "_"), m.group(2)
        if cur is None:
            if kind != "candidates" or not key.startswith("audit."):
                raise AuditIOError(f"{w}: before the first '== {block_kw}' block only audit.* keys are allowed")
            ak = key[len("audit."):]
            if ak in header:
                raise AuditIOError(f"{w}: duplicate key {key}")
            header[ak] = _text_typed(ak, val, w)
            last_target = (header, ak)
            continue
        if key.startswith("evidence."):
            tgt, k = cur.setdefault("evidence", {}), key[len("evidence."):]
        elif key.startswith("verifier_"):
            tgt, k = cur.setdefault("verifier", {}), key[len("verifier_"):]
        else:
            tgt, k = cur, key
        if not isinstance(tgt, dict):
            raise AuditIOError(f"{w}: internal routing error")
        if k in tgt:
            raise AuditIOError(f"{w}: duplicate key {key} in this block")
        tgt[k] = _text_typed(k, val, w)
        last_target = (tgt, k)
    if kind == "candidates":
        if not header:
            raise AuditIOError("text submission needs audit.* header keys (audit.target, audit.started_at, ...)")
        return {"audit": header, "candidates": items}
    return {"reviews": items}


# --- safe filesystem ----------------------------------------------------------------------------------------------------------------

def _require_posix():
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or os.open not in getattr(os, "supports_dir_fd", set()):
        raise AuditIOError("audit artifact writing needs a POSIX system with directory file descriptors (macOS/Linux); refusing", 3)


def _split_dest(out_dir: str) -> List[str]:
    p = out_dir.replace("\\", "/").strip("/")
    parts = [s for s in p.split("/") if s not in ("", ".")]
    if os.path.isabs(out_dir) or out_dir.startswith("~") or ".." in parts or not parts or parts[0] != OUT_ROOT:
        raise AuditIOError(f"output directory must be inside {OUT_ROOT}/ under the repo (default {DEFAULT_AUDIT_DIR}); got {out_dir!r}", 3)
    if not all(_NAME.match(s) for s in parts):
        raise AuditIOError("output directory components may only contain letters, digits, '.', '_' and '-'", 3)
    return parts


EXTERNAL_MARKER = ".alharazin-audit-out"


def is_external(repo: str, out_dir: str) -> bool:
    """An absolute --out-dir outside the repository (artifacts written outside the audited tree)."""
    if not os.path.isabs(out_dir):
        return False
    r, d = os.path.realpath(repo), os.path.realpath(out_dir)
    return not (d == r or d.startswith(r + os.sep))


def _open_external(repo: str, out_dir: str, create: bool) -> int:
    """External audit directory. Rules: outside the repository (else refused); the final component is opened with O_NOFOLLOW and must be a
    plain directory; its parent must already exist; it must be new, empty, or one this tool created (marker file), so the command can never
    write its fixed file names into an arbitrary existing folder."""
    _require_posix()
    d = os.path.abspath(out_dir)
    if not is_external(repo, d):
        raise AuditIOError("an absolute --out-dir inside the repository is refused: use sdi-drift-out/... (relative) or a directory outside the repo", 3)
    parent, name = os.path.split(d.rstrip(os.sep))
    if not name or not _NAME.match(name):
        raise AuditIOError("external output directory name may only contain letters, digits, '.', '_' and '-'", 3)
    try:
        pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        raise AuditIOError(f"parent of the output directory is not usable ({e.strerror}); nothing was written", 3)
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        created = False
        try:
            fd = os.open(name, flags, dir_fd=pfd)
        except FileNotFoundError:
            if not create:
                raise AuditIOError(f"{d}: directory does not exist (nothing was written)", 2)
            os.mkdir(name, 0o755, dir_fd=pfd); created = True
            fd = os.open(name, flags, dir_fd=pfd)
        except OSError:
            raise AuditIOError(f"{d}: refused (symlink or not a directory)", 3)
        if created:
            mfd = os.open(EXTERNAL_MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
            os.write(mfd, b"Alharazin Security audit output directory\n"); os.close(mfd)
        else:
            entries = os.listdir(fd)
            if entries and EXTERNAL_MARKER not in entries:
                os.close(fd)
                raise AuditIOError(f"{d}: refused: the directory is not empty and was not created by alharazin-security "
                                   f"(no {EXTERNAL_MARKER}); choose a new or empty directory", 3)
            if not entries:
                mfd = os.open(EXTERNAL_MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
                os.write(mfd, b"Alharazin Security audit output directory\n"); os.close(mfd)
        return fd
    finally:
        os.close(pfd)


def open_dest_dir(repo: str, out_dir: str, create: bool) -> int:
    """Return an O_DIRECTORY|O_NOFOLLOW fd for <repo>/<out_dir>, or for an external absolute directory (see _open_external).
    Every in-repo component is opened relative to the previous one."""
    if os.path.isabs(out_dir):
        return _open_external(repo, out_dir, create)
    _require_posix()
    parts = _split_dest(out_dir)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(repo, os.O_RDONLY | os.O_DIRECTORY)  # the repo root itself is the user's choice and may be reached through a link
    except OSError as e:
        raise AuditIOError(f"repo directory not usable: {e.strerror}", 3)
    try:
        for comp in parts:
            try:
                nfd = os.open(comp, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise AuditIOError(f"{comp}: directory does not exist (nothing was written)", 2)
                try:
                    os.mkdir(comp, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                try:
                    nfd = os.open(comp, flags, dir_fd=fd)
                except OSError:
                    raise AuditIOError(f"{comp}: refused (not a plain directory)", 3)
            except OSError:
                raise AuditIOError(f"{comp}: refused (symlink or not a directory)", 3)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_atomic(dirfd: int, name: str, data: bytes, overwrite: bool) -> str:
    """Write `data` as `name` inside dirfd. Returns sha256. Never leaves a partial final file; refuses to follow or replace a non-regular file."""
    if not _NAME.match(name) or name.startswith("."):
        raise AuditIOError("internal: unsafe file name", 3)
    try:
        st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        if not _st.S_ISREG(st.st_mode):
            raise AuditIOError(f"{name}: exists and is not a regular file (symlink or special file); refusing", 3)
        if not overwrite:
            raise AuditIOError(f"{name}: already exists; refusing to overwrite (use --force to replace it)", 4)
    except FileNotFoundError:
        pass
    tmp = f".{name}.tmp-{os.getpid()}-{os.urandom(4).hex()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dirfd)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if overwrite:
            os.rename(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        else:
            try:
                os.link(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd, follow_symlinks=False)  # fails if it appeared meanwhile
            except FileExistsError:
                raise AuditIOError(f"{name}: appeared during the write; refusing to overwrite", 4)
            os.unlink(tmp, dir_fd=dirfd)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dirfd)
            except OSError:
                pass
    try:
        os.fsync(dirfd)
    except OSError:
        pass
    return hashlib.sha256(data).hexdigest()


def read_regular(dirfd: int, name: str, limit: int) -> Optional[bytes]:
    """Read a regular file inside dirfd without following symlinks; None if missing."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
    except FileNotFoundError:
        return None
    except OSError:
        raise AuditIOError(f"{name}: refused (symlink or unreadable)", 3)
    with os.fdopen(fd, "rb") as fh:
        if not _st.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise AuditIOError(f"{name}: not a regular file", 3)
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise AuditIOError(f"{name}: larger than {limit} bytes", 3)
    return data


def _canon(doc) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


# --- audit-submit -------------------------------------------------------------------------------------------------------------------

def submit(repo: str, kind: str, stdin_bytes: bytes, out_dir: str = DEFAULT_AUDIT_DIR, force: bool = False, dry_run: bool = False,
           fmt: str = "json") -> Dict:
    if kind not in ("candidates", "notes", "review", "coverage"):
        raise AuditIOError("--kind must be candidates, notes, review or coverage")
    if fmt not in ("json", "text"):
        raise AuditIOError("--format must be json or text")
    if fmt == "text" and kind == "notes":
        raise AuditIOError("notes are already plain text; --format applies to candidates and review")
    limit = MAX_CANDIDATES_BYTES if kind != "notes" else MAX_NOTES_BYTES
    if len(stdin_bytes) > limit:
        raise AuditIOError(f"input larger than {limit} bytes; nothing was written")
    try:
        text = stdin_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise AuditIOError("input must be UTF-8; nothing was written")
    if os.path.isabs(out_dir):  # refuse a bad destination even in a dry run
        if not is_external(repo, out_dir):
            raise AuditIOError("an absolute --out-dir inside the repository is refused: use sdi-drift-out/... (relative) or a directory outside the repo", 3)
    else:
        _split_dest(out_dir)
    if kind != "notes":
        if fmt == "text":
            raw = parse_text_submission(text, kind)
        else:
            try:
                raw = json.loads(text)
            except ValueError as e:
                raise AuditIOError(f"input is not valid JSON: {e}")
        if kind == "candidates":
            doc = validate_candidates(raw)
            data, name = _canon(doc), "candidates.json"
            claimed = sum(1 for c in doc["candidates"] if (c.get("verifier") or {}).get("verdict") == "confirmed")
            note = (f"{len(doc['candidates'])} candidate(s); {claimed} claim(s) of 'confirmed' are NOT accepted here "
                    "and are re-checked by audit-report against trusted evidence")
        else:
            if kind == "review":
                doc = validate_reviews(raw)
                data, name = _canon(doc), "reviews.json"
                note = (f"{len(doc['reviews'])} review(s); they attach to findings by id at audit-report time, can never set "
                        "'confirmed', and a review of an unknown id is refused")
            else:
                doc = validate_coverage(raw)
                data, name = _canon(doc), "coverage.json"
                note = (f"{len(doc['units'])} coverage record(s); audit-report marks the named ledger units covered with these evidence "
                        "references (recorded as given, not verified); an unknown unit or path is refused there")
            if not dry_run:
                # TR-3: bind the reviews to the candidates run they were written against, so a stale
                # reviews.json can never be applied silently to a later run.
                cfd = open_dest_dir(repo, out_dir, create=False)
                try:
                    cur = _load_json(cfd, "candidates.json")
                finally:
                    os.close(cfd)
                if cur is None:
                    raise AuditIOError(f"submit candidates before {kind}: it is bound to the candidates run it covers (TR-3)", 2)
                ca = cur.get("audit") or {}
                doc["against"] = {"target": str(ca.get("target", "")), "started_at": str(ca.get("started_at", "")),
                                  "source_ref": str(ca.get("source_ref", ""))}
                data = _canon(doc)
    else:
        if "\x00" in text:
            raise AuditIOError("notes contain a NUL byte")
        data, name = text.encode("utf-8"), "audit-notes.md"
        note = f"{len(data)} bytes of notes"
    if dry_run:
        return {"written": False, "file": f"{out_dir}/{name}", "sha256": hashlib.sha256(data).hexdigest(), "note": note + " (dry run: nothing written)"}
    dfd = open_dest_dir(repo, out_dir, create=True)
    try:
        sha = write_atomic(dfd, name, data, overwrite=force)
    finally:
        os.close(dfd)
    return {"written": True, "file": f"{out_dir}/{name}", "sha256": sha, "note": note}


def _mark_redundant_hardening(mdoc, repo, arch):
    """Hardening notes only: attach evidence.redundancy (controls.redundancy) from recon's `controls`, or a fresh lexical scan when the
    architecture has none. Verdicts are unchanged; vulnerabilities are never touched; the report lists redundant notes separately."""
    from . import controls as CT
    ctl = (arch or {}).get("controls") if isinstance(arch, dict) else None
    if not isinstance(ctl, dict) or not ctl:
        ctl = CT.scan_controls(repo)
    n = 0
    for f in mdoc.get("findings") or []:
        ev = f.get("evidence") or {}
        if ev.get("kind") != "hardening":
            continue
        r = CT.redundancy({"kind": "hardening", "cwe": f.get("cwe"), "file": f.get("file"), "line": f.get("line"), "control": ev.get("control")}, ctl)
        if r:
            ev["redundancy"] = r
            f["evidence"] = ev
            n += 1 if r.get("redundant") else 0
    return [f"{n} hardening note(s) concern a control that already appears to be in place; listed separately, not removed"] if n else []


def _attach_variant_leads(mdoc, repo):
    from . import variants as VA
    n = 0
    for f in mdoc.get("findings") or []:
        ev = f.get("evidence") or {}
        if f.get("category") != "manual" or ev.get("kind") == "hardening" or f.get("verdict") == "rejected":
            continue
        try:
            v = VA.variant_leads(repo, f.get("file") or "", int(f.get("line") or 0), limit=5)
        except (OSError, ValueError):
            continue
        if v["leads"]:
            ev["variant_leads"] = v
            f["evidence"] = ev
            n += len(v["leads"])
    return [f"{n} variant lead(s) (same sink, non-literal argument) attached for review; leads are not findings"] if n else []


# --- audit-report -------------------------------------------------------------------------------------------------------------------

def _load_json(dirfd, name, limit=32 * 1024 * 1024):
    data = read_regular(dirfd, name, limit) if dirfd is not None else None
    if data is None:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except ValueError as e:
        raise AuditIOError(f"{name}: not valid JSON ({e})", 3)


def needs_validation_md(doc: Dict) -> str:
    rows = [f for f in doc.get("findings", []) if f.get("verdict") == "needs_validation"]
    out = ["# Needs validation", "",
           "Every item below is a CANDIDATE. None is confirmed. Each needs a human or a trusted-runner reproduction before it is treated as a vulnerability.", ""]
    if not rows:
        out.append("No candidates need validation in this report (there may be none, or none were submitted).")
    for f in sorted(rows, key=lambda x: (x["file"], x["line"], x["rule_id"])):
        ev = f.get("evidence") or {}
        out += [f"## {f['file']}:{f['line']} {f['rule_id']} ({f['cwe']}, {f['severity']})", "", f["message"], "",
                f"- verdict: {f['verdict']}", f"- evidence status: {ev.get('evidence_status', 'none')}",
                f"- reproduction evidence: {ev.get('reproduction_evidence', 'MISSING')}",
                f"- validation limitations: {ev.get('validation_limitations', 'MISSING')}"]
        if ev.get("validation_note"):
            out.append(f"- note: {ev['validation_note']}")
        out.append("")
    return "\n".join(out) + "\n"


def status_header(inputs: List[Tuple[str, str]]) -> str:
    lines = ["## Inputs and what is missing", "", "| Input | State |", "|---|---|"] + [f"| {a} | {b} |" for a, b in inputs] + [""]
    lines.append("Missing inputs are listed as missing. Nothing below was inferred for them.")
    return "\n".join(lines) + "\n\n"


def _provenance_md(prov: Optional[Dict], notes: List[str]) -> str:
    """The measured repository provenance section (NAT-R2-01). Facts or explicit unknowns; claims are never overwritten."""
    if not prov:
        return ""
    sha = prov.get("git_head") or ""
    ref = (sha + (" (dirty)" if prov.get("git_dirty") else "")) if sha else "unknown (not a git repository)"
    lines = ["## Repository provenance (measured at report time, not claimed)", "",
             f"- real path: `{prov.get('real_path', '')}`",
             f"- git HEAD: `{ref}`",
             f"- source tree hash (recon scope): `{prov.get('source_hash') or 'n/a'}`"]
    lines += [f"- {n}" for n in notes]
    lines.append("")
    return "\n".join(lines) + "\n\n"


def _path_attribution(repo: str, parts: List[str]) -> Tuple[bool, bool]:
    """(exists, through_symlink) for a repo-relative path, component by component, never following a symlink
    silently: the first symlink component decides attribution (CD-4)."""
    cur = repo
    for comp in parts:
        cur = os.path.join(cur, comp)
        if os.path.islink(cur):
            return os.path.exists(cur), True
        if not os.path.lexists(cur):
            return False, False
    return True, False


def _post_process(mdoc: Dict, repo: str, audit_run: Optional[Dict], scan_doc: Optional[Dict],
                  provenance: Optional[Dict], reviews: Optional[List[Dict]]) -> List[str]:
    """NAT-R2-01/02/03 post-merge processing on the plain document. Returns report notes. Fails closed on an unknown
    review id; scanner findings keep their stored raw record verbatim in `scanner_raw`; nothing is ever dropped."""
    notes: List[str] = []
    prov = provenance or {}
    run = mdoc.setdefault("run", {})
    if prov:
        run["report_provenance"] = {"real_path": prov.get("real_path", ""), "git_head": prov.get("git_head", ""),
                                    "git_dirty": prov.get("git_dirty"), "source_hash": prov.get("source_hash", "")}
        claimed = str((audit_run or {}).get("source_ref") or "").strip()
        real = prov.get("git_head") or ""
        if claimed and real and claimed != real:
            notes.append(f"MISMATCH: the candidates claim source_ref `{claimed}` but the real HEAD is `{real}`; "
                         "the claim is kept as submitted, not overwritten")
        elif not claimed and real:
            notes.append("the candidates did not claim a source_ref; the real repository state above was measured, not taken from the submission")
    for f in mdoc.get("findings", []):
        if not isinstance(f.get("evidence"), dict):
            f["evidence"] = {}                     # schema-valid `evidence: null` must not crash post-processing (re-review)
    missing = unattributed = 0
    for f in mdoc.get("findings", []):
        fp = f.get("file", "")
        if not fp:
            continue
        parts = fp.replace("\\", "/").split("/")
        if fp.startswith("/") or ".." in parts:
            # containment (TR-1): a path escaping the repo is never resolved; kept, flagged, counted
            f.setdefault("evidence", {})["path_not_attributed"] = True
            unattributed += 1
            continue
        exists, through_link = _path_attribution(repo, parts)
        if through_link:
            # CD-4: a path that resolves through a symlink is not attributed to the repo tree
            f.setdefault("evidence", {})["path_not_attributed"] = True
            unattributed += 1
        elif not exists:
            f.setdefault("evidence", {})["file_missing"] = True
            missing += 1
    if missing:
        notes.append(f"{missing} finding(s) reference a canonical path that does not exist in the repo; flagged file_missing and kept, not dropped")
    if unattributed:
        notes.append(f"{unattributed} finding(s) reference a path that escapes the repo or resolves through a symlink; "
                     "flagged path_not_attributed and kept, never resolved outside the repo")
    if reviews:
        raw_by_id = {f.get("id"): f for f in (scan_doc or {}).get("findings", []) if isinstance(f, dict)}
        by_id = {f.get("id"): f for f in mdoc.get("findings", [])}
        unknown = [r["id"] for r in reviews if r["id"] not in by_id]
        if unknown:
            raise AuditIOError("review(s) reference unknown finding id(s): " + ", ".join(unknown) + "; nothing was applied", 2)
        for r in reviews:
            f = by_id[r["id"]]
            if f.get("tool") != "sdi-drift-audit" and "scanner_raw" not in f:
                raw = raw_by_id.get(f["id"])
                f["scanner_raw"] = raw if raw is not None else {k: v for k, v in f.items() if k != "scanner_raw"}
            ev = f.setdefault("evidence", {})
            ev["review"] = {"evidence": r["evidence"], "verifier": r.get("verifier", {}), "message": r.get("message", "")}
            if r.get("severity"):
                sev = str(r["severity"]).upper()
                if sev != f["severity"]:
                    ev["severity_original"] = f["severity"]
                    ev["severity_reviewed"] = sev
                    ev["severity_reason"] = r["severity_reason"]
                    f["severity"] = sev
            ver = r.get("verifier") or {}
            if ver.get("verdict") == "rejected" and dep_rejection_blocked(f, str(ver.get("reject_reason") or "")):
                # maturity round (bench4 go-a2): a reading review rejected a real advisory. A dependency advisory is rejected only with an
                # applicability reason (version not affected, package not used/installed, dev-only, wrong package); otherwise it stays open.
                f["verdict"] = "needs_validation"
                ev["review_rejection_not_applied"] = ("a dependency advisory needs an applicability reason (version not affected, package not used, "
                                                      "dev-only, wrong package); reachability being unknown is not one")
            elif ver.get("verdict") == "rejected":
                f["verdict"] = "rejected"
                f["triage_reason"] = ver["reject_reason"]
            elif ver.get("verdict") == "needs_validation" and f.get("verdict") != "rejected":
                f["verdict"] = "needs_validation"
        notes.append(f"{len(reviews)} review(s) applied by finding id; a review can never set 'confirmed'")
    return notes


_DEP_REJECT_OK = re.compile(r"\b(?:not affected|unaffected|already (?:fixed|patched)|outside the affected range|"
                            r"not in the affected range|not used|unused|not installed|not imported|dev[- ]only|devdependenc|wrong package|"
                            r"different package|false match|not in the dependency tree)", re.I)
_DEP_REJECT_NO = re.compile(r"\b(?:unpatched|not (?:yet )?(?:patched|fixed)|no (?:fixed|patched) version|reachability (?:is )?unknown|unknown reachability|"
                            r"(?<!not )(?<!un)affected\b(?! range)|(?<!not )vulnerable|not dev[- ]only)", re.I)


def dep_rejection_blocked(f: Dict, reason: str) -> bool:
    """A dependency finding (by category or by CWE) may be rejected only with an applicability reason, never with an unpatched/unknown one."""
    from .triage import DEP_CWES
    if f.get("category") != "dependencies" and f.get("cwe") not in DEP_CWES:
        return False
    return not _DEP_REJECT_OK.search(reason) or bool(_DEP_REJECT_NO.search(reason))


_TREE_HASH = re.compile(r"[0-9a-f]{16}(\+truncated|\+unreadable)*")
_FULL_SHA = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")


def scan_binding(scan_doc: Dict, repo: str, provenance: Optional[Dict]) -> Tuple[bool, str]:
    """(merge?, input state) for a scanner findings.json against the audited tree (D4). `scan` records the tree it scanned
    (run.input_hash over run.scan_root, and run.source_ref). A recorded binding that differs from the current tree is refused, never merged;
    a document without a binding `scan` would have written is merged and flagged UNBOUND."""
    from . import findings as F
    run = scan_doc.get("run") if isinstance(scan_doc.get("run"), dict) else {}
    want, ref = str(run.get("input_hash") or ""), str(run.get("source_ref") or "")
    if _TREE_HASH.fullmatch(want):
        root = str(run.get("scan_root") or ".")
        parts = root.replace("\\", "/").split("/")
        target = os.path.join(repo, *parts)
        have = F.tree_hash(target) if not (os.path.isabs(root) or ".." in parts) and os.path.isdir(target) else "n/a"
        if have != want:
            return False, (f"STALE, NOT MERGED: it was produced for another tree (input_hash `{want}`, source_ref `{ref or 'unknown'}`, scan root "
                           f"`{root}`); the audited tree hashes to `{have}`. Re-run `alharazin-security scan` on this tree; scanner coverage is unknown, not clean")
        return True, f"present, merged (bound to this tree: input_hash `{want}`)"
    sha = ref.split(" ")[0]
    real = (provenance or {}).get("git_head") or ""
    if _FULL_SHA.fullmatch(sha) and real and sha != real:
        return False, (f"STALE, NOT MERGED: it was produced at source_ref `{ref}` but the audited HEAD is `{real}`. Re-run `alharazin-security scan` "
                       "on this tree; scanner coverage is unknown, not clean")
    return True, ("present, merged WITHOUT a tree binding (UNBOUND: the document has no input_hash in the form `scan` writes, so it cannot be "
                  "shown to describe this tree)")


MAX_SCAN_BYTES = 32 * 1024 * 1024


def _is_bound_scan(doc: Optional[Dict], repo: str, provenance: Optional[Dict]) -> bool:
    """A `scan` document (not an earlier audit-report output) that records this tree's input_hash. Used for the extra places only (D16)."""
    if not isinstance(doc, dict) or not isinstance(doc.get("run"), dict) or not _TREE_HASH.fullmatch(str(doc["run"].get("input_hash") or "")):
        return False
    if any(isinstance(t, dict) and t.get("tool") == "sdi-drift-audit" for t in doc.get("tools") or []):
        return False
    return scan_binding(doc, repo, provenance)[0]


def _select_scan(scan: Optional[str], rfd: Optional[int], dfd: int, out_dir: str, repo: str, provenance: Optional[Dict]) -> Tuple[Optional[Dict], str]:
    """(scanner document to merge or None, input state). D16: an explicit --scan must be bound to this tree (stale is refused, nothing written);
    without it, the run-input folder is read first (as before), then the out-dir's parent and the out-dir itself for a scan bound to this tree."""
    from .reportmodel import read_data_file
    if scan:
        data = read_data_file(scan, MAX_SCAN_BYTES)
        if data is None:
            raise AuditIOError(f"--scan {scan}: not a readable regular file (symlinks are refused; at most {MAX_SCAN_BYTES} bytes); nothing was written", 2)
        try:
            doc = json.loads(data.decode("utf-8"))
        except ValueError as e:
            raise AuditIOError(f"--scan {scan}: not valid JSON ({e}); nothing was written", 2)
        if not isinstance(doc, dict):
            raise AuditIOError(f"--scan {scan}: not a findings document; nothing was written", 2)
        bound, state = scan_binding(doc, repo, provenance)
        if not bound:
            raise AuditIOError(f"--scan {scan}: {state}; nothing was written", 2)
        return doc, f"{state}; from --scan"
    doc = _load_json(rfd, "findings.json")
    first = None
    if doc is not None:
        bound, first = scan_binding(doc, repo, provenance)
        if bound:
            return doc, first
    seen = {(os.fstat(rfd).st_dev, os.fstat(rfd).st_ino)} if rfd is not None else set()
    try:
        pfd = os.open("..", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dfd)
    except OSError:
        pfd = None
    try:
        for where, fd in ((os.path.dirname(out_dir.rstrip("/")) or ".", pfd), (out_dir, dfd)):
            if fd is None or (os.fstat(fd).st_dev, os.fstat(fd).st_ino) in seen:
                continue
            seen.add((os.fstat(fd).st_dev, os.fstat(fd).st_ino))
            try:
                cand = _load_json(fd, "findings.json", MAX_SCAN_BYTES)
            except AuditIOError:
                continue
            if _is_bound_scan(cand, repo, provenance):
                return cand, scan_binding(cand, repo, provenance)[1] + f"; found in `{where}/findings.json`"
    finally:
        if pfd is not None:
            os.close(pfd)
    if first is not None:
        return None, first
    return None, "NOT PRESENT: no scanner output merged; scanner coverage is unknown, not clean"


def report(repo: str, out_dir: str = DEFAULT_AUDIT_DIR, evidence: Optional[Dict] = None, stdout_only: bool = False,
           provenance: Optional[Dict] = None, scan: Optional[str] = None) -> Dict:
    """Build every applicable artifact from fixed inputs. Writes only fixed names under out_dir (derived artifacts may be replaced;
    candidates.json, reviews.json and audit-notes.md are inputs and are never modified here). stdout_only writes nothing.
    `provenance` is measured by the caller (alharazin_security.provenance.collect): this module stays subprocess-free."""
    from . import audit as A, auditemit, coverage as CV, evidence as E, findings as F, scan as S
    evidence = evidence or {}
    inputs: List[Tuple[str, str]] = []
    dfd = open_dest_dir(repo, out_dir, create=False)
    try:
        rfd = open_dest_dir(repo, OUT_ROOT, create=False)
        run_inputs = OUT_ROOT + "/"
    except AuditIOError:
        rfd, run_inputs = None, ""
    if rfd is None and is_external(repo, out_dir):
        # external mode: `recon --out <dir>` and `scan --out <dir>` write next to <dir>/audit
        try:
            rfd = os.open(os.path.dirname(os.path.abspath(out_dir).rstrip(os.sep)), os.O_RDONLY | os.O_DIRECTORY)
            run_inputs = os.path.dirname(os.path.abspath(out_dir).rstrip(os.sep)) + "/"
        except OSError:
            rfd = None
    try:
        subm = _load_json(dfd, "candidates.json")
        if subm is None:
            raise AuditIOError(f"{out_dir}/candidates.json is missing: submit candidates first with `alharazin-security audit-submit --kind candidates`. "
                               "No report was produced (nothing fabricated).", 2)
        subm = validate_candidates(subm)  # re-validate: the file may have been edited after submit
        claimed = str((subm.get("audit") or {}).get("source_ref") or "").strip()
        real = (provenance or {}).get("git_head") or ""
        inputs.append(("candidates.json", f"present, {len(subm['candidates'])} candidate(s)" + (
            f"; MISMATCH: submitted for source_ref `{claimed}`, the audited HEAD is `{real}` (possibly candidates of another tree; kept as submitted)"
            if claimed and real and claimed != real else "")))
        notes = read_regular(dfd, "audit-notes.md", MAX_NOTES_BYTES)
        inputs.append(("audit-notes.md", "present" if notes is not None else "MISSING (not fabricated; submit with --kind notes)"))
        rev_doc = _load_json(dfd, "reviews.json")
        if rev_doc is not None:
            rev_doc = validate_reviews(rev_doc)  # re-validate: the file may have been edited after submit
            rev_state = f"present, {len(rev_doc['reviews'])} review(s), " + _check_bound(rev_doc, subm, "reviews.json")
        else:
            rev_state = "not present: not reviewed by a critic pass (submit with --kind review)"   # G10
        inputs.append(("reviews.json", rev_state))
        cov_doc = _load_json(dfd, "coverage.json")
        if cov_doc is not None:
            cov_doc = validate_coverage(cov_doc)   # re-validate: the file may have been edited after submit
            cov_bind = _check_bound(cov_doc, subm, "coverage.json")
        arch = _load_json(rfd, "architecture.json")
        inputs.append(("run inputs read from", run_inputs or "nowhere (no sdi-drift-out/ and no external run directory)"))
        inputs.append(("architecture.json (from `alharazin-security recon`)", "present" if arch is not None else "MISSING: run `alharazin-security recon`; no coverage ledger can be derived"))
        scan_doc, scan_state = _select_scan(scan, rfd, dfd, out_dir, repo, provenance)   # D4: output of another tree is never merged
        inputs.append(("scanner findings.json (from `alharazin-security scan`)", scan_state))
        inputs.append(("trusted evidence store", "configured" if evidence.get("store") and evidence.get("run_id") else "not configured: nothing can be 'confirmed'"))

        audit_doc, downgraded, _failed = auditemit.build_document(subm, evidence)
        errs = F.validate(audit_doc)
        if errs:
            raise AuditIOError("produced an invalid findings document: " + "; ".join(errs[:3]), 3)
        key = E.load_key(evidence.get("key_file"))
        ev_arg = {"store": evidence.get("store"), "repo": repo, "run_id": evidence.get("run_id"), "strict": bool(evidence.get("strict")), "key": key}
        docs = [audit_doc] + ([scan_doc] if scan_doc is not None else [])
        if len(docs) == 1:
            # audit-only: add the same metrics and explicit coverage gaps merge_docs would add (no scanner ran: say so)
            audit_doc["metrics"] = F.compute_metrics([F.NFinding(**f) for f in audit_doc["findings"]], [t["tool"] for t in audit_doc["tools"]])
            audit_doc["coverage_gaps"] = [{"kind": "category_not_covered", "category": c, "reason": f"no {c} scanner output was merged into this report"}
                                          for c in F.SCAN_CATEGORIES]
            merged = F.enforce_evidence(audit_doc, ev_arg["store"], repo, ev_arg["run_id"], ev_arg["strict"], key, False, False)[0]
        else:
            merged = F.merge_docs(docs, ev_arg)
        # NAT-R2-01/02/03: provenance, file_missing flags and reviews mutate the merged document; afterwards the
        # metrics are recomputed and the document is re-verified and re-minted, so the VerifiedDoc guarantees hold.
        mdoc = merged.to_dict()
        prov_notes = _post_process(mdoc, repo, subm.get("audit"), scan_doc, provenance, rev_doc["reviews"] if rev_doc else None)
        from . import triage as TR
        prov_notes += TR.triage(mdoc, repo, scan_doc)          # hardening P1: context triage; settled scanner signals move to raw_signals (kept, never deleted)
        prov_notes += _mark_redundant_hardening(mdoc, repo, arch)   # next-gen: a hardening note whose control already exists is marked, never removed
        prov_notes += _attach_variant_leads(mdoc, repo)             # next-gen: other calls to the same sink, as review leads (never findings)
        # G10: the critic pass (skill step 7a) is a review submission; when it is missing or leaves findings unreviewed, say so in the data
        reviewed = {r["id"] for r in (rev_doc or {}).get("reviews", [])}
        unrev = [f["id"] for f in mdoc["findings"] if f.get("id") not in reviewed]
        critic = {"review_submitted": rev_doc is not None, "findings": len(mdoc["findings"]), "findings_not_reviewed": len(unrev)}
        if rev_doc is None or unrev:
            critic["statement"] = ("not reviewed by a critic pass: no review submission (reviews.json) exists for this run" if rev_doc is None else
                                   f"not reviewed by a critic pass: {len(unrev)} of {len(mdoc['findings'])} finding(s) have no review in reviews.json")
            mdoc.setdefault("coverage_gaps", []).append({"kind": "limitation", "reason": critic["statement"]})
        if provenance and provenance.get("source_hash"):
            # TR-2: the tree was hashed when the run started; hash it again now. A difference means the report
            # may mix two states of the tree - flagged UNSTABLE, never silently attributed.
            from . import provenance as _PR
            again = _PR.source_hash(repo)
            if again != provenance.get("source_hash"):
                prov_notes.append("the source tree changed while this report was being built (UNSTABLE): the hash measured "
                                  "before the build differs from the hash measured after; the report may mix states - re-run on a quiet tree")
        fields = set(F.NFinding.__dataclass_fields__)
        mdoc["metrics"] = F.compute_metrics([F.NFinding(**{k: v for k, v in f.items() if k in fields}) for f in mdoc["findings"]],
                                            [t["tool"] for t in mdoc["tools"]])
        errs = F.validate(mdoc)
        if errs:
            raise AuditIOError("post-processing produced an invalid findings document: " + "; ".join(errs[:3]), 3)
        merged = F.enforce_evidence(mdoc, ev_arg["store"], repo, ev_arg["run_id"], ev_arg["strict"], key, False, False)[0]
        files: Dict[str, bytes] = {}
        if arch is not None:
            led = CV.seed_ledger(arch)
            CV.integrate_analysis(led, arch)
            if cov_doc is not None:          # E1: reviewed units with evidence; the critic turns any source file nobody reviewed into a planned unit
                CV.apply_reviewed(led, cov_doc["units"])
                led = CV.follow_up(led, arch)["ledger"]
                unmatched = CV.apply_reviewed(led, cov_doc["units"])
                if unmatched:
                    raise AuditIOError("coverage.json names no ledger unit for: " + ", ".join(unmatched[:10]) + "; nothing was applied", 2)
                errs = A.validate_ledger(led, repo)
                if errs:
                    raise AuditIOError("coverage.json makes the ledger invalid: " + "; ".join(errs[:5]) + "; nothing was applied", 2)
                CV.stamp_hashes(led, repo, arch)                 # `revalidate` reopens a unit whose files, callers or config change
            led["critic_review"] = critic
            summ = A.ledger_summary(led)
            done = summ["counts"]["covered"] + summ["counts"]["candidate"]
            inputs.append(("coverage.json", f"present, {len(cov_doc['units'])} record(s), {cov_bind}" if cov_doc is not None else
                           "not present: no unit is recorded as reviewed (submit with --kind coverage)"))
            inputs.append(("coverage ledger", f"{done} of {len(led['units'])} unit(s) covered with evidence; run status {summ['run_status']}"
                           + ("" if summ["run_status"] == "complete" else " (partial)")))
            files["coverage-ledger.json"] = _canon(led)
            files["architecture.json"] = _canon(arch)
        elif cov_doc is not None:
            inputs.append(("coverage.json", "present but NOT applied: no architecture.json, so there is no ledger"))
        with tempfile.TemporaryDirectory() as td:
            paths = S.write_outputs(merged, td)
            body = _io.oread(paths["report"], encoding="utf-8")
            files["findings.json"] = _io.oread(paths["findings"], "rb")
            files["asvs-coverage.json"] = _io.oread(paths["asvs"], "rb")
        files["REPORT.md"] = (status_header(inputs) + _provenance_md(provenance, prov_notes) + body).encode("utf-8")
        files["NEEDS-VALIDATION.md"] = needs_validation_md(json.loads(files["findings.json"])).encode("utf-8")
        summary = {"inputs": inputs, "downgraded_to_needs_validation": downgraded, "notes": prov_notes,
                   "findings": len(json.loads(files["findings.json"])["findings"]), "written": [], "stdout_only": stdout_only}
        if stdout_only:
            summary["report_text"] = files["REPORT.md"].decode("utf-8")
            return summary
        for name in sorted(files):
            write_atomic(dfd, name, files[name], overwrite=True)  # derived artifacts only
            summary["written"].append(f"{out_dir}/{name}")
        return summary
    finally:
        os.close(dfd)
        if rfd is not None:
            os.close(rfd)
