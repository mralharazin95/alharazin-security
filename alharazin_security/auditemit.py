"""Package copy of the emit logic of skills/alharazin-security-audit/scripts/emit_findings.py, so `alharazin-security audit-report` works from a pip install
(the skill script is not part of the package). The verdict rules are identical and a parity test (tests/test_audit_native_io.py) runs both on
the same input and requires the same findings. Do not weaken one without the other.

`confirmed` needs a TRUSTED evidence record verified by alharazin_security.evidence; candidate self-reported fields are never believed."""
import datetime
import hashlib
import json
import re
import sys

from . import __version__

SCHEMA = "sdi-findings/1"
TOOL = "sdi-drift-audit"
VERSION = __version__

_HASHED_NAME = re.compile(r"([._-])[0-9a-fA-F]{8,}(?=(\.[A-Za-z0-9]+)+$)")


def normalize_path(p):
    p = (p or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    d, _, base = p.rpartition("/")
    base = _HASHED_NAME.sub(r"\1[hash]", base)
    return (d + "/" + base) if d else base


def make_id(rule_id, file, key):
    return hashlib.sha256(f"{TOOL}|{rule_id}|{normalize_path(file)}|{key}".encode()).hexdigest()[:16]


def try_tag(cwe):
    """OWASP/CWE tags via the installed package; empty tags when standalone."""
    try:
        from alharazin_security.standards import tag
        return tag(cwe)
    except Exception as e:
        print(f"emit_findings: warning: standards data unavailable ({type(e).__name__}), CWE tags empty", file=sys.stderr)
        return {"owasp_top10_2021": [], "owasp_top10_2025": [], "cwe_top25_2025": False}


def try_validate(doc):
    try:
        from alharazin_security.findings import validate
        return validate(doc)
    except Exception:
        return []  # standalone: the CLI's `validate` command is the final check




class EmitError(ValueError):
    pass


def _fail(msg):
    raise EmitError(msg)


def check_evidence(c, fingerprint, opts, consumed):
    """Return (ok, reasons). Only the trusted verifier can say ok; candidate fields are ignored."""
    if not opts.get("evidence_dir") or not opts.get("run_id"):
        return False, ["no trusted evidence store / run id configured (--evidence-dir, --run-id); self-reported metadata is never accepted"]
    try:
        from alharazin_security import evidence as ev_mod
    except Exception as e:
        return False, [f"evidence verifier unavailable ({type(e).__name__}); failing closed"]
    try:
        key = ev_mod.load_key(opts.get("key_file"))
    except PermissionError as e:
        return False, [f"evidence key refused: {e}"]
    eid = (c.get("evidence") or {}).get("evidence_id", "")
    v = ev_mod.verify_evidence(eid, opts["evidence_dir"], opts.get("repo") or ".", opts["run_id"], fingerprint,
                               strict=opts["strict"], key=key, consumed=consumed)
    reasons = list(v.reasons)
    ver = c.get("verifier") or {}
    if opts["strict"]:
        a, b = str(c.get("discovered_by", "")).strip(), str(ver.get("reviewer_id", "")).strip()
        if not a or not b:
            reasons.append("strict policy needs discovered_by and verifier.reviewer_id to show independent validation")
        elif a == b:
            reasons.append("the reviewer who discovered the candidate cannot be its validator")
    return (not reasons), reasons



def build_document(raw, evidence=None):
    """raw: validated submission. evidence: {store, run_id, repo, key_file, strict}. Returns (findings_doc, downgraded, failed_claims)."""
    ev_in = evidence or {}
    opts = {"strict": bool(ev_in.get("strict")), "evidence_dir": ev_in.get("store"), "run_id": ev_in.get("run_id"),
            "repo": ev_in.get("repo"), "key_file": ev_in.get("key_file")}
    audit = raw.get("audit") or {}
    cands = raw.get("candidates")
    if not isinstance(cands, list):
        _fail("input needs a 'candidates' list")
    env = str(audit.get("validation_environment", "none")).lower()
    findings, downgraded, failed_claims = [], 0, 0
    consumed = set()
    for i, c in enumerate(cands):
        w = f"candidates[{i}]"
        for k in ("file", "line", "cwe", "severity", "title", "rule_id"):
            if not c.get(k) and c.get(k) != 0:
                _fail(f"{w}: missing '{k}'")
        ev = dict(c.get("evidence") or {})
        verdict = (c.get("verifier") or {}).get("verdict", "needs_validation")
        kind = c.get("kind", "vulnerability")
        if kind not in ("vulnerability", "hardening"):
            _fail(f"{w}: kind must be 'vulnerability' or 'hardening'")
        if kind == "hardening" and verdict == "confirmed":
            _fail(f"{w}: a hardening recommendation cannot be confirmed as a vulnerability")
        ev["kind"] = kind                                # kept in evidence: merge and SARIF carry evidence unchanged
        reason = (c.get("verifier") or {}).get("reject_reason", "")
        if verdict == "rejected":
            if not str(reason).strip():
                _fail(f"{w}: rejected candidate needs verifier.reject_reason")
            from .auditio import dep_rejection_blocked
            if dep_rejection_blocked({"category": "manual", "cwe": str(c.get("cwe"))}, str(reason)):
                verdict = "needs_validation"             # the dependency guard applies to submitted candidates as well as to reviews
                ev["review_rejection_not_applied"] = "a dependency advisory needs an applicability reason; reachability being unknown is not one"
        elif verdict == "confirmed":
            fp = make_id(str(c["rule_id"]), str(c["file"]), f"{c['line']}:{c['title'][:40]}")
            legacy_claim = {k: ev.get(k) for k in ("reproducing_test", "reproduced_in") if ev.get(k)}
            ok, reasons = check_evidence(c, fp, opts, consumed)
            if ok:
                ev["evidence_status"] = "verified"
            else:
                if legacy_claim:
                    ev["legacy_unverified_claim"] = legacy_claim  # kept for the record, never trusted
                ev["evidence_status"] = "legacy_unverified" if legacy_claim else "unverified"
                ev["validation_note"] = "downgraded from confirmed: " + "; ".join(reasons)
                verdict, downgraded, failed_claims = "needs_validation", downgraded + 1, failed_claims + 1
        else:
            verdict = "needs_validation"
        tags = try_tag(str(c["cwe"]))
        # NAT-R2-06: the submitted severity is the agent estimate (severity_original). A reviewed severity is stored
        # separately with its mandatory reason; the effective severity is the reviewed one when present.
        sev_original = str(c["severity"]).upper()
        sev_effective = sev_original
        if c.get("severity_reviewed"):
            sev_effective = str(c["severity_reviewed"]).upper()
            ev["severity_original"] = sev_original
            ev["severity_reviewed"] = sev_effective
            ev["severity_reason"] = str(c.get("severity_reason", ""))
        else:
            ev.setdefault("severity_original", sev_original)
        f = {
            "id": make_id(str(c["rule_id"]), str(c["file"]), f"{c['line']}:{c['title'][:40]}"),
            "tool": TOOL,
            "category": "manual",
            "rule_id": str(c["rule_id"]),
            "cwe": str(c["cwe"]),
            "severity": sev_effective,
            "file": normalize_path(str(c["file"])),
            "line": int(c["line"]),
            "message": str(c["title"]) + (". " + str(c.get("message", "")).strip() if c.get("message") else ""),
            "verdict": verdict,
            "corroborated_by": [],
            "owasp_top10_2021": c.get("owasp_top10_2021") or tags["owasp_top10_2021"],
            "owasp_top10_2025": c.get("owasp_top10_2025") or tags.get("owasp_top10_2025", []),
            "cwe_top25_2025": bool(tags["cwe_top25_2025"]),
            "evidence": ev,
            "triage_reason": str(reason) if verdict == "rejected" else "",
        }
        findings.append(f)
    doc = {
        "schema": SCHEMA,
        "run": {
            "sdi_drift": "manual-audit",
            "target": str(audit.get("target", "")),
            "source_ref": str(audit.get("source_ref", "")),
            "started_at": str(audit.get("started_at") or datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")),
            "phases": ["recon", "coverage-led hunting", "adversarial validation"],
        },
        "tools": [{
            "tool": TOOL, "category": "manual", "status": "ok", "version": VERSION,
            "command": "manual audit per skills/alharazin-security-audit/SKILL.md",
            "ruleset_hash": "", "config_hash": "", "rules_total": 0,
            "finding_count": sum(1 for f in findings if f["verdict"] != "rejected"),
            "duration_s": 0.0,
            "note": f"validation environment: {env}. Manual review of authorization, business logic and design; not a scanner run.",
            "cwe_coverage": [int(x) for x in audit.get("hunted_cwes", []) if str(x).isdigit()],
        }],
        "findings": findings,
        "coverage_gaps": [],
        "metrics": {},
    }
    return doc, downgraded, failed_claims
