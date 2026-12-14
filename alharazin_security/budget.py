"""Stage-based estimator and authorized budget for the unit orchestrator (verification cycle; replaces unitreview.estimate's unit count).

Why: the first estimator counted about one invocation per unit (36) and the genuine run used 74 (reviewers AND critics, passes, pass
critics). Invocations are counted per STAGE: reviewers, critics, each advanced pass, critics of pass units, the ranked second pass,
retries; every stage is reported as min / expected / max and is either included or explicitly excluded for the profile, never silently 0.

Numbers that cannot be known before the first stage (how many chain/variant/cross-unit units, how many retries) come from calibration
ratios measured on run1 (n=1; acceptance/orchestrator/run1) and are labelled as such. Deterministic passes (entry-inconsistency,
lifecycle, parser-misuse) are counted exactly by running their planners, which cost no model call.

Budget: `authorize(state, n)` records an authorized invocation cap. execute() and dispatch() never start an invocation beyond it; going
further needs a new, explicit authorization. Estimated, measured and subscription quota are reported separately: host-dispatched
invocations (Claude Code subagents, a host's own reviewers) consume the host's subscription quota, which this tool cannot meter.
"""
import math
from typing import Dict, Optional

# Release gate G7: measured error up to +75% and no independent validation. Every estimate carries this label (JSON and text); a budget is
# authorized only as an explicit invocation cap the user chooses (authorize), never from an estimate. The estimation math is unchanged.
EXPERIMENTAL_LABEL = "experimental, unverified (measured error up to +75%); not for budget authorization"
CALIBRATION = {   # measured on run1 (standard profile, 16 first-pass units), n=1: a starting point, not a validated constant
    "source": "run1 (2026-12-13) for most constants; chain and cross-unit constants revised after the acceptance and lang-target runs (round 3)",
    "chain_units_per_enabler_unit": 1.7,   # run1 12 chains / 7 enabler-class units; acceptance 12 (cap) / 8; lang-target 0 / 0 (round 3)
    "calibration_set": "run1 (target/, standard), acceptance (fixture-base, comprehensive), lang-target (standard); validation needs other configurations",
    "variant_units_per_unit": 0.19,     # 3 weakness groups with other call sites / 16 units
    "cross_units_per_unit": 0.1,        # one unit per file cluster (acceptance fixture: 31 units -> 3 clusters); assumption, to be measured
    "retry_rate": 0.05,                 # run1 had 0 failures in 74; 5% expected, 25% allowed at most
    "retry_max_rate": 0.25,
    "invocation_s": {"min": 15.0, "expected": 32.0, "max": 120.0},   # run1 Codex: 15.9 s .. 53.1 s, mean 31.2 s
    "tokens_out": {"min": 800, "expected": 2500, "max": 6000},
}
ENABLER_CLASSES = ("authentication-authorization", "boundary-review")
IMPACT_CLASSES = ("sql-injection", "command-injection", "code-injection", "template-injection", "path-traversal", "ssrf",
                  "unsafe-deserialization", "boundary-review", "general-review")
STAGES = ("reviewers", "critics", "entry-inconsistency", "lifecycle", "parser-misuse", "chain", "variant", "cross-unit", "pass-critics",
          "second-pass", "second-pass-critics", "retries", "finding-validation")


def _passes(state: Dict):
    from . import unitreview as U
    return U.PROFILES[state["profile"]]["passes"]


def estimate(state: Dict, parallel: int = 4, second_limit: Optional[int] = None, usd_per_mtok_in: Optional[float] = None,
             usd_per_mtok_out: Optional[float] = None, cal: Optional[Dict] = None) -> Dict:
    from . import audit as A
    from . import passes as P
    from . import unitreview as U
    cal = cal or CALIBRATION
    pk = [u for u in state["units"] if u["id"] in state["packets"] and u.get("pass") == "unit" and u["state"] != "context_incomplete"]
    n = len(pk)
    crit_all = U.PROFILES[state["profile"]]["critic"] == "all"
    passes = _passes(state)
    arch = A.recon(state["repo"])
    # the same builders and the same selection rule as build_passes (codex-ver1 M-03): the estimate counts what would really be added
    det = {"entry-inconsistency": len(U.admit(state, P.entry_inconsistency(arch))[0]) if "entry-inconsistency" in passes else None,
           "lifecycle": len(U.admit(state, P.lifecycle(state["repo"], arch))[0]) if "lifecycle" in passes else None,
           "parser-misuse": len(U.admit(state, P.parser_misuse(state["repo"], arch))[0]) if "parser-misuse" in passes else None}
    st: Dict[str, Dict] = {}

    def put(name, lo, ex, hi, basis):
        st[name] = {"min": int(lo), "expected": int(round(ex)), "max": int(hi), "basis": basis}

    put("reviewers", n, n, n, "one per selected first-pass unit (exact)")
    if crit_all:
        put("critics", n, n, n, "profile criticises every reviewed unit (exact)")
    else:
        put("critics", 0, math.ceil(0.6 * n), n, "profile criticises units with candidates only (expected share 0.6 from run1: 11/16)")
    for name in ("entry-inconsistency", "lifecycle", "parser-misuse"):
        if det[name] is None:
            st[name] = {"min": 0, "expected": 0, "max": 0, "basis": "excluded by the profile"}
        else:
            put(name, det[name], det[name], det[name], "deterministic planner run now (exact, no model call)")
    # chains pair an ENABLER weakness (authorization/authentication/business-logic CWEs) with an IMPACT one; they come from units whose
    # attack class can produce enablers. A per-unit rate ignored that (lang-target: 6 general-review units, expected 4, measured 0).
    ne = sum(1 for u in pk if str(u.get("attack_class", "")) in ENABLER_CLASSES or str(u.get("attack_class", "")).startswith(("bl-", "inv:")))
    ni = sum(1 for u in pk if str(u.get("attack_class", "")) in IMPACT_CLASSES)
    for name, key, cap in (("chain", "chain_units_per_enabler_unit", P.CHAIN_CAP), ("variant", "variant_units_per_unit", P.CAP),
                           ("cross-unit", "cross_units_per_unit", P.CAP)):
        if name not in passes:
            st[name] = {"min": 0, "expected": 0, "max": 0, "basis": "excluded by the profile"}
        elif name == "chain":
            put(name, 0, min(cap, cal[key] * ne) if ni else 0, cap,
                f"depends on candidates: {cal[key]} per enabler-class unit ({ne}) when impact-class units exist ({ni}); calibration set "
                f"{cal['calibration_set']}; cap {cap}")
        else:
            put(name, 0, min(cap, cal[key] * n), cap, f"depends on first-pass candidates: {cal[key]} per unit (calibration set "
                f"{cal['calibration_set']}), cap {cap}")
    pass_names = ("entry-inconsistency", "lifecycle", "parser-misuse", "chain", "variant", "cross-unit")
    pu = {k: sum(st[x][k] for x in pass_names) for k in ("min", "expected", "max")}
    if crit_all:
        put("pass-critics", pu["min"], pu["expected"], pu["max"], "one critic per pass unit (profile criticises all)")
    else:
        put("pass-critics", 0, pu["expected"] * 0.6, pu["max"], "critics for pass units with candidates only")
    sl = second_limit if second_limit is not None else max(1, n // 4)
    if "second-pass" in passes:
        put("second-pass", 0, math.ceil(sl / 2), sl, f"ranked second pass, at most {sl} unit(s); expected half the limit")
        put("second-pass-critics", 0, math.ceil(sl / 2), sl, "one critic per second-pass unit")
    else:
        st["second-pass"] = {"min": 0, "expected": 0, "max": 0, "basis": "excluded by the profile (run `orchestrate passes --pass second-pass` to add)"}
        st["second-pass-critics"] = dict(st["second-pass"])
    base = {k: sum(v[k] for name, v in st.items()) for k in ("min", "expected", "max")}
    put("retries", 0, base["expected"] * cal["retry_rate"], math.ceil(base["max"] * cal["retry_max_rate"]),
        f"failed/timed-out/malformed invocations re-run: expected {cal['retry_rate']:.0%}, allowed at most {cal['retry_max_rate']:.0%}")
    st["finding-validation"] = {"min": 0, "expected": 0, "max": 0, "basis": "not an orchestrator stage: candidates go to the evidence gate "
                                "(evidence-run, Docker) which uses no model invocation"}
    tot = {k: sum(v[k] for v in st.values()) for k in ("min", "expected", "max")}
    import os as _os
    per = []
    for u in pk:                                      # packet JSON + the context files the reviewer reads + fixed prompt overhead
        p = state["packets"][u["id"]]
        files = sum(_os.path.getsize(_os.path.join(state["repo"], f)) for f in p["context_files"] if _os.path.isfile(_os.path.join(state["repo"], f)))
        per.append((len(U._canon(p)) + files + 6000) / 4)
    tin_per = sum(per) / len(per) if per else 0
    tin = {k: int(tot[k] * tin_per * f) for k, f in (("min", 0.8), ("expected", 1.0), ("max", 1.6))}
    tout = {k: int(tot[k] * cal["tokens_out"][k]) for k in tot}
    wall = {k: round(math.ceil(tot[k] / max(parallel, 1)) * cal["invocation_s"][k] / 60, 1) for k in tot}
    est = {"kind": "estimate", "label": EXPERIMENTAL_LABEL, "estimator": "stage-based v2", "profile": state["profile"], "units": n, "parallel": parallel,
           "stages": st, "invocations": tot, "input_tokens": tin, "output_tokens": tout, "wall_minutes": wall,
           "assumptions": {k: cal[k] for k in cal if k != "source"},
           "calibration": {"source": cal["source"], "validated": False,
                           "note": "pre-registered acceptance: expected within +-25% of actual on independent configurations; until met, unvalidated"},
           "budget": {"authorized": (state.get("budget") or {}).get("authorized_invocations"), "used": used(state), "remaining": remaining(state)},
           "quota": "host-dispatched invocations consume the host's subscription quota; not metered here",
           "cost": "not estimated: no price given"}
    if usd_per_mtok_in is not None and usd_per_mtok_out is not None:
        est["cost"] = {k: round(tin[k] / 1e6 * usd_per_mtok_in + tout[k] / 1e6 * usd_per_mtok_out, 2) for k in tot}
        est["cost"]["basis"] = "prices you supplied"
    return est


def authorize(state: Dict, invocations: int, who: str = "user") -> Dict:
    if not isinstance(invocations, int) or isinstance(invocations, bool) or invocations < 0:
        raise ValueError("authorized invocations must be a non-negative integer")
    b = state.setdefault("budget", {"authorized_invocations": None, "history": []})
    b["authorized_invocations"] = invocations
    b["history"].append({"authorized": invocations, "by": who})
    return b


def used(state: Dict) -> int:
    """Invocations that actually started (orchestrator-launched) or were handed to the host (dispatched packets)."""
    # a STARTED invocation (it has an invocation id) counts whatever happened next: failed, timed out, or cancelled while running and its
    # result discarded (codex-ver1 H-03); only invocations that never started are free
    launched = sum(1 for e in state.get("log", []) if e.get("provenance") == "orchestrator-launched" and (e.get("invocation_id") or "skipped" not in e))
    dispatched = sum(len(v.get("all_units", v.get("units", []))) for v in (state.get("dispatch_history") or []))
    reserved = sum(int(r.get("n", 0)) for r in ((state.get("budget") or {}).get("reservations") or []))   # H-04: open reservations count
    return launched + dispatched + reserved


def remaining(state: Dict) -> Optional[int]:
    cap = (state.get("budget") or {}).get("authorized_invocations")
    return None if cap is None else max(0, cap - used(state))


def measured_by_stage(state: Dict) -> Dict[str, int]:
    out = {s: 0 for s in STAGES}
    passes = {u["id"]: u.get("pass", "unit") for u in state["units"]}
    seen = set()
    for e in state.get("log", []):
        if "skipped" in e and not e.get("invocation_id"):       # never started: no invocation (a started-then-cancelled one counts, H-03)
            continue
        role, _, uid = str(e.get("role", "")).partition(":")
        p = passes.get(uid, "unit")
        if (role, uid) in seen:
            out["retries"] += 1
            continue
        seen.add((role, uid))
        if role == "reviewer":
            out["reviewers" if p == "unit" else p if p in out else "reviewers"] += 1
        elif role == "critic":
            out["critics" if p == "unit" else "second-pass-critics" if p == "second-pass" else "pass-critics"] += 1
    return out
