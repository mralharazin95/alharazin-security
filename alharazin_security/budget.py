"""Stage-based estimator and authorized budget for the unit orchestrator (matrix row 47; WP-P measured calibration).

Invocations are counted per STAGE: reviewers, critics, each advanced pass, critics of pass units, the ranked second pass, retries. Every
stage is reported as min / expected / max (structural bounds and the planning figure) plus P10 / P50 / P90 with the sample size n of the
calibration behind it. Stages whose size is fixed by the plan (reviewers, critics of a profile that criticises everything, deterministic
passes, whose planners run now at no model cost) are exact. Stages that depend on what the reviewers find come from ratios MEASURED on
recorded runs (data/estimator_calibration.json, rebuilt by scripts/build_estimator_calibration.py from orchestration states; aggregate
numbers only). When fewer than MIN_RUNS runs measured a ratio, the stage shows "insufficient data" instead of a P50 and is planned at its
structural maximum (a conservative figure for budget planning, never a prediction).

Mandatory stages (critics of every reviewed unit and of every pass unit, the second-pass critics, the final report) are never dropped to
fit a budget: `budget_plan` reserves them first and reports what would stay open; execute()/dispatch() reserve the critic of each reviewed
unit before starting a reviewer when the profile criticises everything (`reviewer_room`).

Wall clock is a critical path: stages run one after the other (reviewers, critics, pass reviewers, pass critics, second pass, its critics,
retries), each in ceil(k / parallel) waves of a measured wave time. Concurrency changes the wall clock, never the invocation count.

Budget: `authorize(state, n)` records an authorized invocation cap. execute() and dispatch() never start an invocation beyond it; going
further needs a new, explicit authorization. Estimated, measured and subscription quota are reported separately: host-dispatched
invocations (Claude Code subagents, a host's own reviewers) consume the host's subscription quota, which this tool cannot meter, and carry
no timing or token counts.
"""
import math
from functools import lru_cache
from typing import Dict, List, Optional, Sequence

# Release gate G7: measured error (0.6.0 calibration, leave-one-run-out: invocations up to 98%) and no independent validation. Every estimate carries this label (JSON and text); a budget is
# authorized only as an explicit invocation cap the user chooses (authorize), never from an estimate. The label stays until an independent
# evaluation shows the stated error bound; the calibration's own leave-one-run-out error is printed next to it (calibration.measured_error).
EXPERIMENTAL_LABEL = "experimental, unverified (leave-one-run-out error on 3 recorded runs: invocations up to 98%, wall time up to 35%); not for budget authorization"
CALIBRATION_FILE = "estimator_calibration.json"
CALIBRATION_SCHEMA = "alharazin-estimator-calibration/1"
MIN_RUNS = 2              # a ratio measured on fewer runs is "insufficient data" (one run gives no spread at all)
MIN_SAMPLES = 5           # per-invocation durations and per-wave times: fewer samples are "insufficient data"
MIN_RUN_INVOCATIONS = 6   # a run with fewer started invocations (budget-capped smoke runs) gives durations only, no stage ratios
TARGET_ERROR = 0.25       # pre-registered acceptance: P50 within +-25% of actual on independent configurations
INSUFFICIENT = "insufficient data"
ENABLER_CLASSES = ("authentication-authorization", "boundary-review")
IMPACT_CLASSES = ("sql-injection", "command-injection", "code-injection", "template-injection", "path-traversal", "ssrf",
                  "unsafe-deserialization", "boundary-review", "general-review")
STAGES = ("reviewers", "critics", "entry-inconsistency", "lifecycle", "parser-misuse", "chain", "variant", "cross-unit", "pass-critics",
          "second-pass", "second-pass-critics", "retries", "finding-validation")
DET_PASSES = ("entry-inconsistency", "lifecycle", "parser-misuse")
PASS_STAGES = DET_PASSES + ("chain", "variant", "cross-unit")
PHASES = (("reviewers",), ("critics",), PASS_STAGES, ("pass-critics",), ("second-pass",), ("second-pass-critics",), ("retries",))
MANDATORY = ("critics", "pass-critics", "second-pass-critics")   # plus the final report, which is deterministic (no invocation)


# ------------------------------------------------------------------------------------------------------------- calibration (measured)
def quantile(xs: Sequence[float], q: float) -> float:
    s = sorted(xs)
    pos = (len(s) - 1) * q
    lo = int(math.floor(pos))
    return s[lo] + (s[min(lo + 1, len(s) - 1)] - s[lo]) * (pos - lo)


def summary(xs: Sequence[float], need: int) -> Dict:
    """P10/P50/P90 of the samples, widened for a small sample: the spread (P90-P10 plus a quarter of P50) is added on both sides scaled by
    1/sqrt(n), so the same values measured fewer times give a wider range. Below `need` samples: insufficient data, no number."""
    xs = [float(x) for x in xs]
    if len(xs) < need:
        return {"n": len(xs), "status": f"{INSUFFICIENT} (n={len(xs)}, need {need})"}
    p10, p50, p90 = quantile(xs, 0.1), quantile(xs, 0.5), quantile(xs, 0.9)
    pad = ((p90 - p10) + 0.25 * abs(p50)) / math.sqrt(len(xs))
    return {"n": len(xs), "status": "measured", "p10": round(max(0.0, p10 - pad), 4), "p50": round(p50, 4), "p90": round(p90 + pad, 4),
            "min": round(min(xs), 4), "max": round(max(xs), 4)}


def _inputs(state: Dict) -> Dict[str, int]:
    pk = [u for u in state["units"] if u["id"] in state["packets"] and u.get("pass", "unit") == "unit" and u["state"] != "context_incomplete"]
    cls = [str(u.get("attack_class", "")) for u in pk]
    return {"units": len(pk), "enabler_units": sum(1 for c in cls if c in ENABLER_CLASSES or c.startswith(("bl-", "inv:"))),
            "impact_units": sum(1 for c in cls if c in IMPACT_CLASSES)}


def run_record(run_id: str, state: Dict) -> Dict:
    """Aggregate numbers of one recorded orchestration (no paths, no unit text, no replies): inputs, invocations per stage, durations of
    the invocations the orchestrator launched (seconds), and its parallel phases (items, parallel, wall seconds, clean = every item started
    and succeeded). Host-dispatched invocations carry no timing; tokens are not recorded by the orchestrator log."""
    from . import unitreview as U
    log = [e for e in state.get("log", []) if not e.get("simulated")]
    launched = [e for e in log if e.get("provenance") == "orchestrator-launched"]
    dur: Dict[str, List[float]] = {}
    iso: Dict[str, List[float]] = {}
    for e in launched:
        if e.get("invocation_id") and e.get("ok") and e.get("duration_s"):
            role = str(e.get("role", "")).partition(":")[0]
            dur.setdefault(role, []).append(round(float(e["duration_s"]), 1))
            iso.setdefault(e.get("isolation_class") or "trusted-host", []).append(round(float(e["duration_s"]), 1))
    phases, i = [], 0
    for r in state.get("runs", []):
        k = int(r.get("items") or 0)
        part = launched[i:i + k]
        i += k
        if k:
            phases.append({"role": r.get("role"), "items": k, "parallel": int(r.get("parallel") or 1), "wall_s": round(float(r.get("wall_s") or 0), 1),
                           "clean": len(part) == k and all(e.get("ok") and e.get("invocation_id") and "skipped" not in e for e in part),
                           "isolation_class": sorted({e.get("isolation_class") or "trusted-host" for e in part})})
    models = sorted({f"{e.get('adapter') or '?'}: {e.get('model') or 'not recorded'}" for e in launched if e.get("invocation_id")} |
                    {"host-dispatch: not recorded" for e in log if str(e.get("provenance", "")).startswith("host-reported")})
    return {"run": run_id, "date": str(state.get("created", ""))[:10], "profile": state.get("profile"),
            "critic_scope": U.PROFILES.get(state.get("profile"), {}).get("critic", "all"), "passes_built": sorted(state.get("passes_built") or []),
            "models": models, "effort": "not recorded", "inputs": _inputs(state), "stages": {k: v for k, v in measured_by_stage(state).items() if v},
            "started": used_log(log), "invocation_s": {k: sorted(v) for k, v in sorted(dur.items())},
            "invocation_s_by_isolation": {k: sorted(v) for k, v in sorted(iso.items())}, "phases": phases, "tokens": "not recorded"}


def used_log(log: List[Dict]) -> int:
    return sum(1 for e in log if e.get("invocation_id") or str(e.get("provenance", "")).startswith("host-reported"))


def _second_limit(n: int) -> int:
    return max(1, n // 4)


def _ratio_samples(records: List[Dict]) -> Dict[str, List[float]]:
    out: Dict[str, List[float]] = {k: [] for k in ("chain_units_per_enabler_unit", "variant_units_per_unit", "cross_units_per_unit",
                                                    "critic_share_candidates", "second_pass_share_of_limit", "retry_rate")}
    for r in records:
        if r["started"] < MIN_RUN_INVOCATIONS:
            continue
        s, inp, built = r["stages"], r["inputs"], set(r["passes_built"])
        if "chain" in built and inp["enabler_units"] and inp["impact_units"]:
            out["chain_units_per_enabler_unit"].append(s.get("chain", 0) / inp["enabler_units"])
        if "variant" in built and inp["units"]:
            out["variant_units_per_unit"].append(s.get("variant", 0) / inp["units"])
        if "cross-unit" in built and inp["units"]:
            out["cross_units_per_unit"].append(s.get("cross-unit", 0) / inp["units"])
        if r["critic_scope"] == "candidates" and s.get("critics") and s.get("reviewers"):
            out["critic_share_candidates"].append(s["critics"] / s["reviewers"])
        if "second-pass" in built and inp["units"]:
            out["second_pass_share_of_limit"].append(s.get("second-pass", 0) / _second_limit(inp["units"]))
        base = sum(s.values()) - s.get("retries", 0)
        if base:
            out["retry_rate"].append(s.get("retries", 0) / base)
    return out


def _wave_samples(records: List[Dict]) -> List[float]:
    return [p["wall_s"] / math.ceil(p["items"] / p["parallel"]) for r in records for p in r["phases"] if p["clean"]]


def _complete(r: Dict) -> bool:
    s = r["stages"]
    return r["started"] >= MIN_RUN_INVOCATIONS and bool(s.get("reviewers")) and (r["critic_scope"] != "all" or s.get("critics", 0) >= s.get("reviewers", 0))


def calibrate(records: List[Dict], with_error: bool = True) -> Dict:
    """Calibration from run records (run_record). Deterministic: the same records in any order give the same document."""
    records = sorted(records, key=lambda r: r["run"])
    roles = sorted({k for r in records for k in r["invocation_s"]})
    isos = sorted({k for r in records for k in r["invocation_s_by_isolation"]})
    cal = {"schema": CALIBRATION_SCHEMA, "label": EXPERIMENTAL_LABEL, "min_runs": MIN_RUNS, "min_samples": MIN_SAMPLES,
           "ratios": {k: summary(v, MIN_RUNS) for k, v in sorted(_ratio_samples(records).items())},
           "invocation_s": {k: summary([x for r in records for x in r["invocation_s"].get(k, [])], MIN_SAMPLES) for k in roles},
           "invocation_s_by_isolation": {k: summary([x for r in records for x in r["invocation_s_by_isolation"].get(k, [])], MIN_SAMPLES) for k in isos},
           "wave_s": summary(_wave_samples(records), MIN_SAMPLES),
           "tokens": {"n": 0, "status": f"{INSUFFICIENT} (n=0): the orchestrator log records no token counts"},
           "runs": records}
    if with_error:
        cal["measured_error"] = loo_error(records)
    return cal


def loo_error(records: List[Dict]) -> Dict:
    """Leave-one-run-out: each complete run is predicted from a calibration built WITHOUT it (its own plan inputs, the deterministic pass
    counts it really had, the passes it really built) and compared with what it really used. Wall clock: each clean parallel phase."""
    inv, wall = [], []
    for r in records:
        others = calibrate([x for x in records if x is not r], with_error=False)
        if _complete(r):
            det = {k: r["stages"].get(k, 0) for k in DET_PASSES if k in r["passes_built"]}
            st = stage_counts(r["critic_scope"], r["passes_built"], r["inputs"], det, _second_limit(r["inputs"]["units"]), others)
            pred, basis = _total(st)
            actual = sum(r["stages"].values())
            inv.append({"run": r["run"], "predicted": pred, "basis": basis, "actual": actual, "error": round((pred - actual) / actual, 3)})
        w = others["wave_s"]
        for p in (p for p in r["phases"] if p["clean"] and "p50" in w):
            pred = math.ceil(p["items"] / p["parallel"]) * w["p50"]
            wall.append({"run": r["run"], "role": p["role"], "items": p["items"], "parallel": p["parallel"], "predicted_s": round(pred, 1),
                         "actual_s": p["wall_s"], "error": round((pred - p["wall_s"]) / p["wall_s"], 3) if p["wall_s"] else None})

    def agg(rows):
        errs = [abs(x["error"]) for x in rows if x["error"] is not None]
        if not errs:
            return {"n": 0, "status": f"{INSUFFICIENT} (no held-out run)"}
        return {"n": len(errs), "mean_abs": round(sum(errs) / len(errs), 3), "max_abs": round(max(errs), 3),
                "within_target": sum(1 for e in errs if e <= TARGET_ERROR), "target": TARGET_ERROR}
    return {"method": "leave-one-run-out over the recorded runs (not an independent evaluation)", "invocations": agg(inv),
            "invocations_where_p50": agg([x for x in inv if x["basis"] == "P50"]), "wall_clock": agg(wall), "per_run": inv, "per_phase": wall}


@lru_cache(maxsize=1)
def _shipped() -> Dict:
    from . import _io
    return _io.package_json(CALIBRATION_FILE)


def calibration() -> Dict:
    cal = _shipped()
    if cal.get("schema") != CALIBRATION_SCHEMA:
        raise ValueError(f"{CALIBRATION_FILE}: unknown schema {cal.get('schema')!r}")
    return cal


# ------------------------------------------------------------------------------------------------------------- estimate
def _exact(k: int, basis: str) -> Dict:
    return {"min": k, "expected": k, "max": k, "p10": k, "p50": k, "p90": k, "n": None, "status": "exact", "basis": basis}


def _excluded(basis: str = "excluded by the profile") -> Dict:
    d = _exact(0, basis)
    d["status"] = "excluded"
    return d


def _scaled(ratio: Dict, base: float, cap: int, lo: int, basis: str) -> Dict:
    """A stage = ratio x base, capped. Measured ratio: P10/P50/P90 with its n. Insufficient: no P50, planned at the cap (conservative)."""
    if "p50" not in ratio:
        return {"min": lo, "expected": cap, "max": cap, "p10": None, "p50": None, "p90": None, "n": ratio["n"], "status": ratio["status"],
                "basis": basis + f"; {ratio['status']}: planned at the structural maximum {cap}, not predicted"}
    p = {q: max(lo, min(cap, ratio[q] * base)) for q in ("p10", "p50", "p90")}
    return {"min": lo, "expected": int(round(p["p50"])), "max": cap, "p10": round(p["p10"], 1), "p50": round(p["p50"], 1), "p90": round(p["p90"], 1),
            "n": ratio["n"], "status": f"measured (n={ratio['n']} runs)", "basis": basis}


def stage_counts(critic_scope: str, passes: Sequence[str], inputs: Dict[str, int], det: Dict[str, int], second_limit: int, cal: Dict) -> Dict[str, Dict]:
    """Pure stage arithmetic: the plan's inputs and a calibration in, per-stage counts out (shared by estimate() and the error check)."""
    from . import passes as P
    n, ne, ni, R = inputs["units"], inputs["enabler_units"], inputs["impact_units"], cal["ratios"]
    st: Dict[str, Dict] = {"reviewers": _exact(n, "one per selected first-pass unit (exact)")}
    if critic_scope == "all":
        st["critics"] = _exact(n, "profile criticises every reviewed unit (exact; mandatory)")
    else:
        st["critics"] = _scaled(R["critic_share_candidates"], n, n, 0, "profile criticises units with candidates only (mandatory for those)")
    for name in DET_PASSES:
        st[name] = _exact(det[name], "deterministic planner run now (exact, no model call)") if name in passes else _excluded()
    if "chain" not in passes:
        st["chain"] = _excluded()
    elif not (ne and ni):                 # chains pair an enabler weakness with an impact one (lang-target: 0 enabler units, 0 chains)
        st["chain"] = dict(_exact(0, f"expected none: {ne} enabler-class and {ni} impact-class unit(s); cap {P.CHAIN_CAP}"), max=P.CHAIN_CAP, status="model")
    else:
        st["chain"] = _scaled(R["chain_units_per_enabler_unit"], ne, P.CHAIN_CAP, 0, f"measured chain units per enabler-class unit x {ne}, cap {P.CHAIN_CAP}")
    for name, key, cap in (("variant", "variant_units_per_unit", P.CAP), ("cross-unit", "cross_units_per_unit", P.CAP)):
        st[name] = (_scaled(R[key], n, cap, 0, f"measured {key.replace('_', ' ')} x {n}, cap {cap}") if name in passes else _excluded())
    pu = {q: (sum(st[x][q] for x in PASS_STAGES) if all(st[x][q] is not None for x in PASS_STAGES) else None) for q in ("p10", "p50", "p90")}
    pmin, pexp, pmax = (sum(st[x][k] for x in PASS_STAGES) for k in ("min", "expected", "max"))
    unsure = [x for x in PASS_STAGES if st[x]["p50"] is None]
    if critic_scope == "all":
        st["pass-critics"] = {"min": pmin, "expected": pexp, "max": pmax, **pu, "n": None,
                              "status": "exact per pass unit" if not unsure else f"{INSUFFICIENT} (follows {', '.join(unsure)})",
                              "basis": "one critic per pass unit (profile criticises all; mandatory)"}
    else:
        st["pass-critics"] = _scaled(R["critic_share_candidates"], pexp, pmax, 0, "critics for pass units with candidates (mandatory for those)")
    if "second-pass" in passes:
        st["second-pass"] = _scaled(R["second_pass_share_of_limit"], second_limit, second_limit, 0, f"ranked second pass, at most {second_limit} unit(s)")
        st["second-pass-critics"] = dict(st["second-pass"], basis="one critic per second-pass unit (mandatory)")
    else:
        st["second-pass"] = _excluded("excluded by the profile (run `orchestrate passes --pass second-pass` to add)")
        st["second-pass-critics"] = dict(st["second-pass"])
    base = {k: sum(v[k] for v in st.values()) for k in ("min", "expected", "max")}
    rr = R["retry_rate"]
    st["retries"] = _scaled(rr, base["expected"], math.ceil(base["max"] * 0.25), 0,
                            "failed/timed-out/malformed invocations re-run: measured rate x the expected invocations; at most 25% allowed")
    if "p50" in rr:                       # scaled on each quantile's own base, not only the expected one
        for q in ("p10", "p50", "p90"):
            b = sum(st[x][q] for x in st if x != "retries") if all(st[x][q] is not None for x in st if x != "retries") else base["expected"]
            st["retries"][q] = round(min(st["retries"]["max"], rr[q] * b), 1)
        st["retries"]["expected"] = int(round(st["retries"]["p50"]))
    st["finding-validation"] = _excluded("not an orchestrator stage: candidates go to the evidence gate (evidence-run, Docker), no model invocation")
    st["finding-validation"]["status"] = "not an orchestrator stage"
    for v in st.values():                 # the planning figure always lies inside the structural bounds
        v["expected"] = min(max(v["expected"], v["min"]), v["max"])
    return {k: st[k] for k in STAGES}


def _total(st: Dict[str, Dict]):
    unsure = [k for k, v in st.items() if v["p50"] is None]
    if unsure:
        return sum(v["expected"] for v in st.values()), f"planning figure ({INSUFFICIENT} for {', '.join(unsure)})"
    return round(sum(v["p50"] for v in st.values()), 1), "P50"


def _waves(st: Dict[str, Dict], q: str, parallel: int) -> Optional[int]:
    if any(st[s][q] is None for ph in PHASES for s in ph):
        return None
    return sum(math.ceil(sum(st[s][q] for s in ph) / parallel) for ph in PHASES)


def wall_clock(st: Dict[str, Dict], parallel: int, cal: Dict) -> Dict:
    """Critical path: the phases run one after another, each in ceil(k / parallel) waves; a wave takes the measured wave time."""
    w = cal["wave_s"]
    out = {"model": "critical path over sequential phases (" + " -> ".join("+".join(p) for p in PHASES) + f"), ceil(k/{parallel}) waves each",
           "parallel": parallel, "wave_s": {k: w.get(k) for k in ("n", "status", "p10", "p50", "p90")},
           "host_dispatched": "not timed: host-dispatched invocations carry no duration (n=0)"}
    if "p50" not in w:
        out.update({"min": None, "expected": None, "max": None, "p10": None, "p50": None, "p90": None, "status": w["status"]})
        return out
    for key, q, wq in (("min", "min", "p10"), ("expected", "expected", "p50"), ("max", "max", "p90")):
        out[key] = round(_waves(st, q, parallel) * w[wq] / 60, 1)
    for q in ("p10", "p50", "p90"):
        k = _waves(st, q, parallel)
        out[q] = None if k is None else round(k * w[q] / 60, 1)
    out["status"] = "measured wave time" if out["p50"] is not None else f"{INSUFFICIENT} for some stage counts; min/expected/max are planning figures"
    return out


def budget_plan(st: Dict[str, Dict], critic_scope: str, cap: Optional[int]) -> Dict:
    """Fit an authorized cap: the mandatory critic of every reviewed unit is reserved first; what does not fit stays open as a recorded
    gap (budget_skipped / not_dispatched_budget), never silently dropped. Optional pass units only use what is left, each with its critic."""
    if cap is None:
        return {"authorized": None, "status": "no cap authorized: `orchestrate authorize --invocations N` (or `estimate --invocations N` to try one)"}
    n = st["reviewers"]["expected"]
    per_unit = 2       # reviewer + its critic; with the candidates-only scope the critic count is unknown before review, so it is reserved anyway
    k = min(n, cap // per_unit)
    left = cap - k * per_unit
    passes = sum(st[x]["expected"] for x in PASS_STAGES + ("second-pass",))
    m = min(passes, left // 2)
    gaps = []
    if k < n:
        gaps.append(f"{n - k} first-pass unit(s) would not be reviewed (budget_skipped, coverage incomplete)")
    if m < passes:
        gaps.append(f"{passes - m} of about {passes} pass unit(s) would not be reviewed")
    gaps.append("retries are not reserved: a failed invocation re-run needs remaining budget")
    return {"authorized": cap, "mandatory_first": {"first_pass_units": k, "of": n, "invocations": k * per_unit,
                                                   "rule": "each reviewer is started only with its critic reserved (mandatory stage)"},
            "pass_units_that_fit": m, "of_about": passes, "left_after_plan": left - 2 * m,
            "status": "fits the planning figure" if k == n and m == passes else "incomplete within this cap", "gaps": gaps}


def reviewer_room(state: Dict, room: Optional[int]) -> Optional[int]:
    """Reviewers that may start under the cap when the profile criticises every reviewed unit: the critics already owed and one critic per
    new reviewer are reserved first, so the budget never runs out between a review and its mandatory critic."""
    from . import unitreview as U
    if room is None or U.PROFILES[state["profile"]]["critic"] != "all":
        return room
    owed = (set(U.pending(state, "critic")) | U.outstanding_dispatch(state, "reviewer")) - U.outstanding_dispatch(state, "critic")
    return max(0, (room - len(owed)) // 2)


def estimate(state: Dict, parallel: int = 4, second_limit: Optional[int] = None, usd_per_mtok_in: Optional[float] = None,
             usd_per_mtok_out: Optional[float] = None, cal: Optional[Dict] = None, cap: Optional[int] = None) -> Dict:
    from . import audit as A
    from . import passes as P
    from . import unitreview as U
    cal = cal or calibration()
    prof = U.PROFILES[state["profile"]]
    passes = prof["passes"]
    inp = _inputs(state)
    arch = A.recon(state["repo"])
    # the same builders and the same selection rule as build_passes (codex-ver1 M-03): the estimate counts what would really be added
    det = {"entry-inconsistency": len(U.admit(state, P.entry_inconsistency(arch))[0]) if "entry-inconsistency" in passes else 0,
           "lifecycle": len(U.admit(state, P.lifecycle(state["repo"], arch))[0]) if "lifecycle" in passes else 0,
           "parser-misuse": len(U.admit(state, P.parser_misuse(state["repo"], arch))[0]) if "parser-misuse" in passes else 0}
    sl = second_limit if second_limit is not None else _second_limit(inp["units"])
    st = stage_counts(prof["critic"], passes, inp, det, sl, cal)
    tot = {k: sum(v[k] for v in st.values()) for k in ("min", "expected", "max")}
    unsure = [k for k, v in st.items() if v["p50"] is None]
    for q in ("p10", "p50", "p90"):
        tot[q] = None if unsure else round(sum(v[q] for v in st.values()), 1)
    tot["status"] = f"{INSUFFICIENT} for: {', '.join(unsure)} (planned at their maximum)" if unsure else "measured ratios and exact counts"
    import os as _os
    pk = [u for u in state["units"] if u["id"] in state["packets"] and u.get("pass") == "unit" and u["state"] != "context_incomplete"]
    per = []
    for u in pk:                                      # packet JSON + the context files the reviewer reads + fixed prompt overhead
        p = state["packets"][u["id"]]
        files = sum(_os.path.getsize(_os.path.join(state["repo"], f)) for f in p["context_files"] if _os.path.isfile(_os.path.join(state["repo"], f)))
        per.append((len(U._canon(p)) + files + 6000) / 4)
    tin_per = sum(per) / len(per) if per else 0
    tin = {k: int(tot[k] * tin_per * f) for k, f in (("min", 0.8), ("expected", 1.0), ("max", 1.6))}
    tin["basis"] = "size-based (packet + context bytes / 4 per invocation), not calibrated: token counts are not recorded"
    mand = {k: sum(st[s][k] for s in MANDATORY) for k in ("min", "expected", "max")}
    authorized = (state.get("budget") or {}).get("authorized_invocations")
    err = cal.get("measured_error") or {}
    est = {"kind": "estimate", "label": EXPERIMENTAL_LABEL, "estimator": "stage-based v3 (measured calibration)", "profile": state["profile"],
           "units": inp["units"], "parallel": parallel, "stages": st, "invocations": tot, "input_tokens": tin, "assumptions": cal["ratios"],
           "output_tokens": cal["tokens"]["status"], "wall_minutes": wall_clock(st, parallel, cal),
           "mandatory": {"stages": list(MANDATORY) + ["final report (deterministic, no invocation)"], **mand,
                         "rule": "never dropped to fit a budget: reserved first, and reported as a gap when the cap cannot hold them"},
           "budget_plan": budget_plan(st, prof["critic"], cap if cap is not None else authorized),
           "calibration": {"source": CALIBRATION_FILE, "runs": [{k: r[k] for k in ("run", "date", "profile", "models", "effort")} for r in cal["runs"]],
                           "min_runs": cal["min_runs"], "validated": False,
                           "measured_error": {k: err.get(k) for k in ("method", "invocations", "invocations_where_p50", "wall_clock")},
                           "per_isolation_invocation_s": cal.get("invocation_s_by_isolation"),
                           "note": "pre-registered acceptance: P50 within +-25% of actual on independent configurations; until met, unvalidated"},
           "budget": {"authorized": authorized, "used": used(state), "remaining": remaining(state)},
           "quota": "host-dispatched invocations consume the host's subscription quota; not metered here",
           "cost": "not estimated: no price given"}
    if usd_per_mtok_in is not None and usd_per_mtok_out is not None:
        est["cost"] = {k: round(tin[k] / 1e6 * usd_per_mtok_in, 2) for k in ("min", "expected", "max")}
        est["cost"]["basis"] = "prices you supplied"
        est["cost"]["covers"] = f"input tokens only; output tokens: {cal['tokens']['status']}"
    return est


def text(est: Dict) -> str:
    """Plain text for `orchestrate estimate --text`: insufficient data is shown as such, never as a number."""
    def show(v):
        return f"{v['p10']} / {v['p50']} / {v['p90']}" if v.get("p50") is not None else INSUFFICIENT

    L = [f"Estimate ({est['profile']}, {est['units']} unit(s), parallel {est['parallel']}): {est['label']}.", "",
         f"{'stage':22} {'min':>5} {'max':>5}  P10 / P50 / P90 (n)  basis"]
    for name, v in est["stages"].items():
        L.append(f"{name:22} {v['min']:>5} {v['max']:>5}  {show(v)}" + (f" (n={v['n']})" if v.get("n") else "") + f"  {v['basis']}")
    t, w = est["invocations"], est["wall_minutes"]
    L += ["", f"invocations: min {t['min']}, max {t['max']}, P10/P50/P90 {show(t)}; {t['status']}",
          f"wall minutes: P10/P50/P90 {show(w)} ({w['model']}); {w['host_dispatched']}",
          f"mandatory (reserved first): {est['mandatory']['expected']} planned invocation(s) for {', '.join(est['mandatory']['stages'])}",
          f"output tokens: {est['output_tokens']}"]
    bp = est["budget_plan"]
    L.append(f"budget plan: {bp['status']}" + ("" if bp.get("authorized") is None else
             f" (cap {bp['authorized']}: {bp['mandatory_first']['first_pass_units']}/{bp['mandatory_first']['of']} first-pass units with their critics; "
             f"{bp['pass_units_that_fit']}/{bp['of_about']} pass units; " + "; ".join(bp["gaps"]) + ")"))
    me = est["calibration"]["measured_error"]
    for k in ("invocations", "invocations_where_p50", "wall_clock"):
        e = me.get(k) or {}
        L.append(f"calibration error ({me.get('method')}), {k}: " + (f"mean |error| {e['mean_abs']:.0%}, max {e['max_abs']:.0%} over n={e['n']}; "
                 f"{e['within_target']}/{e['n']} within +-{e['target']:.0%}" if e.get("n") else str(e.get("status"))))
    L.append("calibration runs: " + "; ".join(f"{r['run']} ({r['date']}, {r['profile']}, {', '.join(r['models'])}, effort {r['effort']})"
                                             for r in est["calibration"]["runs"]))
    return "\n".join(L) + "\n"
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
