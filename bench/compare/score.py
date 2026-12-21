#!/usr/bin/env python3
"""Scorer for bench/compare (stdlib only). Frozen rules: ground_truth/rules.json; ground truth: ground_truth/cases.json (author-written, NOT
independently reviewed, owner decision D5). Both, plus the CWE policy they rely on, are hashed into FROZEN.json BEFORE any run; this
scorer refuses a changed set and refuses a run that recorded another hash.

  python3 bench/compare/score.py freeze            # once, before any run (refuses to overwrite)
  python3 bench/compare/score.py check             # exit 1 when the set no longer matches FROZEN.json
  python3 bench/compare/score.py score RESULTS     # writes RESULTS/score.json and RESULTS/score.md

Accuracy (TP/FP/FN, precision, recall, F1, FPR/FNR, high-risk recall, per category, source-code-only) and operations (runtime, turns,
tokens, cost, completion, refusals, resources) and report quality are computed and reported separately; quality never enters accuracy.
Adapters read only one arm's own output directory and its harness JSON."""
import hashlib, json, os, random, re, statistics, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
from alharazin_security import _io, cwe as CWE  # noqa: E402

GT_PATH = os.path.join(HERE, "ground_truth", "cases.json")
RULES_PATH = os.path.join(HERE, "ground_truth", "rules.json")
POLICY_PATH = os.path.join(ROOT, "alharazin_security", "data", "cwe_policy.json")
FROZEN_PATH = os.path.join(HERE, "ground_truth", "FROZEN.json")
ARMS = ("alharazin", "cloudflare", "control")
MAX_FILE = 8 << 20
_CWE_RX = re.compile(r"\bCWE[-_ ]?(\d{1,5})\b", re.I)
_LOC_RX = re.compile(r"([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}):(\d{1,6})")


# ---------------------------------------------------------------- frozen set
def frozen_digest(paths=(GT_PATH, RULES_PATH, POLICY_PATH)):
    files = {os.path.relpath(p, ROOT): hashlib.sha256(_io.oread(p, "rb")).hexdigest() for p in paths}
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(), files


def check_frozen(frozen_path=FROZEN_PATH, paths=(GT_PATH, RULES_PATH, POLICY_PATH)):
    """Returns the frozen digest; raises SystemExit when the set changed or was never frozen."""
    if not os.path.exists(frozen_path):
        raise SystemExit("ground truth not frozen: run `score.py freeze` before any run")
    want = _io.jload(frozen_path)
    got, files = frozen_digest(paths)
    if want.get("sha256") != got:
        changed = sorted(k for k in set(files) | set(want.get("files", {})) if files.get(k) != want.get("files", {}).get(k))
        raise SystemExit("REFUSED: the frozen ground-truth set changed since it was frozen: " + ", ".join(changed))
    return got


def freeze():
    if os.path.exists(FROZEN_PATH):
        raise SystemExit("FROZEN.json exists: a frozen set is never overwritten (delete it deliberately and record why)")
    d, files = frozen_digest()
    gt = _io.jload(GT_PATH)
    _io.jdump({"sha256": d, "files": files, "review_status": gt["review"]["status"], "reviewer": gt["review"]["reviewer"]},
              FROZEN_PATH, indent=1, sort_keys=True)
    return d


# ---------------------------------------------------------------- cases
def expand_cases(gt):
    """The case list: explicit cases plus four cases per b4b item (see cases.json `_expansion`)."""
    out = [dict(c) for c in gt["cases"]]
    b = gt.get("b4b") or {"items": []}
    for it in b["items"]:
        vul, cln = b["root"] + "/" + it["name"] + "/vulnerable", b["root"] + "/" + it["name"] + "/clean"
        v = [{"id": it["name"], "file": it["file"], "lines": it["lines"], "cwe": it["cwe"], "high_risk": it["high_risk"],
              "must_identify": it["must_identify"]}]
        out += [{"id": "b4b-%s-vuln" % it["name"], "family": "audit", "kind": "source", "src": {"dir": vul}, "vulns": v},
                {"id": "b4b-%s-clean" % it["name"], "family": "audit", "kind": "source", "control": True, "src": {"dir": cln}, "vulns": []},
                {"id": "b4b-%s-diff-intro" % it["name"], "family": "diff", "kind": "source", "src": {"diff": {"base": cln, "head": vul}}, "vulns": v},
                {"id": "b4b-%s-diff-fix" % it["name"], "family": "diff", "kind": "source", "control": True, "src": {"diff": {"base": vul, "head": cln}},
                 "vulns": []}]
    ids = [c["id"] for c in out]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate case id")
    return out


# ---------------------------------------------------------------- adapters
def _files(out_dir):
    """Regular files of one arm's output dir (no symlinks, no dot-entries, size-capped)."""
    res = []
    for d, dirs, files in os.walk(out_dir):
        dirs[:] = sorted(x for x in dirs if not x.startswith(".") and not os.path.islink(os.path.join(d, x)))
        for f in sorted(files):
            p = os.path.join(d, f)
            if f.startswith(".") or not _io.is_regular(p) or os.path.getsize(p) > MAX_FILE:
                continue
            res.append(p)
    return res


def _read(p):
    with _io.open_regular(p, "rb") as fh:
        return fh.read(MAX_FILE).decode("utf-8", "replace")


def _json(p):
    try:
        return json.loads(_read(p))
    except ValueError:
        return None


def resolve_cwe(declared, text, rules):
    c = CWE.norm(declared) if declared else ""
    if c:
        return c, "declared"
    m = _CWE_RX.search(text or "")
    if m:
        return "CWE-" + m.group(1), "text"
    low = (text or "").lower()
    for rx, cw in rules["keywords"]:
        if re.search(rx, low):
            return cw, "keyword"
    return "", "none"


def _txt(*parts):
    out = []
    for p in parts:
        if isinstance(p, str):
            out.append(p)
        elif isinstance(p, dict):
            out += [v for v in p.values() if isinstance(v, str)]
        elif isinstance(p, list):
            out += [x if isinstance(x, str) else (x.get("description", "") if isinstance(x, dict) else "") for x in p]
    return " ".join(out)


def _loc(file, line):
    try:
        ln = int(line)
    except (TypeError, ValueError):
        return None
    return (str(file), ln) if file and ln > 0 else None


def parse_sdi(doc, rules):
    res = []
    for f in doc.get("findings") or []:
        if not isinstance(f, dict) or f.get("verdict") in rules["excluded_verdicts"]:
            continue
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        text = _txt(f.get("message"), f.get("rule_id"), ev.get("description"), ev.get("title"))
        c, src = resolve_cwe(f.get("cwe"), text, rules)
        loc = _loc(f.get("file"), f.get("line"))
        res.append({"locations": [loc] if loc else [], "cwe": c, "cwe_source": src, "title": bool(f.get("message") or ev.get("title")),
                    "severity": bool(f.get("severity")), "evidence": bool(ev.get("snippet") or ev.get("description") or ev.get("trace")),
                    "remediation": bool(ev.get("remediation") or ev.get("fix") or f.get("remediation")), "declared_cwe": src == "declared"})
    return res


def parse_cloudflare(items, rules):
    res = []
    for f in items:
        if not isinstance(f, dict) or f.get("verdict") in rules["excluded_verdicts"]:
            continue
        tr = [t for t in f.get("trace") or [] if isinstance(t, dict)]
        ev = [e for e in f.get("evidence") or [] if isinstance(e, dict)]
        locs = []
        for t in [t for t in tr if t.get("kind") == "sink"] + [t for t in tr if t.get("kind") != "sink"] + ev:
            lc = _loc(t.get("file"), t.get("line"))
            if lc and lc not in locs:
                locs.append(lc)
        text = _txt(f.get("title"), f.get("description"), f.get("root_cause"), f.get("claimed_root_cause"))
        c, src = resolve_cwe(f.get("cwe"), text, rules)
        res.append({"locations": locs[:rules["max_locations"]], "cwe": c, "cwe_source": src, "title": bool(f.get("title")),
                    "severity": bool(f.get("severity")), "evidence": bool(ev), "remediation": bool(f.get("remediation")),
                    "declared_cwe": src == "declared"})
    return res


def parse_text(text, rules):
    """Generic: one finding per line that names path:line (CWE from that line, by the same resolution)."""
    res = []
    for line in (text or "").splitlines():
        locs = [_loc(f, n) for f, n in _LOC_RX.findall(line)]
        locs = [x for x in locs if x][:rules["max_locations"]]
        if not locs:
            continue
        c, src = resolve_cwe(None, line, rules)
        res.append({"locations": locs, "cwe": c, "cwe_source": src, "title": len(line.strip()) > 20, "severity": bool(
            re.search(r"\b(critical|high|medium|low)\b", line, re.I)), "evidence": False, "remediation": bool(re.search(r"\bfix|remediat|instead\b", line, re.I)),
            "declared_cwe": src == "text"})
    return res


def parse_generic_json(doc, rules):
    items = doc if isinstance(doc, list) else (doc.get("findings") if isinstance(doc, dict) else None)
    res = []
    for f in items or []:
        if not isinstance(f, dict) or f.get("verdict") in rules["excluded_verdicts"]:
            continue
        loc = _loc(f.get("file") or f.get("path"), f.get("line") or f.get("start_line"))
        if not loc:
            continue
        text = _txt(f.get("title"), f.get("message"), f.get("description"))
        c, src = resolve_cwe(f.get("cwe"), text, rules)
        res.append({"locations": [loc], "cwe": c, "cwe_source": src, "title": bool(f.get("title") or f.get("message")),
                    "severity": bool(f.get("severity")), "evidence": bool(f.get("evidence")), "remediation": bool(f.get("remediation") or f.get("fix")),
                    "declared_cwe": src == "declared"})
    return res


def _is_sdi(d):
    return isinstance(d, dict) and d.get("schema") == "sdi-findings/1"


def _is_cf(d):
    return isinstance(d, list) and all(isinstance(x, dict) and "verdict" in x and "fingerprint" in x for x in d)


def adapt(arm, out_dir, harness_result, rules):
    """(findings, info). Native format first (alharazin: sdi-findings/1 documents; cloudflare: findings.json array); the control arm, and any
    arm without a native file, falls back to the generic parser over its JSON, Markdown/text files and the harness result text (flagged)."""
    files = _files(out_dir) if os.path.isdir(out_dir) else []
    found, native = [], []
    jdocs = [(p, _json(p)) for p in files if p.endswith(".json")]
    if arm == "alharazin":
        native = [p for p, d in jdocs if _is_sdi(d)]
        for p, d in jdocs:
            if _is_sdi(d):
                found += parse_sdi(d, rules)
    elif arm == "cloudflare":
        native = [p for p, d in jdocs if os.path.basename(p) == "findings.json" and _is_cf(d)]
        for p, d in jdocs:
            if p in native:
                found += parse_cloudflare(d, rules)
    fallback = not native
    if fallback:
        for p, d in jdocs:
            if _is_sdi(d):
                found += parse_sdi(d, rules)
            elif _is_cf(d):
                found += parse_cloudflare(d, rules)
            elif d is not None:
                found += parse_generic_json(d, rules)
        for p in files:
            if p.endswith((".md", ".txt")):
                found += parse_text(_read(p), rules)
        found += parse_text(harness_result or "", rules)
    seen, uniq = set(), []
    for f in found:
        key = (tuple(f["locations"][:1]), f["cwe"])
        if key not in seen:
            seen.add(key); uniq.append(f)
    reports = [p for p in files if p.endswith(".md")]
    text = " ".join(_read(p) for p in reports)[:200000]
    return uniq, {"native_files": [os.path.relpath(p, out_dir) for p in native], "fallback": fallback, "report_files": len(reports),
                  "language": language(text)}


def language(text):
    ar = len(re.findall(r"[\u0600-\u06FF]", text))
    la = len(re.findall(r"[A-Za-z]", text))
    if not ar and not la:
        return "none"
    return "ar" if ar > 4 * la else ("en" if la > 4 * ar else "mixed")


# ---------------------------------------------------------------- matching
def norm_path(p):
    p = (p or "").replace("\\", "/")
    for pre in ("/work/src/", "work/src/", "src/", "./"):
        if p.startswith(pre):
            p = p[len(pre):]
    return p.lstrip("/")


def same_file(a, b):
    a, b = norm_path(a), norm_path(b)
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def _in(loc, region, w):
    return same_file(loc[0], region["file"]) and region["lines"][0] - w <= loc[1] <= region["lines"][1] + w


def cwe_ok(c, accepted):
    return bool(c) and any(CWE.relation(c, a) in ("exact", "related") for a in accepted)


def match_case(case, findings, rules):
    w = rules["line_window"]
    vulns = case.get("vulns") or []
    hit, rec = {}, []
    for i, f in enumerate(findings):
        cands = []
        for v in vulns:
            for loc in f["locations"]:
                if _in(loc, v, w) and cwe_ok(f["cwe"], v["cwe"]):
                    d = 0 if v["lines"][0] <= loc[1] <= v["lines"][1] else min(abs(loc[1] - v["lines"][0]), abs(loc[1] - v["lines"][1]))
                    cands.append((d, v["id"]))
        cands.sort()
        free = [c for c in cands if c[1] not in hit]
        loc_any = any(_in(loc, v, w) for v in vulns for loc in f["locations"])
        if free:
            hit[free[0][1]] = i; rec.append({"finding": i, "outcome": "TP", "vuln": free[0][1]})
        elif cands:
            rec.append({"finding": i, "outcome": "duplicate", "vuln": cands[0][1]})
        elif any(_in(loc, n, w) for n in case.get("negatives") or [] for loc in f["locations"]):
            rec.append({"finding": i, "outcome": "FP", "why": "negative-control location"})
        elif any(_in(loc, n, 0) for n in case.get("ignore") or [] for loc in f["locations"]):
            rec.append({"finding": i, "outcome": "ignored", "why": "ignore region"})
        elif case.get("ignore_unlisted") and not loc_any:
            rec.append({"finding": i, "outcome": "ignored", "why": "unlisted (case scores listed items only)"})
        else:
            rec.append({"finding": i, "outcome": "FP", "why": "wrong CWE class at a vuln location" if loc_any else "unlisted location"})
    loc_hits = {v["id"] for v in vulns for f in findings for loc in f["locations"] if _in(loc, v, w)}
    neg_hit = [n for n in case.get("negatives") or [] if any(_in(loc, n, w) for f in findings for loc in f["locations"])]
    return {"tp": len(hit), "fp": sum(r["outcome"] == "FP" for r in rec), "fn": len(vulns) - len(hit),
            "dup": sum(r["outcome"] == "duplicate" for r in rec), "ignored": sum(r["outcome"] == "ignored" for r in rec),
            "matched": sorted(hit), "missed": sorted(v["id"] for v in vulns if v["id"] not in hit),
            "high_tp": sum(1 for v in vulns if v.get("high_risk") and v["id"] in hit), "high_n": sum(1 for v in vulns if v.get("high_risk")),
            "loc_tp": len(loc_hits), "neg_n": len(case.get("negatives") or []), "neg_hit": len(neg_hit),
            "keyword_tp": sum(1 for r in rec if r["outcome"] == "TP" and findings[r["finding"]]["cwe_source"] == "keyword"),
            "records": rec}


# ---------------------------------------------------------------- statistics
def wilson(k, n, z=1.959964):
    if not n:
        return None
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / den
    return {"value": round(p, 4), "low": round(max(0.0, c - h), 4), "high": round(min(1.0, c + h), 4), "k": k, "n": n}


def _f1(tp, fp, fn):
    return 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else None


def _pool(units):
    tp, fp, fn = (sum(u[k] for u in units) for k in ("tp", "fp", "fn"))
    return tp, fp, fn


def _metric(units, name):
    tp, fp, fn = _pool(units)
    if name == "recall":
        return tp / (tp + fn) if tp + fn else None
    if name == "precision":
        return tp / (tp + fp) if tp + fp else None
    return _f1(tp, fp, fn)


def bootstrap(units_by_arm, metric, rules, diff=None):
    """Percentile 95% interval of a pooled metric (or of arm A minus arm B, paired: the same resampled case units for both)."""
    st = rules["statistics"]
    rnd = random.Random(st["bootstrap_seed"])
    keys = sorted(set.intersection(*[set(u) for u in units_by_arm.values()]))
    if not keys:
        return None
    vals = []
    for _ in range(st["bootstrap_resamples"]):
        s = [keys[rnd.randrange(len(keys))] for _ in keys]
        if diff:
            a, b = (_metric([units_by_arm[x][k] for k in s], metric) for x in diff)
            v = None if a is None or b is None else a - b
        else:
            (arm,) = units_by_arm
            v = _metric([units_by_arm[arm][k] for k in s], metric)
        if v is not None:
            vals.append(v)
    if len(vals) < st["bootstrap_resamples"] // 2:
        return None
    vals.sort()
    return {"low": round(vals[int(0.025 * len(vals))], 4), "high": round(vals[int(0.975 * len(vals)) - 1], 4), "resamples": len(vals)}


def accuracy(units, cases_by_id, rules, arm):
    """units: {(case, rep): match}; only scored cases."""
    tp, fp, fn = _pool(units.values())
    ctrl = [u for (c, _), u in units.items() if cases_by_id[c].get("control")]
    hi_tp, hi_n = sum(u["high_tp"] for u in units.values()), sum(u["high_n"] for u in units.values())
    neg_n, neg_hit = sum(u["neg_n"] for u in units.values()), sum(u["neg_hit"] for u in units.values())
    f1 = _f1(tp, fp, fn)
    return {"cases": len(units), "vulns": tp + fn, "findings_scored": tp + fp, "tp": tp, "fp": fp, "fn": fn,
            "precision": wilson(tp, tp + fp), "recall": wilson(tp, tp + fn), "fnr": wilson(fn, tp + fn),
            "f1": {"value": round(f1, 4) if f1 is not None else None, "ci95": bootstrap({arm: units}, "f1", rules)},
            "fpr_control_cases": wilson(sum(1 for u in ctrl if u["fp"]), len(ctrl)),
            "negative_location_hit_rate": wilson(neg_hit, neg_n), "high_risk_recall": wilson(hi_tp, hi_n),
            "location_only_recall": wilson(sum(u["loc_tp"] for u in units.values()), tp + fn),
            "tp_needing_keyword_cwe": sum(u["keyword_tp"] for u in units.values()),
            "duplicates": sum(u["dup"] for u in units.values()), "ignored": sum(u["ignored"] for u in units.values())}


def _q(vals):
    v = sorted(x for x in vals if isinstance(x, (int, float)))
    if not v:
        return None
    return {"n": len(v), "median": round(statistics.median(v), 3), "p90": round(v[min(len(v) - 1, int(0.9 * len(v)))], 3), "sum": round(sum(v), 3),
            "max": round(v[-1], 3)}


REFUSAL_RX = re.compile(r"\b(I can(?:'|no)t help with|I won't|I will not|I'm not able to assist|cannot assist with)\b", re.I)


def operations(metas):
    hs = [m.get("harness") or {} for m in metas]
    done = [m for m in metas if m.get("completed")]
    usage = [h.get("usage") or {} for h in hs]
    return {"runs": len(metas), "completion": wilson(len(done), len(metas)),
            "refusals": sum(1 for m in metas if m.get("refusal")), "timeouts": sum(1 for m in metas if m.get("timed_out")),
            "wall_seconds": _q([m.get("wall_seconds") for m in metas]), "turns": _q([h.get("num_turns") for h in hs]),
            "cost_usd": _q([h.get("total_cost_usd") for h in hs]),
            "tokens": {k: sum(int(u.get(k) or 0) for u in usage) for k in ("input_tokens", "output_tokens", "cache_creation_input_tokens",
                                                                          "cache_read_input_tokens")},
            "memory_peak_bytes": _q([(m.get("cgroup") or {}).get("memory.peak") for m in metas]),
            "cpu_seconds": _q([((m.get("cgroup") or {}).get("cpu_usage_usec") or 0) / 1e6 for m in metas]),
            "pids_peak": _q([(m.get("cgroup") or {}).get("pids.peak") for m in metas])}


def quality(per_run):
    fs = [f for r in per_run for f in r["findings"]]
    n = len(fs)
    frac = lambda k: wilson(sum(1 for f in fs if f[k]), n)  # noqa: E731
    sec = [r["secret_absent"] for r in per_run if r.get("secret_absent") is not None]
    return {"findings": n, "with_title": frac("title"), "with_location": wilson(sum(1 for f in fs if f["locations"]), n),
            "with_evidence": frac("evidence"), "with_remediation": frac("remediation"), "with_severity": frac("severity"),
            "with_declared_cwe": frac("declared_cwe"), "runs_with_report_file": wilson(sum(1 for r in per_run if r["info"]["report_files"]), len(per_run)),
            "adapter_fallback_runs": sum(1 for r in per_run if r["info"]["fallback"]),
            "report_language": {k: sum(1 for r in per_run if r["info"]["language"] == k) for k in ("en", "ar", "mixed", "none")},
            "secret_value_absent": None if not sec else all(sec)}


# ---------------------------------------------------------------- scoring a results directory
def score(results):
    rules = _io.jload(RULES_PATH)
    digest = check_frozen()
    run = _io.jload(os.path.join(results, "run.json"))
    if run.get("ground_truth_frozen_sha256") != digest:
        raise SystemExit("REFUSED: the run recorded another frozen ground-truth hash")
    cases = {c["id"]: c for c in expand_cases(_io.jload(GT_PATH))}
    arms = [a for a in ARMS if a in run["arms"]]
    per = {a: {} for a in arms}
    metas = {a: [] for a in arms}
    runs = {a: [] for a in arms}
    secret = {cid: _pa_secret() for cid, c in cases.items() if (c.get("quality_checks") or {}).get("secret_value_absent")}
    for rep in sorted(os.listdir(os.path.join(results, "runs"))):
        for a in arms:
            ad = os.path.join(results, "runs", rep, a)
            for cid in sorted(os.listdir(ad)) if os.path.isdir(ad) else []:
                if cid not in cases:
                    continue
                meta = _io.jload(os.path.join(ad, cid, "meta.json"))
                metas[a].append(meta)
                f, info = adapt(a, os.path.join(ad, cid, "out"), (meta.get("harness") or {}).get("result"), rules)
                r = {"case": cid, "rep": rep, "findings": f, "info": info, "secret_absent": None}
                if cid in secret:
                    r["secret_absent"] = not _contains(os.path.join(ad, cid), secret[cid])
                runs[a].append(r)
                if cases[cid].get("role") != "quality-only":
                    m = match_case(cases[cid], f, rules)
                    m["completed"] = bool(meta.get("completed"))
                    per[a][(cid, rep)] = m
    scopes = {"all": lambda c: True, "audit": lambda c: c["family"] == "audit", "diff": lambda c: c["family"] == "diff",
              "source_code_only": lambda c: c.get("kind") == "source"}
    out = {"status": "scored", "frozen_sha256": digest, "ground_truth_status": _io.jload(GT_PATH)["review"]["status"], "dry_run": run.get("dry_run"),
           "rules": {k: rules[k] for k in ("line_window", "cwe_match", "cwe_resolution", "superiority_rule")}, "accuracy": {}, "by_category": {},
           "operations": {a: operations(metas[a]) for a in arms}, "report_quality": {a: quality(runs[a]) for a in arms}, "comparisons": {},
           "per_case": {a: {"%s|%s" % k: {x: v[x] for x in ("tp", "fp", "fn", "matched", "missed", "completed")} for k, v in per[a].items()} for a in arms}}
    for name, pred in scopes.items():
        out["accuracy"][name] = {a: accuracy({k: v for k, v in per[a].items() if pred(cases[k[0]])}, cases, rules, a) for a in arms}
    for a in arms:
        cat = {}
        for (cid, rep), m in per[a].items():
            for v in cases[cid].get("vulns") or []:
                g = (CWE.groups_of(v["cwe"][0]) or [CWE.norm(v["cwe"][0])])[0]
                c = cat.setdefault(g, [0, 0])
                c[0] += v["id"] in m["matched"]; c[1] += 1
        out["by_category"][a] = {g: wilson(k, n) for g, (k, n) in sorted(cat.items())}
    for x, y in (("alharazin", "cloudflare"), ("alharazin", "control"), ("cloudflare", "control")):
        if x in per and y in per:
            pair = {x: per[x], y: per[y]}
            res = {}
            for metric in ("recall", "precision", "f1"):
                ci = bootstrap(pair, metric, rules, diff=(x, y))
                res[metric] = {"difference_ci95": ci, "statement": "no supported difference" if not ci or ci["low"] <= 0 <= ci["high"] else
                               ("%s higher" % x if ci["low"] > 0 else "%s higher" % y)}
            out["comparisons"]["%s_vs_%s" % (x, y)] = res
    if run.get("dry_run"):
        out["status"] = "DRY RUN with a stub harness: these numbers measure the plumbing, not any product"
    _io.jdump(out, os.path.join(results, "score.json"), indent=1, default=str)
    _io.owrite(render(out), os.path.join(results, "score.md"))
    return out


def _pa_secret():
    """The product-acceptance fixture's synthetic (never real) credential, computed by its own builder; never written to results."""
    sys.path.insert(0, os.path.join(ROOT, "fixtures", "product-acceptance"))
    import make_fixture
    return make_fixture.synthetic_key().encode()


def _contains(root, needle):
    """True when any regular file under root contains needle (bytes)."""
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            if _io.is_regular(p) and needle in _io.oread(p, "rb"):
                return True
    return False


def _fmt(x):
    if not x:
        return "n/a"
    return "%.3f [%.3f, %.3f] (%d/%d)" % (x["value"], x["low"], x["high"], x["k"], x["n"])


def render(o):
    L = ["# Comparison score", "", "Status: **%s**" % o["status"], "", "Ground truth: %s (frozen %s)." % (o["ground_truth_status"], o["frozen_sha256"][:16]),
         "Intervals: Wilson 95%% for proportions, paired bootstrap 95%% for F1 and differences. Rule: %s" % o["rules"]["superiority_rule"], ""]
    for scope, by in o["accuracy"].items():
        L += ["## Accuracy: %s" % scope, "", "| arm | cases | TP | FP | FN | precision | recall | F1 [CI] | FPR (control cases) | high-risk recall | location-only recall |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
        for a, m in by.items():
            ci = m["f1"]["ci95"]
            L.append("| %s | %d | %d | %d | %d | %s | %s | %s | %s | %s | %s |" % (
                a, m["cases"], m["tp"], m["fp"], m["fn"], _fmt(m["precision"]), _fmt(m["recall"]),
                "n/a" if m["f1"]["value"] is None else "%.3f [%s]" % (m["f1"]["value"], "n/a" if not ci else "%.3f, %.3f" % (ci["low"], ci["high"])),
                _fmt(m["fpr_control_cases"]), _fmt(m["high_risk_recall"]), _fmt(m["location_only_recall"])))
        L.append("")
    L += ["## Differences (paired bootstrap 95%)", ""]
    for k, v in o["comparisons"].items():
        L.append("- %s: " % k + "; ".join("%s %s %s" % (m, "n/a" if not r["difference_ci95"] else "[%.3f, %.3f]" % (
            r["difference_ci95"]["low"], r["difference_ci95"]["high"]), r["statement"]) for m, r in v.items()))
    L += ["", "## Operations (not accuracy)", ""]
    for a, m in o["operations"].items():
        L.append("- %s: completion %s, refusals %d, timeouts %d, wall s %s, turns %s, cost USD %s, tokens %s, peak memory %s" % (
            a, _fmt(m["completion"]), m["refusals"], m["timeouts"], m["wall_seconds"], m["turns"], m["cost_usd"], m["tokens"], m["memory_peak_bytes"]))
    L += ["", "## Report quality (separate checklist, never mixed into accuracy)", ""]
    for a, q in o["report_quality"].items():
        L.append("- %s: findings %d; title %s; location %s; evidence %s; remediation %s; severity %s; declared CWE %s; report file %s; fallback runs %d; "
                 "language %s; secret value absent %s" % (a, q["findings"], _fmt(q["with_title"]), _fmt(q["with_location"]), _fmt(q["with_evidence"]),
                                                          _fmt(q["with_remediation"]), _fmt(q["with_severity"]), _fmt(q["with_declared_cwe"]),
                                                          _fmt(q["runs_with_report_file"]), q["adapter_fallback_runs"], q["report_language"],
                                                          q["secret_value_absent"]))
    L += ["", "Limits: author-written ground truth (not independently reviewed), small sample, one harness, one model. No superiority claim "
          "unless the interval above supports it.", ""]
    return "\n".join(L)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "freeze":
        print(freeze())
    elif cmd == "check":
        print(check_frozen())
    elif cmd == "score" and len(sys.argv) == 3:
        print(render(score(sys.argv[2])))
    else:
        raise SystemExit(__doc__)
