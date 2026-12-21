"""`alharazin-security scan`: run the installed scanners, merge their output into one findings document."""
from __future__ import annotations

import datetime
import json
import os
import subprocess
import tempfile
from typing import Dict, List, Optional

from . import __version__
from .adapters import REGISTRY, DEFAULT_TOOLS, BUILTIN_TOOLS
from .asvs import coverage, render_markdown as asvs_md
from .findings import normalize_path, make_id, SCHEMA, CATEGORIES, LIMITATION_GAPS, SCAN_CATEGORIES, apply_triage, corroborate, load_triage, tree_hash, validate
from . import deps
from .standards import owasp_name
from . import _io, safegit

STATIC_GAPS = LIMITATION_GAPS


def _git_head(src: str) -> str:
    """HEAD sha with ' (dirty)' when the tree has changes outside sdi-drift-out/; '' when not a git repo (NAT-R2-01)."""
    from .provenance import git_head
    sha, dirty = git_head(src)
    return (sha + (" (dirty)" if dirty else "")) if sha else ""


def _git_dirty(src: str):
    """True/False dirty state of the enclosing repo, ignoring Alharazin Security's own output dir; None when unknown (NAT-R2-01)."""
    from .provenance import git_head
    return git_head(src)[1]


def git_toplevel(src: str) -> str:
    """Real path of the enclosing git repository root, or '' when src is not inside one."""
    try:
        r = safegit.run(["rev-parse", "--show-toplevel"], src, capture_output=True, text=True, timeout=20)
        return os.path.realpath(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def scan_prefix(src: str, repo_root: str) -> str:
    """Directory of `src` relative to the repo root ('' when equal or when src is not inside it)."""
    rel = os.path.relpath(os.path.realpath(src), repo_root).replace(os.sep, "/")
    return "" if rel == "." or rel.startswith("..") else rel


_IAC_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}


def iac_inventory(src: str) -> Dict[str, List[str]]:
    """Infrastructure-as-code files present in the tree, by kind. Used to say whether IaC was actually covered:
    a scanner that ran successfully on a tree whose IaC files it cannot read is not coverage."""
    inv: Dict[str, List[str]] = {"dockerfile": [], "terraform": [], "kubernetes_or_compose_yaml": []}
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in _IAC_SKIP]
        for fn in files:
            rel = os.path.relpath(os.path.join(root, fn), src)
            low = fn.lower()
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                inv["dockerfile"].append(rel)
            elif low.endswith(".tf"):
                inv["terraform"].append(rel)
            elif low.endswith((".yml", ".yaml")):
                try:
                    with _io.open_regular(os.path.join(root, fn), "r", encoding="utf-8", errors="ignore") as fh:   # D-Q2: never a FIFO
                        head = fh.read(4000)
                except OSError:
                    continue
                if "apiVersion:" in head and "kind:" in head or "services:" in head:
                    inv["kubernetes_or_compose_yaml"].append(rel)
    return {k: sorted(v) for k, v in inv.items() if v}


def scan(src: str, tools: Optional[List[str]] = None, opts: Optional[dict] = None, require: Optional[List[str]] = None,
         triage_path: Optional[str] = None, timeout: int = 900, repo_root: Optional[str] = None, raw_dir: Optional[str] = None) -> dict:
    src = os.path.abspath(src)
    if not os.path.isdir(src):
        raise ValueError(f"{src} is not a directory")
    names = tools or DEFAULT_TOOLS
    unknown = [n for n in names if n not in REGISTRY]
    if unknown:
        raise ValueError("unknown tool(s): " + ", ".join(unknown) + ". Known: " + ", ".join(sorted(REGISTRY)))
    root = os.path.realpath(repo_root) if repo_root else (git_toplevel(src) or os.path.realpath(src))
    runs, findings, partial = [], [], []
    # per-package registry privacy (row 22), decided once before any dependency tool can send a package name anywhere
    priv = deps.privacy(src) if any(n in deps.SENDING_TOOLS for n in names) else None
    with tempfile.TemporaryDirectory() as wd:
        for n in names:
            ad = REGISTRY[n](opts)
            ad.repo_root = root          # Semgrep looks for the repository's own .semgrep.yml here
            ad.privacy = priv
            r, f = ad.run(src, wd, timeout)
            runs.append(r)
            findings += f
            if r.status == "ok":
                partial += [{"kind": "dependency_check_partial", "tool": r.tool, "category": r.category,
                             "reason": f"the tool finished but reported an error, so some packages may not have been checked: {m}"}
                            for m in getattr(ad, "partial_errors", [])]
            for raw_name in sorted(x for x in os.listdir(wd) if x.startswith(n) and x.endswith(".out")):   # e.g. semgrep-repo-config.out
                raw = os.path.join(wd, raw_name)
                if raw_dir and os.path.isfile(raw) and not os.path.islink(raw):   # raw observations are preserved verbatim, never edited
                    _refuse_symlinked_dir(raw_dir)
                    os.makedirs(raw_dir, exist_ok=True)
                    with open(raw, "rb") as fh:
                        _io.nofollow_write(fh.read().decode("utf-8", "replace"), os.path.join(raw_dir, raw_name[:-4] + ".json"))
    findings = deps.enrich(deps.group(findings, make_id), src)
    for f in findings:   # D-Q12: say direct or transitive where the record is read, and why it has no line; a line is never invented
        rel = f.evidence.get("relationship") if f.category == "dependencies" else None
        if rel:
            f.evidence["dependency_scope"] = rel
            if not f.line:
                f.evidence["location_note"] = (f"file-level record: the scanner reports the resolved {rel} package for {f.file}, not a manifest "
                                               "line, so there is no line number (line 0 means none)")
                f.message += f" ({rel} dependency; file-level, no manifest line)"
    corroborate(findings)
    if triage_path:
        apply_triage(findings, load_triage(triage_path))
    # canonical paths: scanners report paths relative to the scanned directory; rewrite them relative to the repository root so findings from
    # different tools and from a manual audit compare. A scan of a subdirectory records its prefix. IDs are unchanged (they were computed
    # from scan-relative paths and stay stable when the same scope is rescanned).
    prefix = scan_prefix(src, root)
    if prefix:
        for f in findings:
            f.file = normalize_path(prefix + "/" + f.file)
    gaps = []
    for r in runs:
        if r.status != "ok":
            gaps.append({"kind": "tool_" + r.status, "tool": r.tool, "category": r.category, "reason": r.note})
    for c in SCAN_CATEGORIES:
        if not any(r.category == c and r.status == "ok" for r in runs):
            gaps.append({"kind": "category_not_covered", "category": c, "reason": f"no {c} scanner ran successfully"})
    iac = iac_inventory(src)
    iac_ok = [r.tool for r in runs if r.category == "iac" and r.status == "ok"]
    if iac and not iac_ok:
        gaps.append({"kind": "iac_present_not_scanned", "category": "iac",
                     "reason": "IaC files present (" + ", ".join(f"{k}: {len(v)}" for k, v in iac.items()) + ") but no IaC scanner ran successfully"})
    elif iac and all(t in BUILTIN_TOOLS for t in iac_ok):
        gaps.append({"kind": "iac_builtin_only", "category": "iac",
                     "reason": "IaC files were checked only by the built-in lexical rules (" + ", ".join(iac_ok) + "); no external IaC scanner "
                               "(hadolint, trivy) ran, so their rule sets are not covered"})
    gaps += deps.privacy_gaps(priv) + partial
    gaps += [{"kind": "limitation", "reason": g} for g in STATIC_GAPS]
    live = [f for f in findings if f.verdict != "rejected"]
    metrics = {"total": len(live), "rejected": len(findings) - len(live), "by_category": {}, "by_tool": {}, "owasp_top10_2021": {}, "cwe_top25_2025_hits": 0}
    for c in CATEGORIES:
        sel = [f for f in live if f.category == c]
        metrics["by_category"][c] = {"count": len(sel), **{s: sum(1 for f in sel if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}}
    for r in runs:
        metrics["by_tool"][r.tool] = r.finding_count
    for f in live:
        for cat in f.owasp_top10_2021:
            metrics["owasp_top10_2021"][cat] = metrics["owasp_top10_2021"].get(cat, 0) + 1
        metrics["cwe_top25_2025_hits"] += 1 if f.cwe_top25_2025 else 0
    order_idx = {n: i for i, n in enumerate(names)}
    # unique issues: a finding two tools both report counts once (the earlier tool in the requested order keeps it)
    metrics["unique_issues"] = sum(1 for f in live if not any(order_idx.get(t, 99) < order_idx.get(f.tool, 99) for t in f.corroborated_by))
    metrics["iac_files_present"] = {k: len(v) for k, v in iac.items()}
    metrics["corroborated"] = sum(1 for f in live if f.corroborated_by)
    metrics["dependencies"] = deps.summary([f.to_dict() for f in live])
    if priv is not None:
        # an error of a dependency check is an explicit "incomplete", never a silent zero (row 22, upstream 6ca99d4)
        dep_runs = [r for r in runs if r.category == "dependencies"]
        why = [f"{r.tool}: {r.status}: {r.note}" for r in dep_runs if r.status == "failed" or r.note.startswith("withheld")]
        why += [g["reason"] for g in gaps if str(g.get("kind", "")).startswith("dependency_")]
        if not any(r.status == "ok" for r in dep_runs):
            why.insert(0, "no dependency scanner ran successfully")
        metrics["dependencies"]["check"] = {"status": "incomplete" if why else "complete", "reasons": why[:40],
                                            "privacy_mode": "restricted" if priv["restricted"] else "full",
                                            "packages_not_sent_private": sum(1 for e in priv["packages"] if e["private"])}
    doc = {
        "schema": SCHEMA,
        "run": {"sdi_drift": __version__, "target": src, "source_ref": _git_head(src), "source_dirty": _git_dirty(src), "input_hash": tree_hash(src),
                "repo_root": root, "scan_root": prefix or ".", "paths": "relative to repo_root",
                "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "tools_requested": names},
        "tools": [r.__dict__ for r in runs],
        "findings": [f.to_dict() for f in findings],
        "coverage_gaps": gaps,
        "metrics": metrics,
    }
    errs = validate(doc)
    if errs:
        raise RuntimeError("internal error: produced an invalid findings document: " + "; ".join(errs[:3]))
    missing = [n for n in (require or []) if not any(t["tool"] == n and t["status"] == "ok" for t in doc["tools"])]
    doc["run"]["required_missing"] = missing
    return doc


def _input_ref_display(r: dict) -> str:
    """Source ref of one input run for the provenance table: SHA with '(dirty)', or an explicit unknown, never blank."""
    ref = str(r.get("source_ref") or "")
    if ref:
        return ref
    if r.get("target") or r.get("input_hash"):
        return "unknown (not a git repository)"
    return "provenance missing"


def _line(v) -> str:
    """Render an untrusted field as ONE line in a Markdown report (TR-5): line breaks are shown as
    symbols, never emitted, so a finding field cannot forge headings, list items or table rows.
    Content is kept visible, never dropped."""
    return str(v).replace("\r", "\u2424").replace("\n", "\u240a")


def render_report(doc: dict, asvs: Optional[dict] = None) -> str:
    m = doc["metrics"]
    run = doc["run"]
    if run.get("merged"):
        # NAT-R2-01: a merged report shows what every input run actually ran against; nothing is shown as 'merged / n/a'.
        out = ["# Alharazin Security scan report", "", "## Provenance of merged inputs", "",
               "| Input | Target | Source ref | Input hash | Scan scope |", "|---|---|---|---|---|"]
        for i, r in enumerate(run.get("input_runs") or []):
            if not isinstance(r, dict) or not (r.get("target") or r.get("source_ref") or r.get("input_hash")):
                out.append(f"| input {i + 1} | provenance missing | provenance missing | provenance missing | provenance missing |")
                continue
            scope = r.get("scan_root") or "."
            out.append(f"| {_line(r.get('sdi_drift') or f'input {i + 1}')} | `{_line(r.get('target', ''))}` | `{_line(_input_ref_display(r))}` | `{_line(r.get('input_hash') or 'n/a')}` | `{_line(scope)}` |")
        out += ["", f"Merged at: {run.get('started_at', 'unknown')}. Inputs: {', '.join(str(x) for x in run.get('inputs', []))}.", ""]
    else:
        ref = run.get("source_ref") or "unknown (not a git repository)"
        out = ["# Alharazin Security scan report", "",
               f"Target: `{_line(run.get('target', 'merged'))}`  source ref: `{_line(ref)}`  input hash: `{_line(run.get('input_hash', 'n/a'))}`  scan scope: `{_line(run.get('scan_root', '.'))}`", ""]
    out += ["## What ran", "", "| Tool | Category | Status | Version | Findings | Note |", "|---|---|---|---|---|---|"]
    for t in doc["tools"]:
        out.append(f"| {_line(t['tool'])} | {_line(t['category'])} | {_line(t['status'])} | {_line(t['version'])} | {t['finding_count']} | {_line(t['note'][:80])} |")
    out += ["", "## Findings by category (kept separate on purpose)", "", "| Category | Total | Critical | High | Medium | Low |", "|---|---|---|---|---|---|"]
    for c, v in m["by_category"].items():
        out.append(f"| {c} | {v['count']} | {v['CRITICAL']} | {v['HIGH']} | {v['MEDIUM']} | {v['LOW']} |")
    out += ["", f"Distinct issues after merging duplicates across tools: {m['unique_issues']} (of {m['total']} raw findings). Corroborated by a second tool: {m['corroborated']}. Rejected by triage: {m['rejected']}. In the 2025 CWE Top 25: {m['cwe_top25_2025_hits']}.", "",
            "## OWASP Top 10:2021 tags (a reading aid, not an assessment)", ""]
    for cat in sorted(m["owasp_top10_2021"]):
        out.append(f"- {cat} {owasp_name(cat)}: {m['owasp_top10_2021'][cat]}")
    if not m["owasp_top10_2021"]:
        out.append("- no tagged findings")
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    live = sorted([f for f in doc["findings"] if f["verdict"] != "rejected"], key=lambda x: (order[x["severity"]], x["file"], x["line"]))
    dep = [f for f in live if f.get("category") == "dependencies"]
    hard_all = [f for f in live if (f.get("evidence") or {}).get("kind") == "hardening" and f not in dep]
    red = [f for f in hard_all if ((f.get("evidence") or {}).get("redundancy") or {}).get("redundant")]
    hard = [f for f in hard_all if f not in red]
    for title, group in (("## Findings", [f for f in live if f not in hard_all and f not in dep]),
                         (f"## Hardening notes, not vulnerabilities ({len(hard)})", hard),
                         (f"## Hardening notes the existing control appears to cover ({len(red)})", red)):
        if group or title == "## Findings":
            out += ["", title, ""] + (["Severity is how bad a record would be if real; confidence is how sure its source is. Neither confirms it.", ""]
                                   if title == "## Findings" and group else [])
        if group is hard and hard:
            out += ["A missing recommended control the auditor classified as hardening. Kept and listed; never confirmed as a vulnerability.", ""]
        if group is red and red:
            out += ["The control these notes ask for was found already in place (explicit or framework default, no exemption covering it; "
                    "lexical evidence below). Check before acting; nothing was removed.", ""]
        for f in group[:100]:
            also = f" (also {', '.join(f['corroborated_by'])})" if f["corroborated_by"] else ""
            conf = (f.get("evidence") or {}).get("confidence")
            sev = f"{_line(f['severity'])}, confidence {_line(conf)}" if conf else _line(f["severity"])
            out.append(f"- [{sev}] {_line(f['cwe'])} `{_line(f['file'])}:{f['line']}` {_line(f['tool'])}/{_line(f['rule_id'].split('.')[-1])}{_line(also)}: {_line(f['message'][:110])}")
            vl = ((f.get("evidence") or {}).get("variant_leads") or {}).get("leads") or []
            if vl:
                out.append("  - same sink also at (review leads, not findings): " + ", ".join(f"`{_line(x['file'])}:{x['line']}`" for x in vl[:5]))
            rd = (f.get("evidence") or {}).get("redundancy") or {}
            if group is red and rd.get("control_evidence"):
                e0 = rd["control_evidence"][0]
                out.append(f"  - {_line(rd['control'])} {_line(rd['control_state'])} at `{_line(e0['file'])}:{e0['line']}` ({_line(e0['framework'])})")
    if dep:
        out += ["", render_dependencies(dep)]
    raw = doc.get("raw_signals") or []
    if raw:
        out += ["", f"## Raw scanner signals not promoted to findings ({len(raw)})", "",
                "Kept for review, with the context rule that decided each one (alharazin_security/triage.py). None is deleted; none is a finding.", ""]
        for r in sorted(raw, key=lambda x: (x.get("file", ""), x.get("line", 0)))[:200]:
            t = r.get("triage") or {}
            out.append(f"- `{_line(r.get('file', ''))}:{r.get('line', 0)}` {_line(r.get('tool', ''))}/{_line(str(r.get('rule_id', '')).split('.')[-1])} {_line(r.get('cwe', ''))}: "
                       f"{_line(t.get('rule', ''))}: {_line(t.get('reason', '')[:140])}")
    chk = (m.get("dependencies") or {}).get("check") or {}
    if chk.get("status") == "incomplete":
        out += ["", "## Dependency check incomplete", "",
                "Few or no dependency advisories here is NOT evidence that the dependencies have no known vulnerabilities. Not checked:", ""]
        out += [f"- {_line(r)}" for r in chk.get("reasons", [])[:20]]
    out += ["", "## Coverage gaps", ""]
    out += [f"- {_line(g.get('tool', g.get('category', '')))} {_line(g['kind'])}: {_line(g['reason'])}".replace("-  ", "- ") for g in doc["coverage_gaps"]]
    if asvs:
        out += ["", asvs_md(asvs)]
    out += ["", "Every finding is `needs_validation` unless a reproducing test is recorded. This report makes no security or compliance claim.", ""]
    return "\n".join(out)


def render_dependencies(dep: List[dict]) -> str:
    """Dependency advisories, direct and transitive kept apart. One line per package, resolved version and file; every advisory stays in
    findings.json (evidence.observations). Applicability is not reachability, and neither is a confirmed exploitable vulnerability."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    n_adv = sum(int((f.get("evidence") or {}).get("advisory_count") or 1) for f in dep)
    out = [f"## Dependency advisories ({len(dep)} package records, {n_adv} advisory observations)", "",
           "Each line is a resolved package version inside an advisory's affected range. Reachability was not analysed and nothing here is "
           "confirmed exploitable. Every advisory is kept in findings.json under evidence.observations.", ""]
    for rel in ("direct", "transitive", "unknown"):
        sel = sorted([f for f in dep if ((f.get("evidence") or {}).get("relationship") or "unknown") == rel],
                     key=lambda x: (order.get(x["severity"], 9), x["file"], (x.get("evidence") or {}).get("package", "")))
        if not sel:
            continue
        out += [f"### {rel.capitalize()} dependencies ({len(sel)})", "", "| Package | Version | Advisories | Strongest | Upgrade to (from range data) | File | Path or basis |",
                "|---|---|---|---|---|---|---|"]
        for f in sel[:200]:
            e = f.get("evidence") or {}
            paths = e.get("dependency_paths") or []
            how = " > ".join(paths[0]) if paths else (e.get("relationship_basis") or "")
            fixed = e.get("upgrade_to") or ""
            if fixed and e.get("observations_without_fix_data"):
                fixed += f" ({e['observations_without_fix_data']} without fix data)"
            out.append(f"| {_line(e.get('package', ''))} | {_line(e.get('version', ''))} | {e.get('advisory_count', 1)} | {_line(f['severity'])} "
                       f"{_line(f['rule_id'])} | {_line(fixed) or 'n/a'} | `{_line(f['file'])}` | {_line(how[:160])} |")
        out.append("")
    return "\n".join(out)


def _refuse_symlinked_dir(out_dir: str) -> None:
    """RR-2: no component of a relative output directory (below the working directory) and not the directory itself may be a symlink, so a
    checkout cannot redirect report writes outside the intended folder."""
    ap = os.path.abspath(out_dir)
    cwd = os.path.abspath(os.getcwd())
    comps = os.path.relpath(ap, cwd).split(os.sep) if not os.path.isabs(out_dir) and not os.path.relpath(ap, cwd).startswith("..") else []
    cur = cwd
    for c in comps:
        cur = os.path.join(cur, c)
        if os.path.islink(cur):
            raise ValueError(f"output path contains a symlink, refusing to write through it: {cur}")
    if os.path.islink(ap):
        raise ValueError(f"output directory is a symlink, refusing to write through it: {ap}")


def write_outputs(doc: dict, out_dir: str) -> Dict[str, str]:
    from .findings import trusted_view
    doc = trusted_view(doc)  # a document not verified in this process cannot re-emit `confirmed`
    _refuse_symlinked_dir(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    _refuse_symlinked_dir(out_dir)
    asvs = coverage(doc)
    paths = {"findings": os.path.join(out_dir, "findings.json"), "report": os.path.join(out_dir, "REPORT.md"), "asvs": os.path.join(out_dir, "asvs-coverage.json"),
             "asvs_5_0_0": os.path.join(out_dir, "asvs-5.0.0-coverage.json")}
    _io.nofollow_write(json.dumps(doc, indent=2), paths["findings"])
    _io.nofollow_write(render_report(doc, asvs), paths["report"])
    _io.nofollow_write(json.dumps(asvs, indent=1), paths["asvs"])
    _io.nofollow_write(json.dumps(coverage(doc, "5.0.0"), indent=1), paths["asvs_5_0_0"])
    return paths
