"""0.6.0 WP-R: the professional report presents the 0.6.0 outputs (analysis lenses, SDI evolution) from one model in five formats.

Facts are extracted from what each format shows (HTML and Markdown tables and lists, JSON, SARIF, PDF text where the platform can read it)
and compared with each other and between the English and Arabic models."""
import copy
import html as _h
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from alharazin_security import _io, audit, threatmodel
from alharazin_security import reportmodel as RM
from alharazin_security import reportrender as RR
from tests.test_report_formats import (ALLOWED_LATIN, GEN, RID, TEXT_FORMATS, _en_ui_strings, _visible, browser, docs, fdoc, fnd, lens_docs,
                                       rich_model)

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "v060", "reports", "app")
ISO = ("\u2066", "\u2069")


# ------------------------------------------------------------------------------------------------ fact extraction, one per format
def model_facts(m):
    lang, sd, ln = m["language"], m["security_drift"], m["lenses"]
    c = m["summary"]["counts"]
    nm = lambda v, s=False: RR._nm(v, lang, s) if v is not None else None
    return {"sev": dict(c["by_severity"]), "rem": dict(c["by_remediation"]), "findings": {f["id"]: f["severity"] for f in m["findings"]},
            "unchecked": len(m["coverage"]["unchecked_areas"]), "dep_gaps": [g["kind"] for g in ln["dependencies"]["gaps"]],
            "sdi": [nm(sd["baseline"]["value"]), nm(sd["current"]["value"]), nm(sd["delta"], True)],
            "evo": [nm(p["value"]) for p in sd.get("evolution") or []], "evo_delta": [nm(p["delta"], True) for p in sd.get("evolution") or []],
            "ai": [x["id"] for x in ln["ai_security"].get("candidates", [])], "inv": {x["id"]: x["status"] for x in ln["invariants"].get("results", [])},
            "hist": {k: n for k, n in (ln["history"].get("counts") or {}).items() if n}, "dr_blocking": ln["diff_review"].get("blocking", []),
            "tm_sha": ln["threat_model"].get("sha256"), "dom_nc": ln["domains"].get("not_covered", []),
            "infra_h": [x["id"] for x in ln["infrastructure"].get("hardening", [])], "infra_v": [x["id"] for x in ln["infrastructure"].get("vulnerabilities", [])]}


def _txt(s):
    s = _h.unescape(re.sub(r"<[^>]+>", " ", s))
    return " ".join(s.replace(ISO[0], "").replace(ISO[1], "").split())


def _inv(lang, keys):
    return {RM.label(lang, k): k for k in keys}


def html_facts(t, lang):
    L = RR.H[lang]
    tables = {}
    for cap, body in re.findall(r"<table><caption>(.*?)</caption>.*?<tbody>(.*?)</tbody></table>", t, flags=re.S):
        tables.setdefault(_txt(cap), [[_txt(c) for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", r, flags=re.S)]
                                      for r in re.findall(r"<tr>(.*?)</tr>", body, flags=re.S)])
    kv = {_txt(k): v for k, v in re.findall(r"<dt>(.*?)</dt><dd>(.*?)</dd>", t.split('id="s-lens"')[1].split('id="s10"')[0], flags=re.S)}
    sev, rem = _inv(lang, RM.SEVERITIES), _inv(lang, RM.REMEDIATIONS)
    find = {}
    for fid, body in re.findall(r'<article class="finding" id="f-([^"]+)">(.*?)</article>', t, flags=re.S):
        find[fid] = sev[_h.unescape(re.search(r'<span class="chip sev-[a-z]+"><span aria-hidden="true">[^<]*</span> ([^<]+)</span>', body).group(1))]
    unchecked = re.search(r"<h3>" + re.escape(RR.E(L["unchecked"])) + r'</h3><ul class="plain">(.*?)</ul>', t, flags=re.S)
    sdi = {r[0]: r[1] for r in tables[L["s10"]]}
    evo = tables.get(L["evolution"], [])
    yes = L["yes"]
    return {"sev": {sev[r[0].split(" ", 1)[1]]: int(r[1]) for r in tables[L["sev_dist"]]},
            "rem": {rem[r[0]]: int(r[1]) for r in tables[L["rem_dist"]]}, "findings": find,
            "unchecked": len(re.findall(r"<li>", unchecked.group(1))) if unchecked else 0,
            "dep_gaps": [r[0] for r in tables.get(L["dep_gaps"], [])],
            "sdi": [sdi[L["before"]], sdi[L["after"]], sdi[L["delta"]]],
            "evo": [r[2] for r in evo], "evo_delta": [r[4] if r[4][:1] in "+-0123456789" else None for r in evo],
            "ai": [r[0] for r in tables.get(L["ai_cand"] + " / " + L["ai_hard"], [])],
            "inv": {r[0]: _inv(lang, ("violated", "no_violation_found", "not_checkable"))[r[2]] for r in tables.get(L["inv_results"], [])},
            "hist": _count(_inv(lang, ("reintroduced", "guard_missing", "variant"))[r[0]] for r in tables.get(L["hist_items"], [])),
            "dr_blocking": [r[0] for r in tables.get(L["lens_diff_review"], []) if r[-1] == yes],
            "tm_sha": _txt(kv[L["sha256"]]) if L["sha256"] in kv else None,
            "dom_nc": _txt(kv[L["dom_not_covered"]]).split() if L["dom_not_covered"] in kv else [],
            "infra_h": [r[0] for r in tables.get(L["infra_hard"], [])], "infra_v": [r[0] for r in tables.get(L["infra_vuln"], [])]}


PROSE = ("title", "summary", "why", "reason", "range", "reviewer", "text", "label", "notes", "gaps", "limitations")


def _shape(o, key=""):
    """Language-independent content: prose (localized sentences, quoted engine text) becomes its length class; the rest stays exact."""
    if key in PROSE:
        return len(o) if isinstance(o, list) else bool(o)
    if isinstance(o, dict):
        return {k: _shape(v, k) for k, v in o.items()}
    if isinstance(o, list):
        return [_shape(x) for x in o]
    return o.strip("`") if isinstance(o, str) else o


def _count(xs):
    out = {}
    for x in xs:
        out[x] = out.get(x, 0) + 1
    return out


def md_facts(t, lang):
    L = RR.H[lang]
    cell = lambda s: s.strip().replace("`", "").replace("\\", "").replace(ISO[0], "").replace(ISO[1], "").strip()
    lines = t.split("\n")
    tables = []                          # (preceding non-empty line, header, rows)
    i = 0
    while i < len(lines):
        if lines[i].startswith("| ") and i + 1 < len(lines) and lines[i + 1].startswith("|---"):
            prev = next((lines[j] for j in range(i - 1, -1, -1) if lines[j].strip()), "")
            head = [cell(x) for x in lines[i].strip("|").split(" | ")]
            rows, i = [], i + 2
            while i < len(lines) and lines[i].startswith("| "):
                rows.append([cell(x) for x in re.split(r"(?<!\\) \| ", lines[i][2:-2])])
                i += 1
            tables.append((cell(prev.strip("*")), head, rows))
        i += 1
    by_cap = lambda cap: next((r for p, _, r in tables if p == cap), [])
    by_head = lambda h: next((r for _, hd, r in tables if hd == h), [])
    sev, rem = _inv(lang, RM.SEVERITIES), _inv(lang, RM.REMEDIATIONS)
    find, cur = {}, None
    for ln in t.split("## 5. ")[1].split("## 6. ")[0].split("\n"):
        mid = re.match(r"- \*\*" + re.escape(RR._md(L["id"])) + r":\*\* `([^`]+)`", ln)
        msev = re.match(r"- \*\*" + re.escape(RR._md(L["severity"])) + r":\*\* (.+)$", ln)
        if mid:
            cur = mid.group(1)
        elif msev and cur:
            find[cur] = sev[cell(msev.group(1))]
            cur = None
    un = t.split("**" + RR._md(L["unchecked"]) + "**")[1].split("\n\n")[1]
    sdi = {r[0]: r[1] for r in next(r for _, hd, r in tables if hd == [L["metric"], L["value"]] and any(x[0] == L["before"] for x in r))}
    evo = next((r for _, hd, r in tables if hd and hd[0] == L["scan"]), [])
    kvline = lambda k: next((cell(x.split(":** ", 1)[1]) for x in lines if x.startswith("- **" + RR._md(k) + ":** ")), None)
    return {"sev": {sev[r[0]]: int(r[1]) for r in by_head([L["severity"], L["count"]])},
            "rem": {rem[r[0]]: int(r[1]) for r in by_head([L["remediation"], L["count"]])}, "findings": find,
            "unchecked": len([x for x in un.split("\n") if x.startswith("- ")]),
            "dep_gaps": [r[0] for r in by_cap(L["dep_gaps"])], "sdi": [sdi[L["before"]], sdi[L["after"]], sdi[L["delta"]]],
            "evo": [r[2] for r in evo], "evo_delta": [r[4] if r[4][:1] in "+-0123456789" else None for r in evo],
            "ai": [r[0] for r in by_cap(L["ai_cand"] + " / " + L["ai_hard"])],
            "inv": {r[0]: _inv(lang, ("violated", "no_violation_found", "not_checkable"))[r[2]] for r in by_cap(L["inv_results"])},
            "hist": _count(_inv(lang, ("reintroduced", "guard_missing", "variant"))[r[0]] for r in by_cap(L["hist_items"])),
            "dr_blocking": [r[0] for r in by_cap(L["lens_diff_review"]) if r[-1] == L["yes"]],
            "tm_sha": kvline(L["sha256"]), "dom_nc": (kvline(L["dom_not_covered"]) or "").replace(RM.COMMA[lang].strip(), " ").split(),
            "infra_h": [r[0] for r in by_cap(L["infra_hard"])], "infra_v": [r[0] for r in by_cap(L["infra_vuln"])]}


def sarif_facts(t, lang):
    run = json.loads(t)["runs"][0]
    pr = run["properties"]
    m = {"language": lang, "summary": {"counts": pr["counts"]}, "findings": [], "coverage": pr["coverage"], "security_drift": pr["security_drift"],
         "lenses": pr["lenses"]}
    seen = {}
    for r in run["results"]:
        seen[r["properties"]["alharazin_finding_id"]] = r["properties"]["severity"]
    m["findings"] = [{"id": k, "severity": v} for k, v in seen.items()]
    return model_facts(m)


def pdf_text(path):
    """Text of a PDF through the system PDF framework (macOS only; None elsewhere). Read-only; nothing from the PDF is executed."""
    if sys.platform != "darwin" or not shutil.which("osascript"):
        return None
    js = ("ObjC.import('PDFKit');var d=$.PDFDocument.alloc.initWithURL($.NSURL.fileURLWithPath(" + json.dumps(path) + "));"
          "d.isNil()?'':(d.pageCount+'\\n'+d.string.js)")
    p = subprocess.run(["osascript", "-l", "JavaScript", "-e", js], capture_output=True, text=True, timeout=60)
    return p.stdout if p.returncode == 0 and p.stdout.strip() else None


class SameFactsInEveryFormat(unittest.TestCase):
    """Requirement 2: one model, five renderings, the same facts; the Arabic and English models carry the same facts."""
    @classmethod
    def setUpClass(cls):
        cls.m = {lang: rich_model(lang=lang) for lang in ("en", "ar")}
        cls.t = {lang: RR.render_texts(cls.m[lang], TEXT_FORMATS) for lang in ("en", "ar")}

    def test_facts_agree_across_html_markdown_json_sarif(self):
        for lang in ("en", "ar"):
            want = model_facts(self.m[lang])
            got = {"json": model_facts(json.loads(self.t[lang]["json"])), "html": html_facts(self.t[lang]["html"], lang),
                   "md": md_facts(self.t[lang]["md"], lang), "sarif": sarif_facts(self.t[lang]["sarif"], lang)}
            for fmt, f in got.items():
                for k in want:
                    with self.subTest(lang=lang, fmt=fmt, fact=k):
                        self.assertEqual(f[k], want[k])

    def test_facts_are_not_trivially_empty(self):
        f = model_facts(self.m["en"])
        self.assertEqual(len(f["evo"]), 4)
        self.assertEqual(f["evo_delta"][0], None)
        self.assertEqual(f["evo"][-2:], f["sdi"][:2])               # the evolution ends at the before/after block
        self.assertEqual(set(f["inv"].values()), {"violated", "no_violation_found", "not_checkable"})
        self.assertEqual(f["hist"], {"reintroduced": 1, "variant": 1})
        self.assertEqual(f["dr_blocking"], ["DR-001"])
        self.assertEqual(f["infra_h"], ["i2dock0008"])
        self.assertEqual(f["infra_v"], ["i1gha00007"])
        self.assertEqual(f["dep_gaps"], ["category_not_covered", "dependency_not_checked_private", "dependency_check_partial"])
        self.assertTrue(f["tm_sha"] and f["dom_nc"] and f["ai"])

    def test_arabic_and_english_models_carry_the_same_facts(self):
        en, ar = model_facts(self.m["en"]), model_facts(self.m["ar"])
        for k in en:
            if k in ("sdi", "evo", "evo_delta"):           # "not measured" is a localized word; numbers are identical
                self.assertEqual(json.dumps([x for x in en[k] if x and x[0] in "+-0123456789"]),
                                 json.dumps([x for x in ar[k] if x and x[0] in "+-0123456789"]))
            else:
                self.assertEqual(en[k], ar[k], k)
        self.assertEqual(_shape(self.m["en"]["lenses"]), _shape(self.m["ar"]["lenses"]))
        self.assertEqual(_shape(self.m["en"]["security_drift"]["evolution"]), _shape(self.m["ar"]["security_drift"]["evolution"]))

    def test_reverted_fix_counts_in_the_history_lens(self):
        h = {"schema": "sdi-history/1", "fixes": [{"commit": "a" * 40}], "candidates": [{"rule_id": "history-reverted-cwe-89", "severity": "HIGH",
             "cwe": "CWE-89", "file": "db.py", "line": 1, "title": "Security-fix commit aaaaaaaaaaaa was reverted (CWE-89)",
             "evidence": {"fix_commit": "a" * 40}}], "gaps": []}
        lens = RM.build_lenses("en", {"findings": []}, history=h)["history"]
        self.assertEqual(lens["counts"]["reintroduced"], 1)
        self.assertIn("reverted", lens["items"][0]["title"])

    def test_fingerprint_is_rendered_on_one_line(self):
        h = "5e" * 32
        self.assertIn('class="hash"', RR._code(h))
        self.assertNotIn("<wbr>", RR._code(h))
        self.assertNotIn('class="hash"', RR._code("not-a-hash/" + h))

    def test_pdf_carries_the_same_identifiers(self):
        if not browser():
            self.skipTest("no headless Chromium-family browser")
        for lang in ("en", "ar"):
            with tempfile.TemporaryDirectory() as d:
                r = RR.render_all(self.m[lang], d, ["pdf"])
                self.assertTrue(r["ok"], r)
                text = pdf_text(os.path.join(d, "alharazin-report.pdf"))
                if text is None:
                    self.skipTest("no system PDF text reader on this platform")
                flat = re.sub(r"\s+", "", text)
                f = model_facts(self.m[lang])
                for x in list(f["findings"]) + f["ai"] + list(f["inv"]) + f["dr_blocking"] + f["infra_h"] + f["infra_v"] + f["dom_nc"] + [f["tm_sha"]]:
                    with self.subTest(lang=lang, id=x):
                        self.assertIn(x, flat)
                for v in f["evo"]:
                    self.assertIn(v, flat)
                self.assertGreater(int(text.split("\n", 1)[0]), 5)


class LensPresentation(unittest.TestCase):
    def test_not_supplied_is_said_never_shown_clean(self):
        m = RM.build_model(docs()[0], lang="en", report_id=RID, generated_at=GEN)
        self.assertEqual({k for k, v in m["lenses"].items() if v["status"] == "not_supplied"}, set(RM.LENS_KEYS) - {"dependencies"})
        t = RR.render_texts(m, ["html", "md"])
        row = RM.label("en", "not_supplied")
        self.assertEqual(t["md"].count(f"| {RR._md(row)} | — |"), 7)
        self.assertNotIn("<h3>" + RR.H["en"]["lens_ai_security"], t["html"])
        self.assertNotIn("evolution", m["security_drift"])     # no evolution with two points or fewer

    def test_wrong_inputs_are_refused(self):
        cur = docs()[0]
        lk, _, _ = lens_docs()
        for name in ("recon", "history", "diff_review", "orchestration", "threat_review"):
            bad = dict(lk[name], schema="something-else/1", status="unknown")
            with self.subTest(name=name), self.assertRaises(RM.ReportError):
                RM.build_model(cur, **{name: bad})
        with self.assertRaises(RM.ReportError):       # demonstration lens input in an actual report
            RM.build_model(cur, history=dict(lk["history"], data_class="demonstration"))
        with self.assertRaises(RM.ReportError):       # an invalid series document
            RM.build_model(cur, series=[{"schema": "sdi-findings/1"}])

    def test_invariants_never_proven_and_hardening_apart(self):
        for lang in ("en", "ar"):
            m = rich_model(lang=lang)
            t = RR.render_texts(m, ["html", "md"])
            for fmt in ("html", "md"):
                vis = _visible(t[fmt], fmt).lower()
                self.assertNotIn("proven", vis)
                self.assertNotIn("verified independently", vis)
            L = RR.H[lang]
            hard = t["html"].split(RR.E(L["infra_hard"]))[1].split("</table>")[0]
            vuln = t["html"].split(RR.E(L["infra_vuln"]))[1].split("</table>")[0]
            self.assertIn("i2dock0008", hard)
            self.assertNotIn("i2dock0008", vuln)
            self.assertNotIn(RR.E(L["severity"]), hard)          # a hardening note has no severity column

    def test_arabic_rich_report_has_no_english_ui_text(self):
        m = rich_model(lang="ar", assessment_mode="standard", host_platform="claude-code")
        t = RR.render_texts(m, ["html", "md"])
        self.assertIn('dir="rtl"', t["html"])
        ui = _en_ui_strings()
        self.assertIn("Analysis lenses", ui)
        host = ("Query built from request data.", "Hard-coded credential in configuration.", "Order note rendered without escaping.",
                "Non-cryptographic random used for a reset code.", "Unpinned dependency.", "File path built from request data.", "Fixture project",
                "pull_request_target checks out the pull request head", "Container runs as root (no USER instruction)")
        for fmt in ("html", "md"):
            vis = _visible(t[fmt], fmt)
            for h in host:
                vis = vis.replace(h, " ")
            with self.subTest(fmt=fmt):
                self.assertEqual([s for s in ui if re.search(r"(?<![A-Za-z])" + re.escape(s) + r"(?![A-Za-z])", vis)], [])
                self.assertEqual(sorted({w for w in re.findall(r"[A-Za-z][A-Za-z0-9_.\-]*[A-Za-z0-9]|[A-Za-z]", vis)} - ALLOWED_LATIN), [])

    def test_sdi_evolution_not_comparable_step_has_no_delta(self):
        lk, _, _ = lens_docs()
        cur, base, _, _ = docs()
        lk["series"][1]["tools"][0]["version"] = "2.0.0"          # scanner version changed between scan 2 and the baseline
        m = RM.build_model(cur, baseline_doc=base, series=lk["series"], lang="en", report_id=RID, generated_at=GEN)
        evo = m["security_drift"]["evolution"]
        self.assertEqual([p["comparability"] for p in evo], ["start", "not_comparable", "not_comparable", "comparable"])
        self.assertEqual([p["delta"] is None for p in evo], [True, True, True, False])
        self.assertTrue(evo[2]["notes"])
        bad = copy.deepcopy(m)
        bad["security_drift"]["evolution"][2]["delta"] = 1.0
        self.assertTrue(any("evolution" in e for e in RM.validate_model(bad)))
        bad = copy.deepcopy(m)
        bad["security_drift"]["evolution"][-1]["value"] = 99.0
        self.assertTrue(any("evolution" in e for e in RM.validate_model(bad)))
        md = RR.render_texts(m, ["md"])["md"]
        self.assertIn("| " + RR._md(RM.label("en", "not_comparable")) + " |", md.split("### SDI evolution")[1])


class ClaimsAndRedaction(unittest.TestCase):
    NEW_H = [k for k in RR.H["en"] if k.startswith(("s_lens", "lens", "sum_", "note_", "dr_", "ai_", "infra_", "dom_", "dep_", "evo"))] + [
        "summary_col", "reviewer", "simulated", "blocking", "rconf", "rule", "owasp_llm", "fix_commit", "range", "fixes", "hist_items", "path", "sha256",
        "review_state", "stale", "unlisted", "section", "ref", "why", "tm_reason", "documents", "statements", "structured", "for_review", "gaps",
        "inv_results", "inv_result", "tool", "detail", "limitations_ai", "no_items", "evolution", "scan", "score", "reintroduced"]
    NEW_ENUM = ["provided", "not_supplied", "not_provided", "rejected", "too_large", "valid", "stale", "draft", "reviewed", "no_violation_found", "violated",
                "not_checkable", "vulnerability", "hardening", "reintroduced", "guard_missing", "variant", "incomplete", "start", "rc_high", "rc_medium", "rc_low"]

    def test_every_new_string_passes_the_claims_lint(self):
        for lang in ("en", "ar"):
            strings = [RR.H[lang][k] for k in self.NEW_H] + [RM.ENUM[lang][k] for k in self.NEW_ENUM] + [RM.T[lang]["point"]]
            self.assertEqual(len(strings), len(self.NEW_H) + len(self.NEW_ENUM) + 1)
            for s in strings:
                with self.subTest(lang=lang, s=s):
                    self.assertEqual(RM.lint_claims(s), [])
                    self.assertNotRegex(s.lower(), r"\b(secure|fixed|verified independently|proven)\b")
        for lang in ("en", "ar"):                # and the whole rendered rich report (render_texts lints every text format)
            RR.render_texts(rich_model(lang=lang), TEXT_FORMATS)

    def test_quoted_input_text_is_not_judged_as_a_claim(self):
        lk, _, _ = lens_docs()
        lk["history"]["candidates"][0]["title"] = "Secure flag missing; guaranteed reachable"
        m = RM.build_model(docs()[0], report_id=RID, generated_at=GEN, history=lk["history"])
        self.assertTrue(RM.lint_claims(json.dumps(m)))
        self.assertEqual(RM.lint_claims(json.dumps(RM.lint_copy(m))), [])
        RR.render_texts(m, TEXT_FORMATS)

    def test_synthetic_secret_home_path_and_host_in_every_new_input(self):
        secret = "ghp_" + "Zq7" * 12
        host = "orchard-build-7.example-lan"
        home = os.path.expanduser("~") + "/work/bakery/app.py"
        taint = f"token={secret} at {home} on {host}"
        lk, infra_f, gaps = lens_docs()
        ai = lk["recon"]["ai_analysis"]["candidates"][0]
        ai.update(title=taint, file=home)
        lk["recon"]["ai_analysis"]["limitations"].append(taint)
        lk["recon"]["stated_invariants"]["assertions"]["results"][0]["summary"] = taint
        lk["recon"]["stated_invariants"]["gaps"][0]["why"] = taint
        lk["recon"]["infra_checks"]["findings"][0]["message"] = taint
        lk["threat_review"].update(path=home, stale=[{"section": "entry_points", "id": "EP1", "ref": home, "why": taint}])
        lk["history"]["candidates"][0].update(title=taint, file=home)
        lk["history"]["gaps"].append(taint)
        lk["history"]["range"] = f"{host}..HEAD"
        lk["diff_review"]["findings"][0].update(title=taint, file=home)
        lk["diff_review"]["gaps"].append(taint)
        lk["diff_review"]["reviewer"]["state"] = taint
        gaps[0]["reason"] = taint
        cur = docs()[0]
        cur["coverage_gaps"] += gaps
        for lang in ("en", "ar"):
            m = RM.build_model(cur, lang=lang, report_id=RID, generated_at=GEN, identifiers=[host], **lk)
            dump = json.dumps(m, ensure_ascii=False)
            self.assertIn("[REDACTED:credential]", dump)
            self.assertIn("[REDACTED:path]", dump)
            self.assertIn("[REDACTED:identifier]", dump)
            t = RR.render_texts(m, TEXT_FORMATS, identifiers=[host])
            for fmt, text in t.items():
                for bad in (secret, home, os.path.expanduser("~"), host, "orchard-build-7"):
                    with self.subTest(lang=lang, fmt=fmt, bad=bad[:12]):
                        self.assertNotIn(bad, text)
            if browser():
                with tempfile.TemporaryDirectory() as d:
                    self.assertTrue(RR.render_all(m, d, ["pdf"], identifiers=[host])["ok"])
        raw = copy.deepcopy(RM.build_model(cur, report_id=RID, generated_at=GEN, identifiers=[host], **lk))
        raw["lenses"]["history"]["items"][0]["title"] = taint                    # a model edited after redaction is refused, never rendered
        with self.assertRaises(RM.ReportError):
            RR.render_texts(raw, TEXT_FORMATS, identifiers=[host])


class RealEngineOutputs(unittest.TestCase):
    """The lenses read what the engine writes: recon and threat-model review on a project-owned fixture, through the `report` CLI."""
    def test_recon_and_threat_model_review_through_the_cli(self):
        from alharazin_security import cli
        with tempfile.TemporaryDirectory() as d:
            arch = audit.recon(FIX)
            _io.jdump(arch, os.path.join(d, "architecture.json"))
            _io.jdump(threatmodel.review(FIX), os.path.join(d, "tm.json"))
            _io.jdump(fdoc([fnd("r1shell0001", cwe="CWE-78", file="app/assistant.py", line=12, rule="py.shell", msg="Shell call with model text.")]),
                      os.path.join(d, "f.json"))
            out = os.path.join(d, "out")
            rc = cli.main(["report", "--findings", os.path.join(d, "f.json"), "--recon", os.path.join(d, "architecture.json"),
                           "--threat-model-review", os.path.join(d, "tm.json"), "--out", out, "--formats", "json,md"])
            self.assertEqual(rc, 0)
            m = _io.jload(os.path.join(out, "alharazin-report.json"), encoding="utf-8")
            ln = m["lenses"]
            self.assertEqual(ln["ai_security"]["counts"]["candidates"], arch["ai_analysis"]["counts"]["candidates"])
            self.assertEqual([x["rule_id"] for x in ln["ai_security"]["candidates"]], ["ai-output-command"])
            self.assertEqual(ln["invariants"]["counts"]["violated"], arch["stated_invariants"]["coverage"]["violated"])
            self.assertEqual(ln["threat_model"]["status"], "stale")
            self.assertEqual(ln["threat_model"]["review_state"], "draft")
            self.assertEqual(ln["threat_model"]["stale"][0]["ref"], "app/legacy_export.py:3")
            self.assertEqual(len(ln["infrastructure"]["hardening"]), arch["infra_checks"]["kinds"]["hardening"])
            self.assertEqual(ln["history"]["status"], "not_supplied")
            md = _io.oread(os.path.join(out, "alharazin-report.md"), encoding="utf-8")
            self.assertIn("## 10. Analysis lenses", md)
            self.assertIn("## 13. Appendix", md)
            bad = os.path.join(d, "bad.json")
            _io.jdump({"schema": "nope"}, bad)
            self.assertEqual(cli.main(["report", "--findings", os.path.join(d, "f.json"), "--history", bad, "--out", os.path.join(d, "o2")]), 2)
            self.assertFalse(os.path.exists(os.path.join(d, "o2")))


if __name__ == "__main__":
    unittest.main()
