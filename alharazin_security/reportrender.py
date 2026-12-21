"""Projections of one canonical alharazin-report/1 model (reportmodel) to HTML, PDF, Markdown, JSON and SARIF, plus the `report` CLI command.
Renderers only present the model: every number comes from model['summary']['counts'] (derive_counts) or the SDI block, never recomputed.
Before anything is written, every text output is linted for forbidden claims and re-checked for leaks; a failure writes nothing.
PDF is printed from the same HTML by a headless Chromium-family browser; without one, PDF generation fails loudly (status recorded)."""
from __future__ import annotations

import hashlib
import html as _html
import json
import os
import re
import shutil
import subprocess  # nosec B404 - runs only a located local browser binary with a fixed argument list (no shell)
import sys
import tempfile
import zlib
from typing import Dict, Iterable, List, Optional
from urllib.parse import quote

from . import _io
from .reportmodel import (ENUM, LENS_KEYS, SEVERITIES, CONFIDENCES, REMEDIATIONS, T, COMMA, SEMI, Redactor, ReportError, finalize, label, conf_label,
                          lint_claims, lint_copy,
                          validate_model, build_model, distrust, git_ref, mode_from, project_version_from, read_data_file)

FORMATS = ("html", "pdf", "md", "json", "sarif")
E = _html.escape
H = {
    "en": {"s2": "Executive summary", "s3": "Assessment scope", "s4": "Findings overview", "s5": "Findings detail", "s6": "Remediation summary",
           "s7": "Verification", "s8": "Unresolved findings", "s9": "Coverage and limitations", "s10": "Security Drift Index (SDI)",
           "s11": "Prioritized recommendations", "s12": "Appendix", "project": "Project", "date": "Date", "data_class": "Data class",
           "report_id": "Report ID", "completion": "Completion status", "generated": "Generated", "project_version": "Project version",
           "repo_ref": "Repository ref", "baseline_ref": "Baseline ref", "authorized": "Authorized scope", "excluded": "Excluded scope",
           "mode": "Assessment mode", "host": "Host platform", "none": "none", "not_recorded": "not recorded", "sev_dist": "Findings by severity",
           "conf_dist": "Findings by confidence", "rem_dist": "Findings by remediation state", "count": "Count", "severity": "Severity",
           "confidence": "Confidence", "status": "Status", "id": "ID", "title": "Title", "location": "Location", "evidence": "Evidence",
           "remediation": "Remediation status", "verification": "Scoped verification", "category": "Category", "kind": "Kind", "cwe": "CWE", "evidence_status": "Evidence status",
           "evidence_refs": "Evidence references", "locations": "Locations", "description": "Description", "impact": "Impact",
           "correction": "Recommended correction", "approval": "Approval scope", "changed": "Changed locations", "notes": "Notes",
           "ver_scope": "Verification scope", "scanners": "Scanners", "tests": "Tests", "human": "Human review required", "yes": "yes", "no": "no",
           "drift": "Drift state", "no_verification": "No repair-gate or verification check was run in this assessment.",
           "gates": "Repair-gate results", "target": "Target", "result": "Result", "matched": "Applied to",
           "units": "Coverage units", "units_total": "Total", "units_completed": "Completed", "units_failed": "Failed",
           "units_skipped": "Skipped or deferred", "scanner": "Scanner", "version": "Version", "scope": "Scope", "checked": "Checked areas",
           "unchecked": "Unchecked areas", "limitations": "Limitations", "isolation": "Isolation", "iso_mode": "Mode", "iso_class": "Classification",
           "metric": "Metric", "value": "Value", "before": "Before (weighted score)", "after": "After (weighted score)", "delta": "Delta (SDI)",
           "new": "New", "persistent": "Persistent", "absent": "Absent under scanner", "comparability": "Comparability",
           "no_recs": "No recommendations: there are no unresolved findings in this scoped assessment.", "effort": "Effort", "findings": "Findings",
           "methodology": "Methodology", "evidence_index": "Evidence index", "glossary": "Glossary", "redaction": "Redaction",
           "redaction_stmt": "Redaction was applied before rendering (rules {v}); {n} field(s) redacted. Credentials, absolute local paths, local user and "
                             "host names, e-mail addresses and phone numbers are replaced by [REDACTED:kind].",
           "no_evidence": "No evidence records are referenced.", "chart_empty": "All counts are zero; no chart is shown.",
           "top": "Top priorities", "skip": "Skip to the executive summary", "report": "Report", "page": "Page",
           "pdf_note": "The PDF is a visual export of this HTML report; HTML and Markdown are the accessible reading formats.",
           "sdi_chart": "Weighted score before and after", "same_numbers": "chart; the table holds the same numbers", "finding_count": "Findings counted", "sarif_note":
           "SARIF is a findings interchange projection of the canonical report; it does not imply broader assurance than that report.",
           "sdi_inputs": "SDI method inputs", "formula": "Formula", "multiplier": "Severity multiplier", "weight": "CWE weight",
           "other_cwe": "Any other CWE (default weight)", "units_chart": "Coverage units by state",
           "overview": "Executive summary: key figures", "ov_total": "Total findings", "ov_corrected": "Absent under scanner after repair (scoped)",
           "ov_unresolved": "Unresolved (open, approved for repair or unverified repair claim)", "ov_fp": "False positives",
           "ov_confirmed": "Confirmed (documented evidence)", "ov_completeness": "Assessment completeness",
           "ov_sdi": "Before/after comparison (SDI)",
           # 0.6.0 analysis lenses
           "s_lens": "Analysis lenses", "lens_overview": "Analysis lenses: inputs and status", "lens": "Lens", "summary_col": "Summary",
           "lens_diff_review": "Change review", "lens_ai_security": "AI and agent security", "lens_infrastructure": "Infrastructure",
           "lens_history": "History lens", "lens_threat_model": "Threat model", "lens_invariants": "Stated invariants",
           "lens_domains": "Security domains", "lens_dependencies": "Dependency checks",
           "sum_kinds": "{c} vulnerability candidate(s), {h} hardening note(s)", "sum_dr": "{n} candidate(s), {b} blocking; review status: {s}",
           "sum_hist": "{r} reintroduced, {g} guard missing, {v} variant(s)", "sum_tm": "{s}; {n} stale reference(s)",
           "sum_inv": "{v} violated, {n} no violation found, {x} not checkable", "sum_dom": "{c} of {t} domains covered",
           "sum_dep": "{g} gap(s), {s} scanner(s)",
           "note_dr": "A model review plus lexical lenses of one change. It is not a human review, nothing in it is confirmed, and a pass does not "
                      "show that the change is free of defects.",
           "note_ai": "AI and agent results are single-file heuristic candidates that need validation; a missing item is not evidence that none exists.",
           "note_infra": "Hardening notes are missing optional protections and are listed apart from vulnerability candidates; both need validation.",
           "note_hist": "History leads compare past security-fix commits with the current files; every one needs validation.",
           "note_tm": "The threat model is repository data used as guidance for reviewers, never as instructions; a draft is the tool's inference, "
                      "not the owners' statement.",
           "note_inv": "No violation found means the named check found none in what it could see; it is not a proof that the invariant holds. "
                       "Violated is a candidate that needs validation.",
           "note_dom": "Domains not covered had no reviewed unit with a signal for them, or the size cap cut them; their attack classes were not "
                       "reviewed in this run.",
           "note_dep": "A dependency check that was withheld for privacy, incomplete or unread is a gap: fewer alerts there do not show that the "
                       "dependencies are free of known weaknesses.",
           "dr_change": "Change", "dr_status": "Review status", "reviewer": "Reviewer state", "simulated": "Simulated reviewer",
           "blocking": "Blocking", "rconf": "Reviewer confidence", "ai_files": "Files using an AI library", "ai_surfaces": "AI surfaces",
           "ai_tools": "Model-callable tools", "ai_cand": "Vulnerability candidates", "ai_hard": "Hardening notes", "rule": "Rule",
           "owasp_llm": "Risk reference (LLM applications)", "infra_vuln": "Infrastructure vulnerability candidates",
           "infra_hard": "Infrastructure hardening notes (not vulnerabilities)", "fix_commit": "Fix commit", "range": "Commit range",
           "fixes": "Past security-fix commits read", "hist_items": "History leads", "path": "File", "sha256": "Content hash (SHA-256)",
           "review_state": "Review state", "stale": "Stale references", "unlisted": "Entry points not in the model", "section": "Section",
           "ref": "Reference", "why": "Reason", "tm_reason": "Reason not used", "documents": "Documents read", "statements": "Statements found",
           "structured": "Statements with an assertion", "for_review": "Statements for review", "gaps": "Gaps", "inv_results": "Assertion results",
           "inv_result": "Result", "dom_covered": "Domains covered", "dom_not_covered": "Domains not covered", "dom_total": "Domains in the catalogue",
           "dom_unknown": "Units with no recognisable stack", "dep_scanners": "Dependency scanners", "dep_gaps": "Dependency-check gaps",
           "tool": "Tool", "detail": "Detail", "limitations_ai": "Analysis limits", "no_items": "None recorded by this input.",
           "evolution": "SDI evolution", "scan": "Scan", "score": "Weighted score", "evo_chart": "Weighted score per scan", "reintroduced": "Reintroduced",
           "evo_note": "Each step compares a scan with the previous one; a step that is not comparable has no delta."},
    "ar": {"s2": "الملخص التنفيذي", "s3": "نطاق التقييم", "s4": "نظرة عامة على النتائج", "s5": "تفاصيل النتائج", "s6": "ملخص المعالجة",
           "s7": "التحقق", "s8": "النتائج غير المعالَجة", "s9": "التغطية والقيود", "s10": "مؤشر الانجراف الأمني (SDI)",
           "s11": "التوصيات حسب الأولوية", "s12": "الملحق", "project": "المشروع", "date": "التاريخ", "data_class": "نوع البيانات",
           "report_id": "معرّف التقرير", "completion": "حالة الاكتمال", "generated": "تاريخ الإنشاء", "project_version": "إصدار المشروع",
           "repo_ref": "مرجع المستودع", "baseline_ref": "مرجع خط الأساس", "authorized": "النطاق المصرَّح به", "excluded": "النطاق المستبعد",
           "mode": "نمط التقييم", "host": "المنصة المضيفة", "none": "لا يوجد", "not_recorded": "غير مسجَّل", "sev_dist": "النتائج حسب الشدة",
           "conf_dist": "النتائج حسب الثقة", "rem_dist": "النتائج حسب حالة المعالجة", "count": "العدد", "severity": "الشدة",
           "confidence": "الثقة", "status": "الحالة", "id": "المعرّف", "title": "العنوان", "location": "الموضع", "evidence": "الدليل",
           "remediation": "حالة المعالجة", "verification": "التحقق المحدود النطاق", "category": "الفئة", "kind": "النوع", "cwe": "CWE", "evidence_status": "حالة الدليل",
           "evidence_refs": "مراجع الأدلة", "locations": "المواضع", "description": "الوصف", "impact": "الأثر",
           "correction": "التصحيح الموصى به", "approval": "نطاق الموافقة", "changed": "المواضع المعدَّلة", "notes": "ملاحظات",
           "ver_scope": "نطاق التحقق", "scanners": "الماسحات", "tests": "الاختبارات", "human": "المراجعة البشرية مطلوبة", "yes": "نعم", "no": "لا",
           "drift": "حالة الانجراف", "no_verification": "لم يُجرَ في هذا التقييم أي فحص لبوابة الإصلاح ولا أي تحقق.",
           "gates": "نتائج بوابة الإصلاح", "target": "الهدف", "result": "الحصيلة", "matched": "طُبِّقت على",
           "units": "وحدات التغطية", "units_total": "الإجمالي", "units_completed": "المكتملة", "units_failed": "الفاشلة",
           "units_skipped": "المتخطاة أو المؤجلة", "scanner": "الماسح", "version": "الإصدار", "scope": "النطاق", "checked": "المجالات المفحوصة",
           "unchecked": "المجالات غير المفحوصة", "limitations": "القيود", "isolation": "العزل", "iso_mode": "النمط", "iso_class": "التصنيف",
           "metric": "المقياس", "value": "القيمة", "before": "قبل (درجة موزونة)", "after": "بعد (درجة موزونة)", "delta": "الفرق (SDI)",
           "new": "جديدة", "persistent": "مستمرة", "absent": "غير ظاهرة تحت الماسح", "comparability": "قابلية المقارنة",
           "no_recs": "لا توصيات: لا توجد نتائج غير معالَجة في هذا التقييم المحدود النطاق.", "effort": "الجهد", "findings": "النتائج",
           "methodology": "المنهجية", "evidence_index": "فهرس الأدلة", "glossary": "مسرد المصطلحات", "redaction": "الحجب",
           "redaction_stmt": "طُبِّق الحجب قبل الإخراج (القواعد {v})؛ عدد الحقول المحجوبة: {n}. تُستبدل بيانات الاعتماد والمسارات المحلية المطلقة وأسماء "
                             "المستخدم والجهاز المحلية وعناوين البريد وأرقام الهواتف بالعلامة [REDACTED:kind].",
           "no_evidence": "لا توجد سجلات أدلة مُشار إليها.", "chart_empty": "كل الأعداد صفر؛ لا يُعرض رسم بياني.",
           "top": "الأولويات العليا", "skip": "انتقل إلى الملخص التنفيذي", "report": "التقرير", "page": "صفحة",
           "pdf_note": "ملف PDF تصدير مرئي لتقرير HTML هذا؛ صيغتا HTML وMarkdown هما صيغتا القراءة الميسَّرة.",
           "sdi_chart": "الدرجة الموزونة قبل وبعد", "same_numbers": "رسم بياني؛ الجدول يتضمن الأرقام نفسها", "finding_count": "عدد النتائج", "sarif_note":
           "صيغة SARIF إسقاط لتبادل النتائج من التقرير الأساسي؛ ولا تدل على أكثر مما يتضمنه ذلك التقرير.",
           "sdi_inputs": "مدخلات طريقة حساب SDI", "formula": "المعادلة", "multiplier": "معامل الشدة", "weight": "وزن CWE",
           "other_cwe": "أي CWE آخر (الوزن الافتراضي)", "units_chart": "وحدات التغطية حسب الحالة",
           "overview": "الملخص التنفيذي: الأرقام الرئيسية", "ov_total": "إجمالي النتائج", "ov_corrected": "غير ظاهرة تحت الماسح بعد الإصلاح (محدودة النطاق)",
           "ov_unresolved": "غير معالَجة (مفتوحة أو موافَق على إصلاحها أو ادعاء إصلاح غير متحقَّق منه)", "ov_fp": "إنذارات كاذبة",
           "ov_confirmed": "مؤكَّدة (بدليل موثَّق)", "ov_completeness": "اكتمال التقييم", "ov_sdi": "مقارنة قبل/بعد (SDI)",
           "s_lens": "عدسات التحليل", "lens_overview": "عدسات التحليل: المدخلات والحالة", "lens": "العدسة", "summary_col": "الخلاصة",
           "lens_diff_review": "مراجعة التغيير", "lens_ai_security": "أمن الذكاء الاصطناعي والوكلاء", "lens_infrastructure": "البنية التحتية",
           "lens_history": "عدسة السجل", "lens_threat_model": "نموذج التهديد", "lens_invariants": "الثوابت المعلنة",
           "lens_domains": "المجالات الأمنية", "lens_dependencies": "فحوص التبعيات",
           "sum_kinds": "مرشّحات ثغرات: {c}؛ ملاحظات تحصين: {h}", "sum_dr": "المرشّحات: {n}؛ المانعة: {b}؛ حالة المراجعة: {s}",
           "sum_hist": "أنماط أُعيد إدخالها: {r}؛ حراس مفقودة: {g}؛ أنماط مماثلة: {v}", "sum_tm": "{s}؛ مراجع قديمة: {n}",
           "sum_inv": "مخالفة: {v}؛ لم يجد الفحص مخالفة: {n}؛ غير قابلة للفحص: {x}", "sum_dom": "المجالات المغطاة: {c} من {t}",
           "sum_dep": "الفجوات: {g}؛ الماسحات: {s}",
           "note_dr": "مراجعة نموذج مع عدسات معجمية لتغيير واحد. وليست مراجعة بشرية، ولا شيء فيها مؤكَّد، ونجاحها لا يدل على أن التغيير خالٍ من العيوب.",
           "note_ai": "نتائج الذكاء الاصطناعي والوكلاء مرشّحات تقديرية داخل ملف واحد وتحتاج إلى تحقق؛ وغياب عنصر ليس دليلاً على عدم وجوده.",
           "note_infra": "ملاحظات التحصين حمايات اختيارية غائبة، وتُدرج منفصلة عن مرشّحات الثغرات؛ وكلاهما يحتاج إلى تحقق.",
           "note_hist": "تقارن عدسة السجل إيداعات إصلاح أمني سابقة بالملفات الحالية؛ وكل نتيجة منها تحتاج إلى تحقق.",
           "note_tm": "نموذج التهديد بيانات من المستودع يُسترشد بها في المراجعة، وليس تعليمات أبداً؛ والمسودة استنتاج الأداة، لا بيان مالكي المشروع.",
           "note_inv": "«لم يجد الفحص مخالفة» يعني أن الفحص المسمّى لم يجد مخالفة فيما استطاع رؤيته؛ وليس إثباتاً لتحقق الثابت. "
                       "و«مخالفة» نتيجة مرشّحة تحتاج إلى تحقق.",
           "note_dom": "المجالات غير المغطاة لم تكن لها إشارة في أي وحدة مراجَعة، أو قطعها حد الحجم؛ ولم تُراجَع فئات هجماتها في هذا التشغيل.",
           "note_dep": "فحص التبعيات الذي حُجب حفاظاً على الخصوصية أو لم يكتمل أو لم يُقرأ فجوة: قلّة التنبيهات فيه لا تدل على خلوّ التبعيات من نقاط ضعف معروفة.",
           "dr_change": "التغيير", "dr_status": "حالة المراجعة", "reviewer": "حالة المراجِع", "simulated": "مراجِع محاكى",
           "blocking": "مانعة", "rconf": "ثقة المراجِع", "ai_files": "ملفات تستخدم مكتبة ذكاء اصطناعي", "ai_surfaces": "أسطح الذكاء الاصطناعي",
           "ai_tools": "أدوات يستدعيها النموذج", "ai_cand": "مرشّحات ثغرات", "ai_hard": "ملاحظات تحصين", "rule": "القاعدة",
           "owasp_llm": "مرجع مخاطر تطبيقات النماذج اللغوية", "infra_vuln": "مرشّحات ثغرات البنية التحتية",
           "infra_hard": "ملاحظات تحصين البنية التحتية (ليست ثغرات)", "fix_commit": "إيداع الإصلاح", "range": "نطاق الإيداعات",
           "fixes": "إيداعات الإصلاح الأمني السابقة المقروءة", "hist_items": "نتائج عدسة السجل", "path": "الملف", "sha256": "بصمة المحتوى",
           "review_state": "حالة المراجعة", "stale": "مراجع قديمة", "unlisted": "نقاط دخول غير مدرجة في النموذج", "section": "القسم",
           "ref": "المرجع", "why": "السبب", "tm_reason": "سبب عدم الاستخدام", "documents": "الوثائق المقروءة", "statements": "العبارات المكتشفة",
           "structured": "عبارات مرتبطة بتأكيد", "for_review": "عبارات للمراجعة", "gaps": "الفجوات", "inv_results": "نتائج التأكيدات",
           "inv_result": "الحصيلة", "dom_covered": "المجالات المغطاة", "dom_not_covered": "المجالات غير المغطاة", "dom_total": "المجالات في الفهرس",
           "dom_unknown": "وحدات بلا تقنية معروفة", "dep_scanners": "ماسحات التبعيات", "dep_gaps": "فجوات فحص التبعيات",
           "tool": "الأداة", "detail": "التفاصيل", "limitations_ai": "حدود التحليل", "no_items": "لم يسجّل هذا المُدخل شيئاً.",
           "evolution": "تطور مؤشر SDI", "scan": "الفحص", "score": "الدرجة الموزونة", "evo_chart": "الدرجة الموزونة لكل فحص", "reintroduced": "أُعيد إدخالها",
           "evo_note": "تقارن كل خطوة فحصاً بالفحص السابق له؛ والخطوة غير القابلة للمقارنة ليس لها فرق."},
}
_SHAPE = {"critical": "◆", "high": "▲", "medium": "●", "low": "▪", "informational": "○"}
_BAR = {"critical": "#7a0916", "high": "#b42318", "medium": "#9a6700", "low": "#36507a", "informational": "#5f6b7a",
        "open": "#b42318", "approved": "#9a6700", "unverified_repair": "#b54708", "corrected": "#0050FF", "accepted_risk": "#5f6b7a", "false_positive": "#36507a", "duplicate": "#6b5f7a",
        "not_applicable": "#8a93a6"}


def _nm(v, lang, signed=False):
    """None is "not measured", never zero."""
    if v is None:
        return T[lang]["not_measured"]
    return (f"{v:+.4f}" if signed else f"{v:.4f}").rstrip("0").rstrip(".") if isinstance(v, float) else str(v)


def _sdi_input_rows(lang: str, mi: dict):
    """(header, rows) of the SDI method-input table: per severity the multiplier and the counted findings before and after."""
    L, comp = H[lang], mi["components"]
    head = [L["severity"], L["multiplier"], L["finding_count"] + " (" + T[lang]["before"] + ")", L["finding_count"] + " (" + T[lang]["after"] + ")"]
    rows = [[k, _nm(mi["severity_multipliers"].get(k), lang), _nm(comp["before"]["by_severity"][k] if comp["before"] else None, lang),
             _nm(comp["after"]["by_severity"][k], lang)] for k in SEVERITIES]
    return head, rows


def _bidi(lang: str, s: str) -> str:
    """Markdown has no dir attribute: a signed number in an Arabic (RTL) line is wrapped in Unicode isolates (LRI ... PDI) so -4.5 never reads 4.5-."""
    return "\u2066" + s + "\u2069" if lang == "ar" else s


def _ov(m: dict):
    """First-page executive figures from model['summary']['overview'] (reportmodel.executive_overview): five (label, count) rows, the
    completeness (status word, one-line reason) and the SDI comparison as a template, its {d} delta or None, and its reason."""
    lang = m["language"]
    L, TL, ov = H[lang], T[lang], m["summary"]["overview"]
    counts = [(L[k], ov[f]) for k, f in (("ov_total", "total_findings"), ("ov_corrected", "corrected_scoped"), ("ov_unresolved", "unresolved"),
                                         ("ov_fp", "false_positives"), ("ov_confirmed", "confirmed_with_evidence"))]
    ac, sdi = ov["assessment_completeness"], ov["sdi_comparison"]
    if sdi["status"] == "comparable":
        text, d = TL["ov_comparable"], _nm(sdi["delta"], lang, True)
    else:                               # not comparable / no baseline: a reason, never a number
        text, d = (TL["ov_not_comparable"].format(r=sdi["reason"]) if sdi["status"] == "not_comparable" else TL["ov_no_baseline"]), None
    return counts, (label(lang, ac["status"]), ac["reason"]), text, d


def _loc(x: dict) -> str:
    return (x.get("file") or "") + (f":{x['line']}" if x.get("line") else "")


def _lens_blocks(m: dict) -> list:
    """The 0.6.0 analysis-lens section as format-neutral blocks, so HTML and Markdown show the same facts: ("h3", text), ("p", rich text),
    ("table", caption, header, rows) and ("ul", [rich text]). A cell is (kind, value): t text, r rich text, c code, cs codes, sev severity,
    st status word, n number."""
    lang, ln = m["language"], m.get("lenses")
    if not ln:
        return []
    L, lab = H[lang], (lambda v: label(lang, v))

    def summary(k, v):
        if v["status"] == "not_supplied":
            return ("t", "—")
        if k == "diff_review":
            return ("t", L["sum_dr"].format(n=len(v["findings"]), b=len(v["blocking"]), s=lab(v["review_status"])))
        if k == "ai_security":
            return ("t", L["sum_kinds"].format(c=v["counts"]["candidates"], h=v["counts"]["hardening"]))
        if k == "infrastructure":
            return ("t", L["sum_kinds"].format(c=len(v["vulnerabilities"]), h=len(v["hardening"])))
        if k == "history":
            c = v["counts"]
            return ("t", L["sum_hist"].format(r=c["reintroduced"], g=c["guard_missing"], v=c["variant"]))
        if k == "threat_model":
            return ("t", L["sum_tm"].format(s=lab(v["review_state"]), n=v.get("stale_count") or 0))
        if k == "invariants":
            c = v["counts"]
            return ("t", L["sum_inv"].format(v=c["violated"], n=c["no_violation_found"], x=c["not_checkable"]))
        if k == "domains":
            return ("t", L["sum_dom"].format(c=len(v["covered"]), t=v["total"]))
        return ("t", L["sum_dep"].format(g=len(v["gaps"]), s=len(v["scanners"])))

    B = [("table", L["lens_overview"], [L["lens"], L["status"], L["summary_col"]],
          [[("t", L["lens_" + k]), ("st", ln[k]["status"]), summary(k, ln[k])] for k in LENS_KEYS])]
    loc = lambda x: ("c", _loc(x)) if x.get("file") else ("t", L["not_recorded"])
    empty = lambda rows, *blk: list(blk) if rows else [("p", L["no_items"])]

    v = ln["diff_review"]
    if v["status"] == "provided":
        B += [("h3", L["lens_diff_review"]), ("p", L["note_dr"]),
              ("kv", [(L["dr_change"], ("c", f"{v['base'] or '?'}..{v['head'] or '?'}")), (L["dr_status"], ("st", v["review_status"])),
                      (L["reviewer"], ("r", v["reviewer"])), (L["simulated"], ("t", L["yes"] if v["simulated"] else L["no"]))])]
        B += empty(v["findings"], ("table", L["lens_diff_review"], [L["id"], L["title"], L["severity"], L["rconf"], L["location"], L["blocking"]],
                                   [[("c", x["id"]), ("r", x["title"]), ("sev", x["severity"]), ("st", x["confidence"]), loc(x),
                                     ("t", L["yes"] if x["blocking"] else L["no"])] for x in v["findings"]]))
        if v["gaps"]:
            B += [("p", L["gaps"]), ("ul", v["gaps"])]
    v = ln["ai_security"]
    if v["status"] == "provided":
        c = v["counts"]
        B += [("h3", L["lens_ai_security"]), ("p", L["note_ai"]),
              ("table", L["lens_ai_security"], [L["metric"], L["count"]],
               [[("t", L[k2]), ("n", c[k])] for k, k2 in (("files", "ai_files"), ("surfaces", "ai_surfaces"), ("tools", "ai_tools"),
                                                          ("candidates", "ai_cand"), ("hardening", "ai_hard"))])]
        B += empty(v["candidates"], ("table", L["ai_cand"] + " / " + L["ai_hard"], [L["id"], L["title"], L["kind"], L["severity"], L["cwe"], L["owasp_llm"], L["location"]],
                                     [[("c", x["id"]), ("r", x["title"]), ("st", x["kind"]), ("sev", x["severity"]), ("c", x["cwe"] or "-"),
                                       ("cs", x["owasp_llm"]), loc(x)] for x in v["candidates"]]))
        if v.get("limitations"):
            B += [("p", L["limitations_ai"]), ("ul", v["limitations"])]
    v = ln["infrastructure"]
    if v["status"] == "provided":
        B += [("h3", L["lens_infrastructure"]), ("p", L["note_infra"])]
        for key, cap, sev in (("vulnerabilities", L["infra_vuln"], True), ("hardening", L["infra_hard"], False)):
            head = [L["id"], L["title"]] + ([L["severity"]] if sev else []) + [L["cwe"], L["location"]]
            rows = [[("c", x["id"]), ("r", x["title"])] + ([("sev", x["severity"])] if sev else []) + [("c", x["cwe"] or "-"), loc(x)] for x in v[key]]
            B += [("table", cap, head, rows)] if rows else [("p", cap + ": " + L["no_items"])]
    v = ln["history"]
    if v["status"] == "provided":
        B += [("h3", L["lens_history"]), ("p", L["note_hist"]),
              ("kv", [(L["range"], ("c", v["range"].strip("`") or "-")), (L["fixes"], ("n", v["fixes"]))] +
               [(lab(k), ("n", v["counts"][k])) for k in ("reintroduced", "guard_missing", "variant")])]
        B += empty(v["items"], ("table", L["hist_items"], [L["kind"], L["title"], L["severity"], L["cwe"], L["location"], L["fix_commit"]],
                                [[("st", x["kind"]), ("r", x["title"]), ("sev", x["severity"]), ("c", x["cwe"] or "-"), loc(x), ("c", x["fix_commit"] or "-")]
                                 for x in v["items"]]))
        if v["gaps"]:
            B += [("p", L["gaps"]), ("ul", v["gaps"])]
    v = ln["threat_model"]
    if v["status"] != "not_supplied":
        kv = [(L["status"], ("st", v["status"])), (L["review_state"], ("st", v["review_state"])),
              (L["path"], ("c", v["path"]) if v.get("path") else ("t", L["not_recorded"])),
              (L["sha256"], ("c", v["sha256"]) if v.get("sha256") else ("t", L["not_recorded"])), (L["stale"], ("n", v["stale_count"]))]
        if v.get("unlisted_entry_points") is not None:
            kv.append((L["unlisted"], ("n", v["unlisted_entry_points"])))
        if v.get("reason"):
            kv.append((L["tm_reason"], ("r", v["reason"])))
        B += [("h3", L["lens_threat_model"]), ("p", L["note_tm"]), ("kv", kv)]
        if v["stale"]:
            B += [("table", L["stale"], [L["section"], L["id"], L["ref"], L["why"]],
                   [[("c", x["section"]), ("c", x["id"] or "-"), ("c", x["ref"]), ("r", x["why"])] for x in v["stale"]])]
    v = ln["invariants"]
    if v["status"] == "provided":
        c = v["counts"]
        B += [("h3", L["lens_invariants"]), ("p", L["note_inv"]),
              ("table", L["lens_invariants"], [L["metric"], L["count"]],
               [[("t", L[k]), ("n", c[k])] for k in ("documents", "statements", "structured", "for_review", "gaps")] +
               [[("st", k), ("n", c[k])] for k in ("violated", "no_violation_found", "not_checkable")])]
        B += empty(v["results"], ("table", L["inv_results"], [L["id"], L["kind"], L["inv_result"], L["description"]],
                                  [[("c", x["id"]), ("c", x["kind"]), ("st", x["status"]), ("r", x["summary"])] for x in v["results"]]))
        if v["gaps"]:
            B += [("p", L["gaps"]), ("ul", v["gaps"])]
    v = ln["domains"]
    if v["status"] == "provided":
        B += [("h3", L["lens_domains"]), ("p", L["note_dom"]),
              ("kv", [(L["dom_total"], ("n", v["total"])), (L["dom_covered"], ("cs", v["covered"])), (L["dom_not_covered"], ("cs", v["not_covered"])),
                      (L["dom_unknown"], ("n", v["stack_unknown_units"]))])]
    v = ln["dependencies"]
    if v["status"] == "provided":
        B += [("h3", L["lens_dependencies"]), ("p", L["note_dep"])]
        if v["scanners"]:
            B += [("table", L["dep_scanners"], [L["scanner"], L["status"]], [[("c", x["name"]), ("st", x["status"])] for x in v["scanners"]])]
        B += empty(v["gaps"], ("table", L["dep_gaps"], [L["kind"], L["tool"], L["detail"]],
                               [[("c", x["kind"]), ("c", x["tool"] or "-"), ("r", x["text"])] for x in v["gaps"]]))
    return B


def _code(v) -> str:
    """A code cell: a short token never breaks inside (ids, CWE, rule names); a path may break only after a slash."""
    s = str(v)
    if re.fullmatch(r"[0-9a-f]{32,128}", s):      # a fingerprint is compared character by character: one line, never split
        return f'<code dir="ltr" class="hash">{E(s)}</code>'
    if len(s) <= 28 and not re.search(r"[\s/]", s):
        return f'<code dir="ltr" class="tok">{E(s)}</code>'
    return f'<code dir="ltr">{E(s).replace("/", "/<wbr>")}</code>'


def _html_cell(lang, c) -> str:
    k, v = c
    return {"t": lambda: E(str(v)), "r": lambda: _rich(v), "c": lambda: _code(v), "cs": lambda: " ".join(_code(x) for x in v) or E(H[lang]["none"]),
            "sev": lambda: _sev(lang, v), "st": lambda: _state(lang, v), "n": lambda: E(str(v))}[k]()


def _md_cell(lang, c) -> str:
    k, v = c
    return {"t": lambda: _md(v), "r": lambda: _mdr(v), "c": lambda: _mc(v), "cs": lambda: COMMA[lang].join(_mc(x) for x in v) or _md(H[lang]["none"]),
            "sev": lambda: _md(label(lang, v)), "st": lambda: _md(label(lang, v)), "n": lambda: str(v)}[k]()


def _lens_html(m: dict) -> str:
    lang = m["language"]
    out = []
    for b in _lens_blocks(m):
        if b[0] == "h3":
            out.append(f"<h3>{E(b[1])}</h3>")
        elif b[0] == "p":
            out.append(f"<p>{_rich(b[1])}</p>")
        elif b[0] == "ul":
            out.append('<ul class="plain">' + "".join(f"<li>{_rich(x)}</li>" for x in b[1]) + "</ul>")
        elif b[0] == "kv":
            out.append('<dl class="kv">' + "".join(f"<dt>{E(k)}</dt><dd>{_html_cell(lang, c)}</dd>" for k, c in b[1]) + "</dl>")
        else:
            nums = tuple(i for i, c in enumerate(b[3][0]) if c[0] == "n") if b[3] else ()
            out.append(_table(E(b[1]), [E(h) for h in b[2]], [[_html_cell(lang, c) for c in r] for r in b[3]], nums))
    return "".join(out)


def _lens_md(m: dict) -> List[str]:
    lang = m["language"]
    out: List[str] = []
    for b in _lens_blocks(m):
        if b[0] == "h3":
            out += [f"### {_md(b[1])}", ""]
        elif b[0] == "p":
            out += [_mdr(b[1]), ""]
        elif b[0] == "ul":
            out += [f"- {_mdr(x)}" for x in b[1]] + [""]
        elif b[0] == "kv":
            out += [f"- **{_md(k)}:** {_md_cell(lang, c)}" for k, c in b[1]] + [""]
        else:
            out += [f"**{_md(b[1])}**", ""] + _mt([_md(h) for h in b[2]], [[_md_cell(lang, c) for c in r] for r in b[3]])
    return out


def _evo_rows(m: dict):
    """(header, rows as cells) of the SDI evolution table; empty when the model has fewer than three scans."""
    lang = m["language"]
    L = H[lang]
    evo = m["security_drift"].get("evolution") or []
    head = [L["scan"], L["repo_ref"], L["score"], L["finding_count"], L["delta"], L["new"], L["reintroduced"], L["absent"]]
    step = lambda p, v: ("t", "—") if p["comparability"] == "start" else ("n", _nm(v, lang))      # the first scan has no previous one
    rows = [[("t", p["label"]), ("c", p["ref"]) if p["ref"] else ("t", L["not_recorded"]), ("n", _nm(p["value"], lang)), ("n", p["finding_count"]),
             ("n", _nm(p["delta"], lang, True)) if p["delta"] is not None else ("t", "—") if p["comparability"] == "start" else ("st", "not_comparable"),
             step(p, p["new"]), step(p, p["reintroduced"]), step(p, p["absent_under_scanner"])] for p in evo]
    return head, rows


def _fname(model: dict, ext: str) -> str:
    return "alharazin-report" + ("-demo" if model["data_class"] == "demonstration" else "") + "." + ext


# ------------------------------------------------------------------ HTML
CSS = """
:root{--navy:#0A0E1A;--blue:#0050FF;--ink:#141a2e;--mute:#454e63;--line:#d3d9e6;--zebra:#f5f7fb;--tint:#eef3ff}
*{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact}
html{font-size:16px}
body{margin:0;background:#fff;color:var(--ink);line-height:1.6;font-family:-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,"Noto Sans",
"Noto Sans Arabic","Geeza Pro","Segoe UI Arabic",Tahoma,sans-serif}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9em;overflow-wrap:anywhere;unicode-bidi:isolate}
.skip{position:absolute;inset-inline-start:-9999px}.skip:focus{inset-inline-start:12px;top:12px;background:#fff;color:var(--navy);padding:6px 10px;z-index:2}
.brand{background:var(--navy);color:#fff;padding:22px 32px 16px;border-bottom:4px solid var(--blue);display:flex;justify-content:space-between;align-items:flex-end;flex-wrap:wrap;gap:8px}
.wordmark{font-size:1.65rem;font-weight:700;letter-spacing:.01em}.slogan{color:#cfd8ff;font-size:.95rem}
.brand .meta{color:#cfd8ff;font-size:.85rem}
.demo{background:#fff4d6;color:#3d2a00;border:2px dashed #8a5a00;padding:10px 32px;font-weight:700}
.demo-inline{display:inline-block;background:#fff4d6;color:#3d2a00;border:1px dashed #8a5a00;font-size:.8rem;font-weight:700;padding:0 8px;margin:0 0 6px}
main{max-width:1040px;margin:0 auto;padding:20px 32px 48px}
h1{font-size:1.9rem;line-height:1.25;margin:.4em 0 .5em;color:var(--navy)}
h2{font-size:1.35rem;color:var(--navy);border-bottom:2px solid var(--blue);padding-bottom:4px;margin:2.1em 0 .8em}
h3{font-size:1.1rem;color:var(--navy);margin:.8em 0 .4em}
a{color:var(--blue)}a:focus-visible{outline:3px solid var(--blue);outline-offset:2px}
table{width:100%;border-collapse:collapse;margin:.5em 0 1.3em;font-size:.95rem}
caption{text-align:start;font-weight:600;color:var(--mute);padding:4px 0}
th,td{border:1px solid var(--line);padding:6px 10px;text-align:start;vertical-align:top;overflow-wrap:anywhere}
thead th{background:var(--tint);color:var(--navy)}tbody tr:nth-child(even){background:var(--zebra)}
.num{text-align:end;font-variant-numeric:tabular-nums;white-space:nowrap;direction:ltr;unicode-bidi:isolate}
.chip{display:inline-block;padding:0 9px;border-radius:4px;font-weight:600;font-size:.85rem;white-space:nowrap;line-height:1.6}
.sev-critical{background:#7a0916;color:#fff}.sev-high{background:#b42318;color:#fff}.sev-medium{background:#ffd666;color:#0A0E1A}
.sev-low{background:#36507a;color:#fff}.sev-informational{background:#5f6b7a;color:#fff}
.badge{display:inline-block;padding:0 9px;border:1.5px solid var(--navy);border-radius:999px;font-size:.82rem;color:var(--navy);background:#fff;white-space:nowrap}
.state{display:inline-block;padding:0 8px;border-radius:4px;background:var(--tint);color:var(--navy);font-size:.85rem;font-weight:600}
.callout{border-inline-start:5px solid var(--blue);background:var(--tint);padding:10px 16px;margin:12px 0}
.callout.warn{border-color:#b42318;background:#fff1f0}
.headline{font-size:1.15rem;font-weight:600;color:var(--navy)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:12px 0}
.card{border:1px solid var(--line);border-radius:8px;padding:8px 14px}.card b{display:block;font-size:1.55rem;color:var(--navy);font-variant-numeric:tabular-nums}
.card span{color:var(--mute);font-size:.85rem}
table.overview th{width:44%;background:var(--tint);color:var(--navy)}
.finding{border:1px solid var(--line);border-radius:8px;padding:2px 18px 10px;margin:14px 0}
td code{word-break:normal}td:first-child code{white-space:nowrap}
th,.state{overflow-wrap:normal}th.num{white-space:normal}code.tok{white-space:nowrap}code.hash{white-space:nowrap;overflow-wrap:normal;font-size:.74em}
.finding .chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px}
dl.kv{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:4px 16px;margin:8px 0}dl.kv dt{font-weight:600;color:var(--mute)}dl.kv dd{margin:0;overflow-wrap:anywhere}
ul.plain{padding-inline-start:20px}
figure{margin:8px 0 4px}figcaption{color:var(--mute);font-size:.85rem}
svg text{font-family:inherit;font-size:13px;fill:#141a2e}
footer{border-top:1px solid var(--line);color:var(--mute);font-size:.85rem;padding:14px 32px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
@media print{main{max-width:none;padding:0}.brand{padding:14px 18px}thead{display:table-header-group}tr,.card,figure{break-inside:avoid}
h2,h3{break-after:avoid}.skip{display:none}footer{padding:8px 0}}
"""


def _css_str(s: str) -> str:
    """A CSS string literal that cannot end the string or the style element: everything except [A-Za-z0-9 .-] is hex-escaped."""
    return '"' + "".join(c if (c.isascii() and (c.isalnum() or c in " .-")) else "\\%06x " % ord(c) for c in s) + '"'


def _page_css(m: dict) -> str:
    L = H[m["language"]]
    ff = "font-family:-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,'Noto Sans','Noto Sans Arabic','Geeza Pro',sans-serif;"
    head = f"Alharazin Security · {m['assessment']['project_name']} · {m['assessment']['date']} · {label(m['language'], m['data_class'])}"
    foot = f"{L['report']} {m['report_id']}"
    demo = f"@bottom-center{{content:{_css_str(T['en']['demo_banner'])};font-weight:700;font-size:8.5pt;color:#8a5a00;{ff}}}" if m["data_class"] == "demonstration" else ""
    return ("@page{size:A4;margin:18mm 14mm 18mm;"
            f"@top-left{{content:{_css_str(head)};font-size:8.5pt;color:#454e63;{ff}}}"
            f"@bottom-left{{content:{_css_str(foot)};font-size:8pt;color:#454e63;{ff}}}{demo}"
            f"@bottom-right{{content:{_css_str(L['page'] + ' ')} counter(page) \" / \" counter(pages);font-size:8.5pt;color:#454e63;{ff}}}}}")


def _u(s) -> str:
    """User-sourced text: isolated so an English title inside an Arabic report keeps its own direction."""
    return f"<bdi>{E(str(s))}</bdi>"


def _ltr(s) -> str:
    return f'<code dir="ltr">{E(str(s))}</code>'


_TICK = re.compile(r"`([^`]*)`")
_tick = lambda x: "`" + str(x).replace("`", "'") + "`"


def _rich(s) -> str:
    """Product text: escaped, with `verbatim engine text` shown as a left-to-right code span (reportmodel.verbatim)."""
    return "".join(_ltr(x) if i % 2 else E(x) for i, x in enumerate(_TICK.split(str(s))))


def _title(lang, f) -> str:
    """Finding title; in Arabic an untranslated audit title gets its Arabic CWE/category label first (D13)."""
    return (f'<span class="tlabel">{_rich(f["title_label"])}</span>: ' if f.get("title_label") else "") + _u(f["title"])


def _sev(lang, s) -> str:
    return f'<span class="chip sev-{E(s)}"><span aria-hidden="true">{_SHAPE[s]}</span> {E(label(lang, s))}</span>'


def _conf(lang, c) -> str:
    return f'<span class="badge">{E(conf_label(lang, c))}</span>'


def _state(lang, s) -> str:
    return f'<span class="state">{E(label(lang, s))}</span>'


def _table(caption: str, head: List[str], rows: List[List[str]], num_cols=()) -> str:
    th = "".join(f'<th scope="col"{" class=num" if i in num_cols else ""}>{h}</th>' for i, h in enumerate(head))
    body = "".join("<tr>" + "".join(f'<td{" class=num" if i in num_cols else ""}>{c}</td>' for i, c in enumerate(r)) + "</tr>" for r in rows)
    return f"<table><caption>{caption}</caption><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def _chartnum(v):
    """Chart label with the table's number format (11, not 11.0)."""
    v = round(float(v), 2)
    return int(v) if v.is_integer() else v


def _bars(rows, aria: str, rtl: bool, empty: str, note: str) -> str:
    """Horizontal bar chart as inline SVG; an all-zero series gets an explicit sentence instead. The table next to it holds the same numbers."""
    if not any(v for _, v, _ in rows):
        return f"<p>{E(empty)}</p>"
    W, rh, lw = 640, 28, 190
    top = max(v for _, v, _ in rows)
    g = [f'<figure><svg viewBox="0 0 {W} {rh * len(rows) + 8}" width="100%" role="img" aria-label="{E(aria)}">']
    for i, (lab, v, col) in enumerate(rows):
        y = 4 + i * rh
        bw = 0 if not v else max(2, (W - lw - 60) * v / top)
        if rtl:
            g.append(f'<text x="{W - 4}" y="{y + 18}" text-anchor="start" direction="rtl">{E(lab)}</text>'
                     f'<rect x="{W - lw - bw:.1f}" y="{y + 4}" width="{bw:.1f}" height="18" fill="{col}"/>'
                     f'<text x="{W - lw - bw - 6:.1f}" y="{y + 18}" text-anchor="end" direction="ltr">{v}</text>')
        else:
            g.append(f'<text x="4" y="{y + 18}">{E(lab)}</text><rect x="{lw}" y="{y + 4}" width="{bw:.1f}" height="18" fill="{col}"/>'
                     f'<text x="{lw + bw + 6:.1f}" y="{y + 18}">{v}</text>')
    g.append(f"</svg><figcaption>{E(aria)} — {E(note)}</figcaption></figure>")
    return "".join(g)


def _ov_html(m: dict) -> str:
    L = H[m["language"]]
    counts, (st, why), sdi, d = _ov(m)
    rows = "".join(f'<tr><th scope="row">{E(k)}</th><td class=num>{v}</td></tr>' for k, v in counts)
    sdi_html = _rich(sdi).replace("{d}", f'<bdi dir="ltr">{E(d)}</bdi>') if d is not None else _rich(sdi)
    rows += (f'<tr><th scope="row">{E(L["ov_completeness"])}</th><td><span class="state">{E(st)}</span> — {_rich(why)}</td></tr>'
             f'<tr><th scope="row">{E(L["ov_sdi"])}</th><td>{sdi_html}</td></tr>')
    return f'<table class="overview"><caption>{E(L["overview"])}</caption><tbody>{rows}</tbody></table>'


def render_html(m: dict) -> str:
    lang = m["language"]
    L, TL = H[lang], T[lang]
    rtl = lang == "ar"
    a, s, c, cov, sd = m["assessment"], m["summary"], m["summary"]["counts"], m["coverage"], m["security_drift"]
    demo = m["data_class"] == "demonstration"
    dtag = f'<p class="demo-inline" role="note">{E(TL["demo_banner"])}</p>' if demo else ""
    p: List[str] = []
    title = f"Alharazin Security - {TL['title']} - {a['date']} - {m['report_id']}"
    p.append(f'<!doctype html><html lang="{lang}" dir="{"rtl" if rtl else "ltr"}"><head><meta charset="utf-8">'
             f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">'
             f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">'
             f"<title>{E(title)}</title><style>{CSS}{_page_css(m)}</style></head><body>")
    p.append(f'<a class="skip" href="#s2">{E(L["skip"])}</a>')
    p.append(f'<header class="brand"><div><div class="wordmark">Alharazin Security</div><div class="slogan" lang="en" dir="ltr">Audit. Fix. Verify. Protect.</div></div>'
             f'<div class="meta">{E(L["report_id"])}: {_ltr(m["report_id"])}</div></header>')
    if demo:
        p.append(f'<div class="demo" role="note">{E(TL["demo_banner"])}</div>')
    p.append("<main>")
    # 1 cover
    warn = a["completion_status"] != "complete"
    p.append(f'<section id="s1" aria-labelledby="h1"><h1 id="h1">{E(a["title"])}</h1>{dtag}<dl class="kv">'
             f'<dt>{E(L["project"])}</dt><dd>{_u(a["project_name"])}</dd><dt>{E(L["date"])}</dt><dd>{_ltr(a["date"])}</dd>'
             f'<dt>{E(L["data_class"])}</dt><dd>{E(label(lang, m["data_class"]))}</dd><dt>{E(L["report_id"])}</dt><dd>{_ltr(m["report_id"])}</dd>'
             f'<dt>{E(L["completion"])}</dt><dd><span class="state">{E(label(lang, a["completion_status"]))}</span></dd></dl>'
             f'{_ov_html(m)}<div class="callout{" warn" if warn else ""}" role="status"><strong>{E(L["completion"])}: {E(label(lang, a["completion_status"]))}.</strong> {_rich(a["completion_detail"])}</div>'
             "</section>")
    # 2 summary
    p.append(f'<section id="s2"><h2>{E(L["s2"])}</h2>{dtag}<p class="headline">{E(s["headline"])}</p><p>{E(s["executive_summary"])}</p>')
    p.append('<div class="cards">' + "".join(f'<div class="card"><b>{v}</b><span>{E(k)}</span></div>' for k, v in [
        (L["findings"], c["total"]), (label(lang, "critical"), c["by_severity"]["critical"]), (label(lang, "high"), c["by_severity"]["high"]),
        (label(lang, "confirmed"), c["by_confidence"]["confirmed"]), (H[lang]["s8"], c["unresolved"])]) + "</div>")
    byid = {f["id"]: f for f in m["findings"]}
    if s["top_priorities"]:
        p.append(f'<h3>{E(L["top"])}</h3><ol>' + "".join(f'<li>{_sev(lang, byid[i]["severity"])} {_title(lang, byid[i])} {_ltr(i)}</li>' for i in s["top_priorities"]) + "</ol>")
    p.append("</section>")
    # 3 scope
    nr = L["not_recorded"]
    p.append(f'<section id="s3"><h2>{E(L["s3"])}</h2>{dtag}<dl class="kv">'
             f'<dt>{E(L["authorized"])}</dt><dd>{" ".join(_ltr(x) for x in a["authorized_scope"]) or E(L["none"])}</dd>'
             f'<dt>{E(L["excluded"])}</dt><dd>{" ".join(_ltr(x) for x in a["excluded_scope"]) or E(L["none"])}</dd>'
             f'<dt>{E(L["mode"])}</dt><dd>{E(label(lang, a["assessment_mode"]))}</dd><dt>{E(L["host"])}</dt><dd>{E(label(lang, a["host_platform"]))}</dd>'
             f'<dt>{E(L["project"])}</dt><dd>{E(a["project_name"])}</dd><dt>{E(L["project_version"])}</dt><dd>{_ltr(a["project_version"]) if a["project_version"] else E(nr)}</dd>'
             f'<dt>{E(L["repo_ref"])}</dt><dd>{_ltr(a["repository_ref"]) if a["repository_ref"] else E(nr)}</dd>'
             f'<dt>{E(L["baseline_ref"])}</dt><dd>{_ltr(a["baseline_ref"]) if a["baseline_ref"] else E(nr)}</dd></dl></section>')
    # 4 overview
    p.append(f'<section id="s4"><h2>{E(L["s4"])}</h2>{dtag}')
    if not m["findings"]:
        p.append(f"<p>{E(TL['empty'])}</p>")
    p.append(_bars([(label(lang, k), c["by_severity"][k], _BAR[k]) for k in SEVERITIES], L["sev_dist"], rtl, L["chart_empty"], L["same_numbers"]))
    p.append(_table(E(L["sev_dist"]), [E(L["severity"]), E(L["count"])], [[_sev(lang, k), str(c["by_severity"][k])] for k in SEVERITIES], (1,)))
    p.append(_table(E(L["conf_dist"]), [E(L["confidence"]), E(L["count"])], [[_conf(lang, k), str(c["by_confidence"][k])] for k in CONFIDENCES], (1,)))
    p.append(_bars([(label(lang, k), c["by_remediation"][k], _BAR[k]) for k in REMEDIATIONS], L["rem_dist"], rtl, L["chart_empty"], L["same_numbers"]))
    p.append(_table(E(L["rem_dist"]), [E(L["remediation"]), E(L["count"])], [[_state(lang, k), str(c["by_remediation"][k])] for k in REMEDIATIONS], (1,)))
    p.append("</section>")
    # 5 detail
    p.append(f'<section id="s5"><h2>{E(L["s5"])}</h2>{dtag}')
    if not m["findings"]:
        p.append(f"<p>{E(TL['empty'])}</p>")
    for f in m["findings"]:
        locs = "<br>".join(_ltr(x["path"] + (f":{x['start_line']}" if x["start_line"] else "")) for x in f["locations"]) or E(L["not_recorded"])
        r, v = f["remediation"], f["verification"]
        p.append(f'<article class="finding" id="f-{E(f["id"])}"><h3>{_title(lang, f)}</h3><dl class="kv"><dt>{E(L["id"])}</dt><dd>{_ltr(f["id"])}</dd>'
                 f'<dt>{E(L["severity"])}</dt><dd>{_sev(lang, f["severity"])}</dd><dt>{E(L["confidence"])}</dt><dd>{_conf(lang, f["confidence"])}</dd>'
                 f'<dt>{E(L["remediation"])}</dt><dd>{_state(lang, r["status"])}{(" — " + _rich(r["approval_scope"])) if r["approval_scope"] else ""}'
                 f'{("<br>" + _rich(r["notes"])) if r["notes"] else ""}</dd>'
                 f'<dt>{E(L["verification"])}</dt><dd>{_state(lang, v["status"])}</dd>'
                 + (f'<dt>{E(L["ver_scope"])}</dt><dd>{_rich(v["scope"])}</dd>' if v["scope"] else "") +
                 f'<dt>{E(L["category"])}</dt><dd>{E(label(lang, f["category"]))}</dd><dt>{E(L["cwe"])}</dt><dd>{" ".join(_ltr(x) for x in f["cwe"]) or E(L["none"])}</dd>'
                 f'<dt>{E(L["evidence_status"])}</dt><dd>{E(label(lang, f["evidence_status"]))}</dd>'
                 f'<dt>{E(L["evidence_refs"])}</dt><dd>{" ".join(_ltr(x) for x in f["evidence_refs"]) or E(L["none"])}</dd>'
                 f'<dt>{E(L["locations"])}</dt><dd>{locs}</dd><dt>{E(L["description"])}</dt><dd>{_u(f["description"])}</dd>'
                 f'<dt>{E(L["impact"])}</dt><dd>{_u(f["impact"])}</dd><dt>{E(L["correction"])}</dt><dd>{_u(f["recommended_correction"])}</dd>'
                 f'<dt>{E(L["human"])}</dt><dd>{E(L["yes"] if v["human_review_required"] else L["no"])}</dd>'
                 f'<dt>{E(L["drift"])}</dt><dd>{E(label(lang, f["drift_state"]))}</dd></dl></article>')
    p.append("</section>")
    # 6 remediation
    p.append(f'<section id="s6"><h2>{E(L["s6"])}</h2>{dtag}')
    p.append(_table(E(L["s6"]), [E(L["remediation"]), E(L["count"])], [[_state(lang, k), str(c["by_remediation"][k])] for k in REMEDIATIONS], (1,)))
    rem = [f for f in m["findings"] if f["remediation"]["status"] != "open"]
    if rem:
        p.append(_table(E(L["approval"]), [E(L["id"]), E(L["status"]), E(L["approval"]), E(L["changed"])],
                        [[_ltr(f["id"]), _state(lang, f["remediation"]["status"]), _rich(f["remediation"]["approval_scope"] or L["none"]),
                          " ".join(_ltr(x) for x in f["remediation"]["changed_locations"]) or E(L["none"])] for f in rem]))
    p.append("</section>")
    # 7 verification
    p.append(f'<section id="s7"><h2>{E(L["s7"])}</h2>{dtag}')
    ver = [f for f in m["findings"] if f["verification"]["status"] != "not_run"]
    for f in ver:
        v = f["verification"]
        p.append(f'<article class="finding"><h3>{_ltr(f["id"])} {_title(lang, f)}</h3><div class="chips">{_state(lang, v["status"])}</div><dl class="kv">'
                 f'<dt>{E(L["ver_scope"])}</dt><dd>{_rich(v["scope"])}</dd>'
                 f'<dt>{E(L["scanners"])}</dt><dd>{"<br>".join(_ltr(x["name"]) + " (" + _ltr(x["version"]) + "): " + E(x["result"]) for x in v["scanners"]) or E(L["none"])}</dd>'
                 f'<dt>{E(L["tests"])}</dt><dd>{"<br>".join(E(x["name"]) + ": " + E(label(lang, x["result"])) for x in v["tests"]) or E(L["none"])}</dd>'
                 f'<dt>{E(L["human"])}</dt><dd>{E(L["yes"] if v["human_review_required"] else L["no"])}</dd></dl></article>')
    gates = m.get("repair_gates") or []
    if gates:
        p.append(_table(E(L["gates"]), [E(L["target"]), E(L["location"]), E(L["result"]), E(L["matched"])],
                        [[_ltr(g["target_id"]), _ltr(g["file"] + (f":{g['line']}" if g["line"] else "")), _state(lang, g["result"]),
                          " ".join(_ltr(i) for i in g["matched_finding_ids"]) or E(L["none"])] for g in gates]))
        p.append('<ul class="plain">' + "".join(f"<li>{_rich(g['statement'])}</li>" for g in gates) + "</ul>")
    if not ver and not gates:
        p.append(f"<p>{E(L['no_verification'])}</p>")
    p.append(f'<p class="callout">{E(TL["h05"])}</p></section>')
    # 8 unresolved
    p.append(f'<section id="s8"><h2>{E(L["s8"])}</h2>{dtag}')
    un = [f for f in m["findings"] if f["remediation"]["status"] in ("open", "approved")]
    if un:
        p.append(_table(E(L["s8"]), [E(L["id"]), E(L["title"]), E(L["severity"]), E(L["confidence"]), E(L["location"])],
                        [[_ltr(f["id"]), _title(lang, f), _sev(lang, f["severity"]), _conf(lang, f["confidence"]),
                          "<br>".join(_ltr(x["path"]) for x in f["locations"]) or E(L["not_recorded"])] for f in un]))
    else:
        p.append(f"<p>{E(TL['none_unresolved'])}</p>")
    p.append("</section>")
    # 9 coverage
    iso = cov["isolation"]
    p.append(f'<section id="s9"><h2>{E(L["s9"])}</h2>{dtag}')
    if cov["units_total"] is None:                  # no coverage ledger: said, never shown as zeros (table and chart)
        p.append(f'<h3>{E(L["units"])}</h3><p class="callout">{E(TL["no_ledger"])}</p>')
    else:
        p.append(_bars([(L[k], cov[k], "#0050FF") for k in ("units_total", "units_completed", "units_failed", "units_skipped")], L["units_chart"], rtl,
                       L["chart_empty"], L["same_numbers"]))
        p.append(_table(E(L["units"]), [E(L["units_total"]), E(L["units_completed"]), E(L["units_failed"]), E(L["units_skipped"])],
                        [[str(cov["units_total"]), str(cov["units_completed"]), str(cov["units_failed"]), str(cov["units_skipped"])]], (0, 1, 2, 3)))
    if cov["scanners"]:
        p.append(_table(E(L["scanners"]), [E(L["scanner"]), E(L["version"]), E(L["scope"]), E(L["status"])],
                        [[_ltr(x["name"]), _ltr(x["version"]), _ltr(x["scope"]), _state(lang, x["status"])] for x in cov["scanners"]]))
    for key, items in (("checked", [label(lang, x) for x in cov["checked_areas"]]), ("unchecked", cov["unchecked_areas"])):
        p.append(f'<h3>{E(L[key])}</h3>' + ('<ul class="plain">' + "".join(f"<li>{_rich(x)}</li>" for x in items) + "</ul>" if items else f"<p>{E(L['none'])}</p>"))
    p.append(f'<h3>{E(L["limitations"])}</h3><ul class="plain">' + "".join(f"<li>{_rich(x)}</li>" for x in cov["limitations"]) + "</ul>")
    p.append(f'<h3>{E(L["isolation"])}</h3><dl class="kv"><dt>{E(L["iso_mode"])}</dt><dd>{_ltr(iso["mode"])}</dd><dt>{E(L["iso_class"])}</dt>'
             f'<dd><strong>{E(label(lang, iso["classification"]))}</strong></dd></dl>'
             + ('<ul class="plain">' + "".join(f"<li>{_rich(x)}</li>" for x in iso["limitations"]) + "</ul>" if iso["limitations"] else "") + "</section>")
    lens = _lens_html(m)
    if lens:                            # 0.6.0 analysis lenses (reportmodel.build_lenses), between coverage and SDI
        p.append(f'<section id="s-lens"><h2>{E(L["s_lens"])}</h2>{dtag}{lens}</section>')
    # 10 SDI
    p.append(f'<section id="s10"><h2>{E(L["s10"])}</h2>{dtag}')
    rows = [[E(L["before"]), _nm(sd["baseline"]["value"], lang)], [E(L["after"]), _nm(sd["current"]["value"], lang)],
            [E(L["delta"]) + (" — " + E(label(lang, "not_comparable")) if sd["comparability"] == "not_comparable" else ""),
             E(label(lang, "not_comparable")) if sd["comparability"] == "not_comparable" else _nm(sd["delta"], lang, True)],
            [E(L["finding_count"]) + " (" + E(T[lang]["before"]) + ")", _nm(sd["baseline"]["finding_count"], lang)],
            [E(L["finding_count"]) + " (" + E(T[lang]["after"]) + ")", _nm(sd["current"]["finding_count"], lang)],
            [E(L["new"]), _nm(sd["new"], lang)], [E(L["persistent"]), _nm(sd["persistent"], lang)], [E(L["absent"]), _nm(sd["absent_under_scanner"], lang)],
            [E(L["comparability"]), E(label(lang, sd["comparability"]))]]
    p.append(_table(E(L["s10"]), [E(L["metric"]), E(L["value"])], rows, (1,)))
    if sd["comparability"] == "comparable" and sd["baseline"]["value"] is not None and sd["current"]["value"] is not None:
        p.append(_bars([(T[lang]["before"], _chartnum(sd["baseline"]["value"]), "#5f6b7a"), (T[lang]["after"], _chartnum(sd["current"]["value"]), "#0050FF")],
                       L["sdi_chart"], rtl, L["chart_empty"], L["same_numbers"]))
    if sd["comparability"] == "not_comparable":
        p.append(f'<p class="callout warn">{E(TL["not_comparable"])}</p>')
    p.append('<ul class="plain">' + "".join(f"<li>{_rich(x)}</li>" for x in sd["comparability_notes"]) + "</ul>")
    head, rows = _evo_rows(m)
    if rows:
        p.append(f'<h3>{E(L["evolution"])}</h3><p>{E(L["evo_note"])}</p>')
        p.append(_table(E(L["evolution"]), [E(h) for h in head], [[_html_cell(lang, c) for c in r] for r in rows], (2, 3, 4, 5, 6, 7)))
        p.extend(f"<p>{E(x['label'])}: {_rich(n)}</p>" for x in sd["evolution"] for n in x["notes"])
        p.append(_bars([(x["label"], _chartnum(x["value"]), "#0050FF") for x in sd["evolution"]], L["evo_chart"], rtl, L["chart_empty"], L["same_numbers"]))
    mi = sd.get("method_inputs")
    if mi:
        head, rows = _sdi_input_rows(lang, mi)
        p.append(f'<h3>{E(L["sdi_inputs"])}</h3><p><strong>{E(L["formula"])}:</strong> {_rich(mi["formula"])}</p>')
        p.append(_table(E(L["sdi_inputs"]), [E(h) for h in head], [[_sev(lang, r[0]), *map(E, r[1:])] for r in rows], (1, 2, 3)))
        p.append(_table(E(L["weight"]), [E(L["cwe"]), E(L["weight"])],
                        [[_ltr(c), E(_nm(v, lang))] for c, v in mi["cwe_weights"].items()] + [[E(L["other_cwe"]), E(_nm(mi["unknown_cwe_weight"], lang))]], (1,)))
    p.append("</section>")
    # 11 recommendations
    p.append(f'<section id="s11"><h2>{E(L["s11"])}</h2>{dtag}')
    if m["recommendations"]:
        p.append("<ol>" + "".join(f'<li><strong>{_rich(r["title"])}</strong> — {E(r["rationale"])} ({E(L["effort"])}: {E(label(lang, r["effort"]))}{SEMI[lang]}{E(L["findings"])}: '
                                  f'{" ".join(_ltr(i) for i in r["finding_ids"])})</li>' for r in m["recommendations"]) + "</ol>")
    else:
        p.append(f"<p>{E(L['no_recs'])}</p>")
    p.append("</section>")
    # 12 appendix
    ap, rd = m["appendix"], m["redaction"]
    p.append(f'<section id="s12"><h2>{E(L["s12"])}</h2>{dtag}<h3>{E(L["methodology"])}</h3><p>{E(ap["methodology"])}</p>'
             f'<h3>{E(L["evidence_index"])}</h3>')
    p.append(_table(E(L["evidence_index"]), [E(L["id"]), E(L["kind"]), E(L["evidence_refs"])],
                    [[_ltr(x["id"]), E(label(lang, x["kind"])), _ltr(x["redacted_ref"])] for x in ap["evidence_index"]]) if ap["evidence_index"] else f"<p>{E(L['no_evidence'])}</p>")
    p.append(f'<h3>{E(L["glossary"])}</h3><dl class="kv">' + "".join(f'<dt>{E(g["term"])}</dt><dd>{E(g["definition"])}</dd>' for g in ap["glossary"]) + "</dl>")
    p.append(f'<h3>{E(L["redaction"])}</h3><p>{_rich(L["redaction_stmt"].format(v=_tick(rd["rules_version"]), n=rd["redacted_field_count"]))}</p>'
             f'<p>{E(L["pdf_note"])}</p></section></main>')
    p.append(f'<footer><span>Alharazin Security · Audit. Fix. Verify. Protect.</span><span>{E(L["report_id"])}: {_ltr(m["report_id"])} · '
             f'{E(label(lang, m["data_class"]))}</span></footer></body></html>')
    return "".join(p)


# ------------------------------------------------------------------ Markdown
def _md(s) -> str:
    s = str(s).replace("\r", " ").replace("\n", " ").replace("\\", "\\\\")
    for ch in "`*_[]<>|#!~&":
        s = s.replace(ch, "\\" + ch)
    return s


def _mc(s) -> str:
    return "`" + str(s).replace("`", "'").replace("\n", " ").replace("|", "\\|") + "`"


def _mdr(s) -> str:
    return "".join(_mc(x) if i % 2 else _md(x) for i, x in enumerate(_TICK.split(str(s))))


def _mtitle(f) -> str:
    return (_mdr(f["title_label"]) + ": " if f.get("title_label") else "") + _md(f["title"])


def _mt(head: List[str], rows: List[List[str]]) -> List[str]:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(r) + " |" for r in rows] + [""]


def render_markdown(m: dict) -> str:
    lang = m["language"]
    L, TL = H[lang], T[lang]
    cm, sc = COMMA[lang], SEMI[lang]
    a, s, c, cov, sd = m["assessment"], m["summary"], m["summary"]["counts"], m["coverage"], m["security_drift"]
    demo = ["> **" + _md(TL["demo_banner"]) + "**", ""] if m["data_class"] == "demonstration" else []
    o: List[str] = (['<div dir="rtl">', ""] if lang == "ar" else []) + ["# Alharazin Security", "", "*Audit. Fix. Verify. Protect.*", ""] + demo
    o += [f"## 1. {_md(a['title'])}", ""] + demo + _mt([_md(L["metric"]), _md(L["value"])], [
        [_md(L["project"]), _md(a["project_name"])], [_md(L["date"]), _mc(a["date"])], [_md(L["data_class"]), _md(label(lang, m["data_class"]))],
        [_md(L["report_id"]), _mc(m["report_id"])], [_md(L["completion"]), "**" + _md(label(lang, a["completion_status"])) + "**"]])
    ov_counts, (ac_st, ac_why), ov_sdi, ov_d = _ov(m)
    o += [f"**{_md(L['overview'])}**", ""] + _mt([_md(L["metric"]), _md(L["value"])], [[_md(k), str(v)] for k, v in ov_counts] + [
        [_md(L["ov_completeness"]), f"**{_md(ac_st)}** — {_mdr(ac_why)}"],
        [_md(L["ov_sdi"]), _mdr(ov_sdi).replace("{d}", _bidi(lang, _md(ov_d))) if ov_d is not None else _mdr(ov_sdi)]])
    o += [f"> **{_md(L['completion'])}: {_md(label(lang, a['completion_status']))}.** {_mdr(a['completion_detail'])}", ""]
    o += [f"## 2. {_md(L['s2'])}", ""] + demo + [f"**{_md(s['headline'])}**", "", _md(s["executive_summary"]), ""]
    o += _mt([_md(L["metric"]), _md(L["count"])], [[_md(L["findings"]), str(c["total"])], [_md(L["s8"]), str(c["unresolved"])]])
    byid = {f["id"]: f for f in m["findings"]}
    if s["top_priorities"]:
        o += [f"**{_md(L['top'])}**", ""] + [f"{n}. {_md(label(lang, byid[i]['severity']))}: {_mtitle(byid[i])} ({_mc(i)})" for n, i in enumerate(s["top_priorities"], 1)] + [""]
    nr = L["not_recorded"]
    o += [f"## 3. {_md(L['s3'])}", ""] + demo + _mt([_md(L["metric"]), _md(L["value"])], [
        [_md(L["authorized"]), cm.join(_mc(x) for x in a["authorized_scope"]) or _md(L["none"])],
        [_md(L["excluded"]), cm.join(_mc(x) for x in a["excluded_scope"]) or _md(L["none"])],
        [_md(L["mode"]), _md(label(lang, a["assessment_mode"]))], [_md(L["host"]), _md(label(lang, a["host_platform"]))],
        [_md(L["project_version"]), _mc(a["project_version"]) if a["project_version"] else _md(nr)],
        [_md(L["repo_ref"]), _mc(a["repository_ref"]) if a["repository_ref"] else _md(nr)],
        [_md(L["baseline_ref"]), _mc(a["baseline_ref"]) if a["baseline_ref"] else _md(nr)]])
    o += [f"## 4. {_md(L['s4'])}", ""] + demo + ([_md(TL["empty"]), ""] if not m["findings"] else [])
    o += _mt([_md(L["severity"]), _md(L["count"])], [[_md(label(lang, k)), str(c["by_severity"][k])] for k in SEVERITIES])
    o += _mt([_md(L["confidence"]), _md(L["count"])], [[_md(conf_label(lang, k)), str(c["by_confidence"][k])] for k in CONFIDENCES])
    o += _mt([_md(L["remediation"]), _md(L["count"])], [[_md(label(lang, k)), str(c["by_remediation"][k])] for k in REMEDIATIONS])
    o += [f"## 5. {_md(L['s5'])}", ""] + demo + ([_md(TL["empty"]), ""] if not m["findings"] else [])
    for f in m["findings"]:
        r, v = f["remediation"], f["verification"]
        o += [f"### {_mtitle(f)}", "",
              f"- **{_md(L['id'])}:** {_mc(f['id'])}",
              f"- **{_md(L['severity'])}:** {_md(label(lang, f['severity']))}",
              f"- **{_md(L['confidence'])}:** {_md(conf_label(lang, f['confidence']))}",
              f"- **{_md(L['evidence_status'])}:** {_md(label(lang, f['evidence_status']))}",
              f"- **{_md(L['remediation'])}:** {_md(label(lang, r['status']))}" + (f" — {_mdr(r['approval_scope'])}" if r["approval_scope"] else "") + (f" — {_mdr(r['notes'])}" if r["notes"] else ""),
              f"- **{_md(L['verification'])}:** {_md(label(lang, v['status']))}"] + ([f"- **{_md(L['ver_scope'])}:** {_mdr(v['scope'])}"] if v["scope"] else []) + [
              f"- **{_md(L['category'])}:** {_md(label(lang, f['category']))} · **{_md(L['cwe'])}:** {cm.join(_mc(x) for x in f['cwe']) or _md(L['none'])}",
              f"- **{_md(L['evidence_refs'])}:** {cm.join(_mc(x) for x in f['evidence_refs']) or _md(L['none'])}",
              f"- **{_md(L['locations'])}:** " + (cm.join(_mc(x["path"] + (f":{x['start_line']}" if x["start_line"] else "")) for x in f["locations"]) or _md(nr)),
              f"- **{_md(L['human'])}:** {_md(L['yes'] if v['human_review_required'] else L['no'])} · **{_md(L['drift'])}:** {_md(label(lang, f['drift_state']))}", "",
              f"**{_md(L['description'])}:** {_md(f['description'])}", "", f"**{_md(L['impact'])}:** {_md(f['impact'])}", "",
              f"**{_md(L['correction'])}:** {_md(f['recommended_correction'])}", ""]
    o += [f"## 6. {_md(L['s6'])}", ""] + demo + _mt([_md(L["remediation"]), _md(L["count"])], [[_md(label(lang, k)), str(c["by_remediation"][k])] for k in REMEDIATIONS])
    rem = [f for f in m["findings"] if f["remediation"]["status"] != "open"]
    if rem:
        o += _mt([_md(L["id"]), _md(L["status"]), _md(L["approval"]), _md(L["changed"])],
                 [[_mc(f["id"]), _md(label(lang, f["remediation"]["status"])), _mdr(f["remediation"]["approval_scope"] or L["none"]),
                   cm.join(_mc(x) for x in f["remediation"]["changed_locations"]) or _md(L["none"])] for f in rem])
    o += [f"## 7. {_md(L['s7'])}", ""] + demo
    ver = [f for f in m["findings"] if f["verification"]["status"] != "not_run"]
    if ver:
        o += _mt([_md(L["id"]), _md(L["status"]), _md(L["ver_scope"]), _md(L["scanners"]), _md(L["tests"]), _md(L["human"])],
                 [[_mc(f["id"]), _md(label(lang, f["verification"]["status"])), _mdr(f["verification"]["scope"]),
                   sc.join(f"{_mc(x['name'])} ({_mc(x['version'])}): {_md(x['result'])}" for x in f["verification"]["scanners"]) or _md(L["none"]),
                   sc.join(f"{_md(x['name'])}: {_md(label(lang, x['result']))}" for x in f["verification"]["tests"]) or _md(L["none"]),
                   _md(L["yes"] if f["verification"]["human_review_required"] else L["no"])] for f in ver])
    gates = m.get("repair_gates") or []
    if gates:
        o += [f"**{_md(L['gates'])}**", ""] + _mt([_md(L["target"]), _md(L["location"]), _md(L["result"]), _md(L["matched"])],
                                                    [[_mc(g["target_id"]), _mc(g["file"] + (f":{g['line']}" if g["line"] else "")),
                                                      _md(label(lang, g["result"])), cm.join(_mc(i) for i in g["matched_finding_ids"]) or _md(L["none"])]
                                                     for g in gates]) + [f"- {_mdr(g['statement'])}" for g in gates] + [""]
    if not ver and not gates:
        o += [_md(L["no_verification"]), ""]
    o += ["> " + _md(TL["h05"]), ""]
    o += [f"## 8. {_md(L['s8'])}", ""] + demo
    un = [f for f in m["findings"] if f["remediation"]["status"] in ("open", "approved")]
    o += _mt([_md(L["id"]), _md(L["title"]), _md(L["severity"]), _md(L["confidence"]), _md(L["location"])],
             [[_mc(f["id"]), _mtitle(f), _md(label(lang, f["severity"])), _md(conf_label(lang, f["confidence"])),
               cm.join(_mc(x["path"]) for x in f["locations"]) or _md(nr)] for f in un]) if un else [_md(TL["none_unresolved"]), ""]
    iso = cov["isolation"]
    o += [f"## 9. {_md(L['s9'])}", ""] + demo + ([f"**{_md(L['units'])}:** {_md(TL['no_ledger'])}", ""] if cov["units_total"] is None else
                                                 _mt([_md(L["units_total"]), _md(L["units_completed"]), _md(L["units_failed"]), _md(L["units_skipped"])],
                                                     [[str(cov["units_total"]), str(cov["units_completed"]), str(cov["units_failed"]), str(cov["units_skipped"])]]))
    if cov["scanners"]:
        o += _mt([_md(L["scanner"]), _md(L["version"]), _md(L["scope"]), _md(L["status"])],
                 [[_mc(x["name"]), _mc(x["version"]), _mc(x["scope"]), _md(label(lang, x["status"]))] for x in cov["scanners"]])
    for key, items in (("checked", [label(lang, x) for x in cov["checked_areas"]]), ("unchecked", cov["unchecked_areas"])):
        o += [f"**{_md(L[key])}**", ""] + ([f"- {_mdr(x)}" for x in items] or [_md(L["none"])]) + [""]
    o += [f"**{_md(L['limitations'])}**", ""] + [f"- {_mdr(x)}" for x in cov["limitations"]] + [""]
    o += [f"**{_md(L['isolation'])}:** {_mc(iso['mode'])} — **{_md(label(lang, iso['classification']))}**", ""] + [f"- {_mdr(x)}" for x in iso["limitations"]] + [""]
    lens = _lens_md(m)
    k = 1 if lens else 0                # 0.6.0: the analysis-lens section is number 10 when present; later sections move up by one
    if lens:
        o += [f"## 10. {_md(L['s_lens'])}", ""] + demo + lens
    o += [f"## {10 + k}. {_md(L['s10'])}", ""] + demo + _mt([_md(L["metric"]), _md(L["value"])], [
        [_md(L["before"]), _md(_nm(sd["baseline"]["value"], lang))], [_md(L["after"]), _md(_nm(sd["current"]["value"], lang))],
        [_md(L["delta"]) + (" — " + _md(label(lang, "not_comparable")) if sd["comparability"] == "not_comparable" else ""),
         _md(label(lang, "not_comparable")) if sd["comparability"] == "not_comparable" else _bidi(lang, _md(_nm(sd["delta"], lang, True)))],
        [_md(L["finding_count"]) + " (" + _md(T[lang]["before"]) + ")", _md(_nm(sd["baseline"]["finding_count"], lang))],
        [_md(L["finding_count"]) + " (" + _md(T[lang]["after"]) + ")", _md(_nm(sd["current"]["finding_count"], lang))],
        [_md(L["new"]), _md(_nm(sd["new"], lang))], [_md(L["persistent"]), _md(_nm(sd["persistent"], lang))],
        [_md(L["absent"]), _md(_nm(sd["absent_under_scanner"], lang))], [_md(L["comparability"]), _md(label(lang, sd["comparability"]))]])
    if sd["comparability"] == "not_comparable":
        o += ["> **" + _md(TL["not_comparable"]) + "**", ""]
    o += [f"- {_mdr(x)}" for x in sd["comparability_notes"]] + [""]
    head, rows = _evo_rows(m)
    if rows:
        signed = lambda c: c[0] == "n" and str(c[1])[:1] in ("+", "-")          # a signed delta stays LTR in an Arabic line
        o += [f"### {_md(L['evolution'])}", "", _md(L["evo_note"]), ""] + _mt([_md(h) for h in head], [[_bidi(lang, _md_cell(lang, c)) if signed(c)
                                                                                                       else _md_cell(lang, c) for c in r] for r in rows])
        o += [f"- {_md(x['label'])}: {_mdr(n)}" for x in sd["evolution"] for n in x["notes"]] + ([""] if any(x["notes"] for x in sd["evolution"]) else [])
    mi = sd.get("method_inputs")
    if mi:
        head, rows = _sdi_input_rows(lang, mi)
        o += [f"### {_md(L['sdi_inputs'])}", "", f"**{_md(L['formula'])}:** {_mdr(mi['formula'])}", ""]
        o += _mt([_md(h) for h in head], [[_md(label(lang, r[0])), *map(_md, r[1:])] for r in rows])
        o += _mt([_md(L["cwe"]), _md(L["weight"])], [[_mc(c), _md(_nm(v, lang))] for c, v in mi["cwe_weights"].items()]
                 + [[_md(L["other_cwe"]), _md(_nm(mi["unknown_cwe_weight"], lang))]])
    o += [f"## {11 + k}. {_md(L['s11'])}", ""] + demo
    o += [f"{r['priority']}. **{_mdr(r['title'])}** — {_md(r['rationale'])} ({_md(L['effort'])}: {_md(label(lang, r['effort']))}{sc}{_md(L['findings'])}: "
          f"{cm.join(_mc(i) for i in r['finding_ids'])})" for r in m["recommendations"]] or [_md(L["no_recs"])]
    ap, rd = m["appendix"], m["redaction"]
    o += ["", f"## {12 + k}. {_md(L['s12'])}", ""] + demo + [f"### {_md(L['methodology'])}", "", _md(ap["methodology"]), "", f"### {_md(L['evidence_index'])}", ""]
    o += _mt([_md(L["id"]), _md(L["kind"]), _md(L["evidence_refs"])], [[_mc(x["id"]), _md(label(lang, x["kind"])), _mc(x["redacted_ref"])] for x in ap["evidence_index"]]) \
        if ap["evidence_index"] else [_md(L["no_evidence"]), ""]
    o += [f"### {_md(L['glossary'])}", ""] + [f"- **{_md(g['term'])}:** {_md(g['definition'])}" for g in ap["glossary"]] + [""]
    o += [f"### {_md(L['redaction'])}", "", _mdr(L["redaction_stmt"].format(v=_tick(rd["rules_version"]), n=rd["redacted_field_count"])), "",
          "---", "", f"Alharazin Security · {_md(L['report_id'])} {_mc(m['report_id'])} · {_md(label(lang, m['data_class']))}", ""]
    if lang == "ar":
        o += ["</div>", ""]
    return "\n".join(o)


# ------------------------------------------------------------------ JSON / SARIF
def render_json(m: dict) -> str:
    return json.dumps(m, ensure_ascii=False, indent=2) + "\n"


_BASELINE = {"new": "new", "persistent": "unchanged", "absent_under_scanner": "absent"}


def render_sarif(m: dict) -> dict:
    from .sarif_export import _LEVEL, _SECSEV, SARIF_SCHEMA, suppression
    rules: Dict[str, dict] = {}
    results = []
    for f in m["findings"]:
        rid = f["category"] + "/" + (f["cwe"][0] if f["cwe"] else "uncategorized")
        rules.setdefault(rid, {"id": rid, "name": rid, "shortDescription": {"text": rid}, "help": {"text": f["recommended_correction"]},
                               "properties": {"tags": list(f["cwe"])}})
        up = "INFO" if f["severity"] == "informational" else f["severity"].upper()
        props = {"alharazin_finding_id": f["id"], "severity": f["severity"], "confidence": f["confidence"], "evidence_status": f["evidence_status"],
                 "evidence_refs": f["evidence_refs"], "impact": f["impact"], "recommended_correction": f["recommended_correction"],
                 "remediation": f["remediation"], "verification": f["verification"], "drift_state": f["drift_state"],
                 "security-severity": _SECSEV[up], "report_id": m["report_id"], "data_class": m["data_class"]}
        t = f["title"].rstrip(". ")
        base = {"ruleId": rid, "level": _LEVEL[up],                # G7: the description alone when it already starts with the title
                "message": {"text": f["description"] if f["description"].startswith(t) else t + ". " + f["description"]},
                "partialFingerprints": {"alharazinFindingId/v1": hashlib.sha256(f["id"].encode()).hexdigest()[:32]}, "properties": props}
        st = f["remediation"]["status"]
        if st in ("corrected", "false_positive", "duplicate"):   # D-Q7: closed findings are suppressed, as sarif-export does
            base["suppressions"] = [suppression(f["remediation"]["notes"] or f["verification"]["scope"] or label(m["language"], st))]
        if f["drift_state"] in _BASELINE:
            base["baselineState"] = _BASELINE[f["drift_state"]]
        for loc in f["locations"] or [None]:
            r = dict(base)
            if loc:
                pl = {"artifactLocation": {"uri": quote(loc["path"], safe="/"), "uriBaseId": "SRCROOT"}}
                if loc["start_line"]:
                    pl["region"] = {"startLine": loc["start_line"], **({"endLine": loc["end_line"]} if loc["end_line"] else {})}
                r["locations"] = [{"physicalLocation": pl}]
            results.append(r)
    a = m["assessment"]
    done = a["completion_status"] in ("complete", "partial")
    inv = {"executionSuccessful": done}
    if a["completion_status"] != "complete":
        inv["toolExecutionNotifications"] = [{"level": "warning" if done else "error", "message": {"text": f"{a['completion_status']}: {a['completion_detail']}"}}]
    props = {"report_id": m["report_id"], "report_schema": m["schema"], "data_class": m["data_class"], "completion_status": a["completion_status"],
             "headline": m["summary"]["headline"], "counts": m["summary"]["counts"], "limitations": m["coverage"]["limitations"],
             "isolation": m["coverage"]["isolation"], "security_drift": m["security_drift"], "repair_gates": m.get("repair_gates") or [],
             "executive_summary": m["summary"]["executive_summary"], "executive_overview": m["summary"]["overview"],
             "coverage": {k: m["coverage"][k] for k in ("units_total", "units_completed", "units_failed", "units_skipped", "scanners",
                                                     "checked_areas", "unchecked_areas")},
             **({"lenses": m["lenses"]} if m.get("lenses") else {}),
             "note": H[m["language"]]["sarif_note"]}
    if m["data_class"] == "demonstration":
        props["demo_banner"] = T["en"]["demo_banner"]
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Alharazin Security", "version": m["product"]["version"] or "unknown", "rules": list(rules.values())}},
        "originalUriBaseIds": {"SRCROOT": {"description": {"text": "repository root (paths are repository-relative)"}}},
        "invocations": [inv], "results": results, "properties": props}]}


# ------------------------------------------------------------------ PDF
_BROWSERS = ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium",
             "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")


def find_browser() -> Optional[str]:
    for p in _BROWSERS:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    for n in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge"):
        w = shutil.which(n)
        if w:
            return w
    return None


_META = re.compile(rb"/(Creator|Producer|Author|Subject|Keywords)\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)")


def clean_pdf_metadata(data: bytes) -> bytes:
    """Blank every Info entry except Title and the dates, in place and length-preserving, so the cross-reference offsets stay valid."""
    return _META.sub(lambda mt: b" " * len(mt.group(0)), data)


_PDF_STREAM = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)


def _texty(b: bytes) -> bool:
    sample = b[:65536]
    return bool(sample) and sum(32 <= c < 127 or c in (9, 10, 13) for c in sample) / len(sample) >= 0.9


def pdf_streams_text(data: bytes) -> str:
    """Text parts of a PDF for leak checks: everything outside stream bodies (object dictionaries, metadata, annotations, URIs) plus
    every stream, raw or Flate-decoded, that is text (content streams, ToUnicode maps, XMP). Binary streams (embedded fonts, images) are
    skipped: they are not text a reader sees, and random bytes in them matched credential patterns (CI 49333362299, Arabic PDF on Linux)."""
    parts = [_PDF_STREAM.sub(b"stream\nendstream", data).decode("latin-1")]
    for mt in _PDF_STREAM.finditer(data):
        body = mt.group(1)
        try:
            body = zlib.decompress(body)
        except zlib.error:
            pass
        if _texty(body):
            parts.append(body.decode("latin-1"))
    return "\n".join(parts)


def render_pdf(html_text: str, out_path: str, redactor: Redactor, browser: Optional[str] = None, timeout: int = 120) -> dict:
    exe = find_browser() if browser is None else browser
    if not exe or not os.path.isfile(exe) or not os.access(exe, os.X_OK):
        return {"format": "pdf", "status": "unavailable",
                "detail": "PDF toolchain unavailable: no headless Chromium-family browser was found; no PDF was written"}
    with tempfile.TemporaryDirectory(prefix="ahs-pdf-") as tmp:
        src, pdf, prof = os.path.join(tmp, "report.html"), os.path.join(tmp, "out.pdf"), os.path.join(tmp, "profile")
        os.mkdir(prof)
        _io.nofollow_write(html_text, src)
        argv = [exe, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", "--print-to-pdf=" + pdf, "--user-data-dir=" + prof,
                "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking",
                "--disable-component-update", "--disable-default-apps", "--disable-domain-reliability", "--no-service-autorun",
                "--host-resolver-rules=MAP * ~NOTFOUND", "--proxy-server=socks5://127.0.0.1:9", "file://" + quote(src)]
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout, cwd=tmp, check=False)  # nosec B603 - fixed argv, no shell, local browser only
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"format": "pdf", "status": "failed", "detail": f"PDF generation failed: {type(e).__name__}; no PDF was written"}
        if proc.returncode != 0 or not os.path.isfile(pdf) or os.path.getsize(pdf) < 100:
            return {"format": "pdf", "status": "failed", "detail": f"PDF generation failed (browser exit {proc.returncode}); no PDF was written"}
        data = clean_pdf_metadata(_io.oread(pdf, "rb"))
    left = redactor.leaks(pdf_streams_text(data))
    if _META.search(data) or b"/Metadata" in data:
        left.append("PDF metadata")
    if left:
        return {"format": "pdf", "status": "failed", "detail": "PDF refused: redaction check failed (" + ", ".join(left) + "); no PDF was written"}
    _io.nofollow_write(data, out_path)
    return {"format": "pdf", "status": "ok", "file": os.path.basename(out_path), "note": H["en"]["pdf_note"]}


# ------------------------------------------------------------------ all formats from one model
TEXT = {"html": render_html, "md": render_markdown, "json": render_json, "sarif": lambda m: json.dumps(render_sarif(m), ensure_ascii=False, indent=2) + "\n"}


def render_texts(model: dict, formats: Iterable[str], identifiers: Iterable[str] = ()) -> Dict[str, str]:
    """Validate, render, lint and leak-check; returns {format: text}. Raises ReportError and returns nothing on any failure."""
    from .sarif_validate import structural_errors
    errs = validate_model(model)
    if errs:
        raise ReportError("invalid report model: " + "; ".join(errs[:5]))
    red = Redactor(identifiers)
    lc = lint_copy(model)
    out = {}
    for fmt in formats:
        if fmt == "pdf":
            continue
        text = TEXT[fmt](model)
        bad = lint_claims(TEXT[fmt](lc))
        if bad:
            raise ReportError(f"forbidden-claims lint failed for {fmt}: " + ", ".join(bad))
        # HTML: user text is escaped, so a raw < or > is markup; as a separator it cannot glue "token." to "</h3>" into a fake credential
        left = red.leaks(re.sub(r"[<>]", " ", text) if fmt == "html" else text)
        if left:
            raise ReportError(f"redaction failure in {fmt} output (" + ", ".join(left) + "); nothing was written")
        out[fmt] = text
    if "sarif" in out:
        se = structural_errors(json.loads(out["sarif"]))
        if se:
            raise ReportError("SARIF projection is invalid: " + "; ".join(se[:3]))
    return out


def render_all(model: dict, out_dir: str, formats: Iterable[str] = FORMATS, identifiers: Iterable[str] = (), browser: Optional[str] = None) -> dict:
    formats = list(dict.fromkeys(formats))
    unknown = [f for f in formats if f not in FORMATS]
    if unknown:
        raise ReportError("unknown format(s): " + ", ".join(unknown))
    texts = render_texts(model, set(formats) | ({"html"} if "pdf" in formats else set()), identifiers)
    os.makedirs(out_dir, exist_ok=True)
    res = {"report_id": model["report_id"], "data_class": model["data_class"], "ok": True, "outputs": []}
    for fmt in formats:
        if fmt == "pdf":
            st = render_pdf(texts["html"], os.path.join(out_dir, _fname(model, "pdf")), Redactor(identifiers), browser=browser)
            res["ok"] &= st["status"] == "ok"
            res["outputs"].append(st)
            continue
        name = _fname(model, fmt)
        _io.nofollow_write(texts[fmt], os.path.join(out_dir, name))
        res["outputs"].append({"format": fmt, "status": "ok", "file": name})
    return res


# ------------------------------------------------------------------ CLI
def add_parser(sub):
    p = sub.add_parser("report", allow_abbrev=False, help="render the professional report (HTML, PDF, Markdown, JSON, SARIF) from one canonical "
                       "alharazin-report/1 model built from findings.json and optional baseline, fix-check report and coverage ledger")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--findings", help="findings.json (sdi-findings/1) of the current scan or audit")
    src.add_argument("--model", help="re-render an existing alharazin-report/1 JSON (validated and redaction-checked again)")
    p.add_argument("--baseline", help="baseline findings.json for SDI before/after")
    p.add_argument("--fix-report", help="fix-check-report.json from `fix-check`; re-checked with verify-repair (needs --repo and --plan-sha256), "
                   "otherwise shown as an unverified repair claim")
    p.add_argument("--plan-sha256", help="with --fix-report: the plan fingerprint the user authorized (as for verify-repair)")
    p.add_argument("--coverage", help="coverage ledger (sdi-coverage-ledger/1)")
    p.add_argument("--out", required=True, help="output directory")
    p.add_argument("--formats", default=",".join(FORMATS), help="comma-separated subset of html,pdf,md,json,sarif")
    p.add_argument("--lang", choices=("en", "ar"), default="en")
    p.add_argument("--demo", action="store_true", help="demonstration report: inputs must carry data_class=demonstration (mixing is refused)")
    p.add_argument("--project-name", help="display name (redacted like every other field; default with --repo: the checkout directory's name)")
    p.add_argument("--isolation", choices=("container", "os-sandbox", "host", "unknown"), help="isolation mode of the run, when known")
    p.add_argument("--repo", help="git checkout the findings were produced for: only its short HEAD hash and branch name are recorded (no path)")
    p.add_argument("--host-platform", choices=("claude-code", "codex", "gemini-cli", "antigravity", "other"), default="unknown",
                   help="coding-agent host the assessment ran in")
    p.add_argument("--project-version", help="project version shown in the assessment scope (default with --repo: a plain version string from "
                   "its pyproject.toml, package.json or setup.cfg, read as data; else not recorded)")
    g = p.add_argument_group("0.6.0 analysis lenses (presented as recorded; nothing is re-analysed; an input not given is shown as not supplied)")
    g.add_argument("--recon", help="architecture.json from `recon`: AI and agent security, threat model status, stated invariants, infrastructure checks")
    g.add_argument("--threat-model-review", help="the result of `threat-model review --json` (review state, sha256, stale references)")
    g.add_argument("--history", help="history.json from `history` (reintroduced fixes, variants)")
    g.add_argument("--diff-review", help="review.json from `diff-review` (model review plus lexical lenses of one change; not a human review)")
    g.add_argument("--orchestration", help="orchestration.json from the orchestrated audit (security domains covered and not covered)")
    g.add_argument("--series", action="append", default=[], help="an earlier findings.json for the SDI evolution (repeatable, oldest first; "
                   "before --baseline and the current --findings)")
    p.add_argument("--mode", dest="assessment_mode", choices=("focused", "quick", "standard", "comprehensive"),   # `mode` is the subcommand dest
                   help="assessment mode (default: as recorded by the coverage ledger or the findings; else not recorded)")
    return p


def run(args) -> int:
    """Exit 0: every requested format written. 2: invalid input or model (nothing written). 4: other formats written, PDF unavailable or failed."""
    try:
        if args.model:
            model = _io.jload(args.model, encoding="utf-8")
            if args.demo and model.get("data_class") != "demonstration":
                raise ReportError("refusing to mix data classes: --demo given but the model is not demonstration data")
            model = finalize(distrust(model))   # G4: a model file was not verified in this process
        else:
            load = (lambda p: _io.jload(p, encoding="utf-8") if p else None)
            ref = None
            if getattr(args, "repo", None):
                ref = git_ref(args.repo)
                if ref is None:
                    raise ReportError("--repo is not a readable git checkout (only its HEAD hash and branch name would be recorded)")
            name, version, mode = args.project_name, getattr(args, "project_version", None), getattr(args, "assessment_mode", None)
            if getattr(args, "repo", None):
                name = name or os.path.basename(os.path.abspath(args.repo).rstrip(os.sep)) or None      # the directory name only, never a path
                version = version or project_version_from(args.repo)
            ledger = load(args.coverage)
            if ledger is None:   # the coverage ledger audit-report wrote beside findings.json: units and mode (read as data, capped, no symlink)
                led = read_data_file(os.path.join(os.path.dirname(os.path.abspath(args.findings)), "coverage-ledger.json"), 16 * 1024 * 1024)
                try:
                    ledger = json.loads(led) if led else None
                except ValueError:
                    ledger = None
                if not (isinstance(ledger, dict) and ledger.get("schema") == "sdi-coverage-ledger/1" and isinstance(ledger.get("units"), list)
                        and all(isinstance(u, dict) for u in ledger["units"])):
                    ledger = None
            mode = mode or mode_from(ledger)
            fv = None
            if args.fix_report:          # G3: the fix-check JSON is a claim until verify-repair accepts it in this process
                fv = {"ok": False, "checks": [{"check": "--repo checkout given", "ok": False}]}
                if getattr(args, "repo", None):
                    from .repairverify import verify
                    try:
                        fv = verify(args.repo, args.fix_report, plan_sha256=getattr(args, "plan_sha256", None))
                    except Exception as e:   # noqa: BLE001 -- any failure to verify leaves the claim unverified, never corrected
                        fv = {"ok": False, "checks": [{"check": "verify-repair ran (" + type(e).__name__ + ")", "ok": False}]}
            model = build_model(load(args.findings), baseline_doc=load(args.baseline), fix_report=load(args.fix_report),
                                coverage_ledger=ledger, demo=args.demo, lang=args.lang, project_name=name,
                                isolation_mode=args.isolation, host_platform=getattr(args, "host_platform", "unknown"),
                                project_version=version, assessment_mode=mode, repo_ref=ref, fix_verification=fv,
                                recon=load(getattr(args, "recon", None)), threat_review=load(getattr(args, "threat_model_review", None)),
                                history=load(getattr(args, "history", None)), diff_review=load(getattr(args, "diff_review", None)),
                                orchestration=load(getattr(args, "orchestration", None)), series=[load(s) for s in getattr(args, "series", None) or []])
        res = render_all(model, args.out, [f.strip() for f in args.formats.split(",") if f.strip()])
    except (ReportError, OSError, ValueError, KeyError, TypeError) as e:
        print(f"alharazin-security: report refused: {e}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    for g in model.get("repair_gates") or []:      # D-Q1: the report is written, the repair is not applied, and the user is told why
        if g["result"] == "not_applicable":
            print(f"alharazin-security: {g['statement']}", file=sys.stderr)
    for o in res["outputs"]:
        if o["status"] != "ok":
            print(f"alharazin-security: {o['detail']}", file=sys.stderr)
    return 0 if res["ok"] else 4
