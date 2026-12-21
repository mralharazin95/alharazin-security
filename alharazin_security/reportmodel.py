"""Canonical report model (schema alharazin-report/1, docs/product/REPORTING_SPEC.md): built once from existing outputs (sdi-findings/1
findings.json, an optional baseline findings.json, an optional fix-check report, an optional sdi-coverage-ledger/1), redacted, validated,
and then projected to HTML, PDF, Markdown, JSON and SARIF by reportrender. Renderers never recompute or upgrade anything; counts come from
`derive_counts` only and a mismatch refuses the model. Stdlib only."""
from __future__ import annotations

import copy
import datetime
import getpass
import ipaddress
import json
import os
import re
import socket
import uuid
from typing import Dict, Iterable, List, Optional

from . import __version__

SCHEMA_ID = "alharazin-report/1"
RULES_VERSION = "alharazin-redact/1"
PRODUCT = {"name": "Alharazin Security", "slogan": "Audit. Fix. Verify. Protect."}
SEVERITIES = ("critical", "high", "medium", "low", "informational")
CONFIDENCES = ("confirmed", "probable", "needs_validation", "informational")
REMEDIATIONS = ("open", "approved", "unverified_repair", "corrected", "accepted_risk", "false_positive", "duplicate", "not_applicable")
UNRESOLVED = ("open", "approved", "unverified_repair")   # G3: a repair claim verify-repair did not accept is not resolved
_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "informational"}
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


class ReportError(ValueError):
    """The model is invalid, mixes data classes, or redaction failed: nothing is rendered."""


# ------------------------------------------------------------------ labels (en / ar); technical data stays as recorded
T = {
    "en": {
        "title": "Security assessment and remediation report",
        "demo_banner": "DEMONSTRATION DATA — not an assessment result",
        "empty": "No findings were reported within the stated scope and coverage. Unchecked areas are listed under Coverage and limitations.",
        "none_unresolved": "None in this scoped assessment.",
        "not_measured": "not measured",
        "not_comparable": "Not comparable: this difference is not evidence of improvement or regression.",
        "h05": "Trusted verification (H-05) is restricted: the H-05 prototype is not an integrated production solution. Repair-gate results are "
               "scoped checks, not tamper-proof verification against a hostile agent running as the same user. Human review is required.",
        "sandbox": "macOS os-sandbox isolation is RESTRICTED (not complete isolation) because of the named limitations below; use the container "
                   "workflow where they matter.",
        "container": "Container isolation was reported by the run; this report did not independently verify it.",
        "host": "Host agent: the coding agent ran with the host's own permissions, not isolated by Alharazin Security.",
        "score_note": "SDI values are heuristic weighted scores, not a risk rating.",
        "partial_units": "{n} coverage unit(s) were planned, in progress, blocked or deferred and were not reviewed; they are not presented as clean.",
        "headline_empty": "No findings reported within the stated scope; assessment status: {status}.",
        "headline": "{total} finding(s) reported within the stated scope, {unresolved} unresolved; assessment status: {status}.",
        "exec": ("This report covers the authorized scope listed under Assessment scope. {total} finding(s) were reported: {crit} critical, {high} high, "
                 "{med} medium, {low} low, {info} informational. {confirmed} confirmed with a documented evidence record (trusted verification restricted, H-05); {nv} need validation. "
                 "{unresolved} remain unresolved. Absence of a finding is not evidence that none exists; see Coverage and limitations."),
        "complete": "All requested scanners ran and no coverage unit remains open. This does not mean the project is free of defects.",
        "failed_tools": "Scanner(s) that did not complete: {x}. Missing results are not evidence of no findings.",
        "required_missing": "Required scanner(s) missing: {x}.",
        "cat_missing": "Areas with no successful scanner: {x}.",
        "no_tools": "No scanner completed successfully.",
        "rec_title": "Address {n} {category} finding(s){cwe}",
        "rec_rationale": "Highest severity {sev}; confidence {conf}. Apply the recommended correction, then re-run the scoped checks; human review required.",
        "impact": "If exploitable, this weakness could affect confidentiality, integrity or availability within the affected component. Impact is unconfirmed until validated.",
        "fix_generic": "Review the reported location, apply the correction recommended by the rule, and add a regression test.",
        "method": ("Findings come from the scanners and reviews listed under Coverage. Scanner output alone never makes a finding confirmed; confirmed requires "
                   "a documented evidence record. Remediation results are scoped repair-gate checks. The Security Drift Index compares heuristic weighted "
                   "scores of two scans and is only comparable when scanner, version, rules and scope match."),
        "absent": "Absent under scanner {s}, tests passing, human review required.",
        "approval": "Repair plan {p}; authorization recorded outside the tool",
        "unverified": ("Unverified repair claim: the fix-check report was not accepted by verify-repair in this run ({why}), so its result is not "
                       "shown as absent after repair. verify-repair is a same-user consistency check, not tamper-proof (H-05); human review required."),
        "verified": ("Re-checked with verify-repair in this run: the branch matches the ledgered patch under the authorized plan. Same-user "
                     "consistency check, not tamper-proof (H-05); human review required."),
        "unv_not_run": "verify-repair was not run", "unv_failed": "failed checks: {x}",
        "gate_failed": "Repair gate rejected the patch: {x}",
        "fp_note": "Rejected by triage: {x}",
        "file_downgrade": "Confirmed status was not re-verified in this process; shown as needs validation (same boundary as sarif-export).",
        "baseline_none": "No baseline supplied.",
        "scope_changed": "Scan scope changed ({a} -> {b}).",
        "before": "before", "after": "after",
        "test_cmd": "project test command", "sec_tests": "security test(s)", "res_absent": "absent under scanner", "res_rejected": "gate rejected",
        "scanner_default": "configured scanner", "unnamed": "Unnamed project",
        "gate_unmatched": "Repair gate result for target {id} in {file}: {verdict}, not matched to a listed finding.",
        "gate_matched": "Repair gate result for target {id} in {file}: {verdict}; applied to finding(s) {ids} ({basis}).",
        "gate_na": "Repair result not applicable to these findings: {reason}. Target {id} in {file}; it changes no finding's remediation status.",
        "na_no_tip": "the repair report records no graded commit",
        "na_no_ref": "these findings record no source commit, so they cannot be tied to the graded commit {tip}",
        "na_other": "these findings were produced for commit {ref}, but the repair was graded at commit {tip}",
        "na_base": " (the pre-repair base)",
        "na_dirty": "these findings were produced from a working tree with uncommitted changes, not from the graded commit {tip}",
        "na_open": "the targeted finding is still open in these findings ({ids})",
        "sdi_rejected": "SDI counts exclude {n} finding(s) rejected by triage.",
        "head_differs": "{ref} (repository HEAD now {head})",
        "no_sandbox": "No reviewer ran in the macOS os-sandbox in this assessment; where it is used it is RESTRICTED (not complete isolation).",
        "no_ledger": "Coverage ledger not provided: this report has no coverage-unit counts (not zero).",
        "sdi_formula": "SDI = S(after) - S(before); S = sum over counted findings of CWE weight x severity multiplier (divided by kLOC only when lines "
                       "of code are known); findings rejected by triage are not counted.",
        "ov_comparable": "Comparable: SDI delta {d}",
        "ov_not_comparable": "Not comparable: {r}",
        "ov_no_baseline": "No baseline: no before/after comparison was made.",
        "point": "Scan {n}",
    },
    "ar": {
        "title": "تقرير التقييم الأمني والمعالجة",
        "demo_banner": "بيانات توضيحية — ليست نتيجة تقييم (DEMONSTRATION DATA — not an assessment result)",
        "empty": "لم تُسجَّل أي نتائج ضمن النطاق والتغطية المذكورين. المجالات غير المفحوصة مدرجة في قسم «التغطية والقيود».",
        "none_unresolved": "لا توجد نتائج غير معالَجة في هذا التقييم المحدود النطاق.",
        "not_measured": "لم يُقَس",
        "not_comparable": "غير قابل للمقارنة: هذا الفرق ليس دليلاً على تحسّن أو تراجع.",
        "h05": "التحقق الموثوق (H-05) مقيَّد: النموذج الأولي H-05 ليس حلاً إنتاجياً متكاملاً. نتائج بوابة الإصلاح فحوص محدودة النطاق، وليست تحققاً "
               "مقاوماً للعبث في مواجهة وكيل معادٍ يعمل بصلاحيات المستخدم نفسه. المراجعة البشرية مطلوبة.",
        "sandbox": "عزل os-sandbox على macOS مقيَّد (RESTRICTED) وليس عزلاً كاملاً بسبب القيود المسماة أدناه؛ استخدم مسار الحاويات حيث تهم هذه القيود.",
        "container": "أبلغ التشغيل عن عزل بالحاويات، ولم يتحقق هذا التقرير من ذلك تحققاً مستقلاً.",
        "host": "وكيل مضيف: عمل وكيل البرمجة بصلاحيات الجهاز المضيف نفسها، ولم تعزله Alharazin Security.",
        "score_note": "قيم SDI درجات موزونة تقديرية، وليست تصنيفاً للمخاطر.",
        "partial_units": "وحدات تغطية مخطط لها أو قيد التنفيذ أو محجوبة أو مؤجلة لم تُراجَع (العدد: {n})، ولا تُعرض على أنها سليمة.",
        "headline_empty": "لم تُسجَّل نتائج ضمن النطاق المذكور؛ حالة التقييم: {status}.",
        "headline": "عدد النتائج ضمن النطاق المذكور: {total}، غير المعالَجة منها: {unresolved}؛ حالة التقييم: {status}.",
        "exec": ("يغطي هذا التقرير النطاق المصرَّح به المذكور في قسم «نطاق التقييم». عدد النتائج المسجَّلة: {total} (حسب الشدة: حرجة {crit}، "
                 "مرتفعة {high}، متوسطة {med}، منخفضة {low}، معلوماتية {info}). المؤكَّدة بسجل دليل موثَّق (التحقق الموثوق مقيَّد، H-05): {confirmed}؛ والتي تحتاج إلى تحقق: {nv}؛ "
                 "وغير المعالَجة: {unresolved}. غياب النتيجة ليس دليلاً على عدم وجودها؛ راجع قسم «التغطية والقيود»."),
        "complete": "اكتمل عمل جميع الماسحات المطلوبة، ولم تبقَ أي وحدة تغطية مفتوحة. ولا يعني هذا أن المشروع خالٍ من العيوب.",
        "failed_tools": "ماسحات لم تكتمل: {x}. غياب نتائجها ليس دليلاً على عدم وجود نتائج.",
        "required_missing": "ماسحات مطلوبة غير متوفرة: {x}.",
        "cat_missing": "مجالات لم يعمل فيها أي ماسح بنجاح: {x}.",
        "no_tools": "لم يكتمل أي ماسح بنجاح.",
        "rec_title": "معالجة نتائج فئة «{category}»{cwe} — العدد: {n}",
        "rec_rationale": "أعلى شدة: {sev}؛ الثقة: {conf}. طبّق التصحيح الموصى به، ثم أعد تشغيل الفحوص المحدودة النطاق؛ المراجعة البشرية مطلوبة.",
        "impact": "إن كان هذا الضعف قابلاً للاستغلال، فقد يمسّ سرية البيانات أو سلامتها أو توافرها داخل المكوّن المتأثر. ويظل الأثر غير مؤكَّد إلى أن يُتحقَّق منه.",
        "fix_generic": "راجع الموضع المذكور، وطبّق التصحيح الذي توصي به القاعدة، وأضف اختبار انحدار.",
        "method": ("تأتي النتائج من الماسحات والمراجعات المذكورة في قسم «التغطية والقيود». مخرجات الماسح وحدها لا تجعل النتيجة مؤكَّدة؛ فالتأكيد يتطلب سجل دليل موثَّقاً. "
                   "نتائج المعالجة فحوص بوابة إصلاح محدودة النطاق. يقارن مؤشر الانجراف الأمني درجات موزونة تقديرية لفحصين، ولا تصح المقارنة إلا عند تطابق "
                   "الماسح وإصداره وقواعده ونطاقه."),
        "absent": "غير ظاهر تحت الماسح {s}، والاختبارات ناجحة، ويلزم مراجعة بشرية.",
        "approval": "خطة الإصلاح {p}؛ التفويض مسجَّل خارج الأداة",
        "unverified": ("ادعاء إصلاح غير متحقَّق منه: لم يقبل أمر `verify-repair` تقرير `fix-check` في هذا التشغيل ({why})، لذا لا تُعرض نتيجته على أنها "
                       "غير ظاهرة بعد الإصلاح. أمر `verify-repair` فحص اتساق بصلاحيات المستخدم نفسه، وليس مقاوماً للعبث (H-05)؛ ويلزم مراجعة بشرية."),
        "verified": ("أُعيد فحصه بأمر `verify-repair` في هذا التشغيل: يطابق الفرعُ التعديلَ المسجَّل في السجل وفق الخطة المصرَّح بها. وهو فحص اتساق "
                     "بصلاحيات المستخدم نفسه، وليس مقاوماً للعبث (H-05)؛ ويلزم مراجعة بشرية."),
        "unv_not_run": "لم يُشغَّل أمر `verify-repair`", "unv_failed": "فحوص فاشلة: {x}",
        "gate_failed": "رفضت بوابة الإصلاح التعديل: {x}",
        "fp_note": "رُفض عند الفرز: {x}",
        "file_downgrade": "لم يُعَد التحقق من حالة التأكيد في هذه العملية، لذا تُعرض بالحالة «يحتاج إلى تحقق» (الحد نفسه المستخدم في `sarif-export`).",
        "baseline_none": "لم يُقدَّم خط أساس.",
        "scope_changed": "تغيّر نطاق الفحص من {a} إلى {b}.",
        "before": "قبل", "after": "بعد",
        "test_cmd": "أمر اختبارات المشروع", "sec_tests": "اختبارات أمنية", "res_absent": "غير ظاهر تحت الماسح", "res_rejected": "رفضته البوابة",
        "scanner_default": "الماسح المهيأ", "unnamed": "مشروع بلا اسم",
        "gate_unmatched": "نتيجة بوابة الإصلاح للهدف {id} في {file}: {verdict}، ولم تُطابَق مع نتيجة مدرجة.",
        "gate_matched": "نتيجة بوابة الإصلاح للهدف {id} في {file}: {verdict}؛ وطُبِّقت على النتائج: {ids} (أساس المطابقة: {basis}).",
        "gate_na": "نتيجة الإصلاح لا تنطبق على هذه النتائج: {reason}. الهدف {id} في {file}؛ ولا تتغير بها حالة المعالجة لأي نتيجة.",
        "na_no_tip": "لا يسجّل تقرير الإصلاح الإيداع الذي جرى تقييمه",
        "na_no_ref": "لا تسجّل هذه النتائج إيداع المصدر، فلا يمكن ربطها بالإيداع الذي جرى تقييمه {tip}",
        "na_other": "أُنتجت هذه النتائج للإيداع {ref}، بينما جرى تقييم الإصلاح عند الإيداع {tip}",
        "na_base": " (وهو أساس ما قبل الإصلاح)",
        "na_dirty": "أُنتجت هذه النتائج من شجرة عمل فيها تغييرات غير مُودَعة، لا من الإيداع الذي جرى تقييمه {tip}",
        "na_open": "ما زالت النتيجة المستهدفة مفتوحة في هذه النتائج ({ids})",
        "sdi_rejected": "لا تشمل أعداد SDI النتائج التي رُفضت عند الفرز (العدد: {n}).",
        "head_differs": "{ref} (رأس المستودع الآن {head})",
        "no_sandbox": "لم يعمل أي مراجِع داخل os-sandbox على macOS في هذا التقييم؛ وحيث يُستخدم فهو مقيَّد (RESTRICTED) وليس عزلاً كاملاً.",
        "gap_authz": "عيوب التفويض ومنطق العمل والتصميم (مثل IDOR وغياب فحوص الوصول) لا تكشفها هذه الماسحات؛ وتحتاج إلى مراجعة بشرية أو تدقيق مخصص.",
        "gap_rules": "لا تُبلغ الماسحات إلا عمّا تعرفه قواعدها؛ فغياب النتيجة يعني أن هذه القواعد لم تُبلغ عن شيء، لا أن الثغرات غائبة.",
        "no_ledger": "لم يُقدَّم سجل التغطية؛ لذا لا يتضمن هذا التقرير أعداد وحدات التغطية (فهي غير مسجَّلة، وليست صفراً).",
        "sdi_formula": "SDI = S(بعد) - S(قبل)؛ S = مجموع (وزن CWE × معامل الشدة) لكل نتيجة محسوبة (يُقسم على آلاف أسطر الشيفرة فقط عند معرفة عددها)؛ "
                       "النتائج التي رفضها الفرز لا تُحسب.",
        "gate_scope": "قبلت بوابة الإصلاح التعديل ضمن نطاق محدود: النتيجة المستهدفة غير ظاهرة تحت قواعد الماسح {s}، والاختبارات ناجحة؛ وهذا ليس حكماً "
                      "أمنياً على المشروع، ويلزم مراجعة بشرية. نص حكم البوابة كما سجّلته الأداة: {v}",
        "gap_category": "لم يعمل بنجاح أي ماسح من فئة {c}؛ غياب النتائج هنا ليس دليلاً على السلامة.",
        "gap_tool": "الماسح {t} لم يكتمل ({st})؛ السبب كما سجّلته الأداة: {x}",
        "gap_iac": "توجد ملفات بنية تحتية كشيفرة ولم يعمل لها أي ماسح بنجاح؛ التفاصيل كما سجّلتها الأداة: {x}",
        "gap_iac_builtin": "فُحصت ملفات البنية التحتية كشيفرة بالقواعد المعجمية المدمجة فقط، ولم يعمل ماسح خارجي لها؛ التفاصيل كما سجّلتها الأداة: {x}",
        "gap_other": "فجوة تغطية مسجَّلة ({k})؛ النص كما سجّلته الأداة: {x}",
        "gap_dep_private": "لم تُفحص: سجل خاص. حزم من سجل حزم خاص لم تُرسَل أسماؤها إلى أي خدمة عامة لقواعد الثغرات، فلم تُفحص؛ النص كما سجّلته الأداة: {x}",
        "gap_dep": "فحص التبعيات غير مكتمل؛ قلّة التنبيهات هنا أو غيابها ليس دليلاً على خلوّ التبعيات من ثغرات معروفة. النص كما سجّلته الأداة: {x}",
        "engine_note": "ملاحظة مسجَّلة من الأداة: {x}",
        "agent_iso": "حالة عزل الوكيل كما سجّلها فحص الإصلاح: {x}",
        "ov_comparable": "قابل للمقارنة: فرق SDI يساوي {d}",
        "ov_not_comparable": "غير قابل للمقارنة — {r}",
        "ov_no_baseline": "لا يوجد خط أساس: لم تُجرَ مقارنة قبل/بعد.",
        "point": "الفحص {n}",
        "restrictions": ("بيانات المسارات الوصفية (الوجود والحجم والأوقات) مرئية خارج مجلد المستخدمين والأقراص المركّبة ومجلد المستخدم (مواقع النظام والمواقع "
                         "المؤقتة)؛ وداخلها للجذور المسموح بها ومجلداتها الأم فقط؛ أما المحتويات وقوائم الملفات فليست مرئية.",
                         "الشبكة مقيّدة بالمنفذ (TCP 443 وDNS) وليس بالجهة المقصودة.",
                         "مجلد إعدادات وبيانات اعتماد أداة سطر الأوامر نفسها (`CODEX_HOME`) قابل للقراءة والكتابة: رمز الدخول فيه مكشوف لعملية المراجِع "
                         "(أما ملفات الإعدادات والتعليمات والقواعد والأوامر الجاهزة والمهارات والخطافات فغير قابلة للكتابة).",
                         "يُقدَّم محتوى المستودع داخل الطلب كبيانات غير موثوقة؛ ويُخفَّف حقن التعليمات بالتسييج واستبعاد ملفات التعليمات فقط.",
                         "حدود الموارد: زمن المعالج وحجم الملفات وعدد الملفات المفتوحة وعدد العمليات (عمليات المستخدم عند البدء مع هامش ثابت، "
                         "ويحسبها macOS لكل مستخدم)؛ لا حد للذاكرة (يرفض macOS حد مساحة العناوين وحد البيانات).",
                         "الإلغاء: العملية الفرعية التي تستدعي `setsid()` تبقى بعد انتهاء المهلة (لا توجد عملية `subreaper` على macOS)؛ عندها يُسجَّل التشغيل "
                         "فاشلاً ويُبلَّغ عنه، لكن العملية قد تستمر في العمل، ولا تزال خاضعة لملف تعريف العزل نفسه وحدوده."),
    },
}
ENUM = {
    "en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "informational": "Informational",
           "confirmed": "Confirmed", "probable": "Probable", "needs_validation": "Needs validation",
           "documented": "Documented", "partial": "Partial", "missing": "Missing", "not_applicable": "Not applicable",
           "open": "Open", "approved": "Approved for repair", "unverified_repair": "Unverified repair claim", "corrected": "Absent under scanner after repair (scoped)", "accepted_risk": "Accepted risk",
           "false_positive": "False positive", "duplicate": "Duplicate (merged)", "not_run": "Not run", "passed_scoped": "Passed (scoped)", "failed": "Failed",
           "inconclusive": "Inconclusive", "complete": "Complete", "refused": "Refused", "budget_exhausted": "Budget exhausted",
           "new": "New", "persistent": "Persistent", "absent_under_scanner": "Absent under scanner", "reopened": "Reopened", "unknown": "Unknown",
           "comparable": "Comparable", "not_comparable": "Not comparable", "verified": "Verified (method stated under limitations)", "restricted": "RESTRICTED",
           "unverified": "Unverified", "actual": "Assessment results (not demonstration data)", "demonstration": "Demonstration data",
           "pass": "pass", "fail": "fail", "skipped": "skipped",
           "focused": "focused", "quick": "quick", "standard": "standard", "comprehensive": "comprehensive", "not_recorded": "not recorded",
           "claude-code": "Claude Code", "codex": "Codex", "gemini-cli": "Gemini CLI", "antigravity": "Antigravity", "other": "other", "small": "Small", "large": "Large",
           "match_id": "same id", "match_location": "same file, line within 3, same CWE or rule", "match_file_cwe": "same file and CWE",
           "evidence-record": "Evidence record", "conf_informational": "Not rated",
           # 0.6.0 analysis lenses
           "provided": "Provided", "not_supplied": "Input not supplied (not checked in this report)", "not_provided": "No threat model file found",
           "rejected": "Rejected (malformed or holds a secret-like value)", "too_large": "Too large (not used)", "valid": "References hold",
           "stale": "Stale references", "draft": "Draft, not reviewed", "reviewed": "Reviewed by an owner",
           "no_violation_found": "No violation found (not a proof)", "violated": "Violated (candidate, needs validation)",
           "not_checkable": "Not checkable", "vulnerability": "Vulnerability candidate", "hardening": "Hardening note",
           "reintroduced": "Reintroduced pattern", "guard_missing": "Guard missing", "variant": "Variant", "incomplete": "Incomplete",
           "start": "First point", "rc_high": "Reviewer confidence high", "rc_medium": "Reviewer confidence medium",
           "rc_low": "Reviewer confidence low"},
    "ar": {"critical": "حرج", "high": "مرتفع", "medium": "متوسط", "low": "منخفض", "informational": "معلوماتي",
           "confirmed": "مؤكَّد", "probable": "محتمل", "needs_validation": "يحتاج إلى تحقق",
           "documented": "موثَّق", "partial": "جزئي", "missing": "غير متوفر", "not_applicable": "لا ينطبق",
           "open": "مفتوح", "approved": "موافَق على إصلاحه", "unverified_repair": "ادعاء إصلاح غير متحقَّق منه", "corrected": "غير ظاهر تحت الماسح بعد الإصلاح (محدود النطاق)", "accepted_risk": "خطر مقبول",
           "false_positive": "إنذار كاذب", "duplicate": "مكرَّرة (مدمجة)", "not_run": "لم يُشغَّل", "passed_scoped": "ناجح (محدود النطاق)", "failed": "فاشل",
           "inconclusive": "غير حاسم", "complete": "مكتمل", "refused": "مرفوض", "budget_exhausted": "الميزانية مستنفَدة",
           "new": "جديد", "persistent": "مستمر", "absent_under_scanner": "غير ظاهر تحت الماسح", "reopened": "أُعيد فتحه", "unknown": "غير معروف",
           "comparable": "قابل للمقارنة", "not_comparable": "غير قابل للمقارنة", "verified": "متحقَّق منه (الطريقة مذكورة في القيود)", "restricted": "مقيَّد (RESTRICTED)",
           "unverified": "غير متحقَّق منه", "actual": "نتائج تقييم (ليست بيانات توضيحية)", "demonstration": "بيانات توضيحية",
           "pass": "ناجح", "fail": "فاشل", "skipped": "متخطّى",
           "focused": "مركَّز", "quick": "سريع", "standard": "قياسي", "comprehensive": "شامل", "not_recorded": "غير مسجَّل",
           "claude-code": "Claude Code", "codex": "Codex", "gemini-cli": "Gemini CLI", "antigravity": "Antigravity", "other": "أخرى", "small": "صغير", "large": "كبير",
           "match_id": "المعرّف نفسه", "match_location": "الملف نفسه، وسطر ضمن 3، وCWE أو القاعدة نفسها", "match_file_cwe": "الملف نفسه وCWE نفسه",
           "evidence-record": "سجل دليل", "manual": "مراجعة يدوية", "sast": "تحليل ثابت للشيفرة", "secrets": "أسرار وبيانات اعتماد",
           "dependencies": "التبعيات", "iac": "البنية التحتية كشيفرة", "hardening": "تحصين",
           "tool_failed": "فاشل", "tool_not_installed": "غير مثبَّت", "tool_skipped": "متخطّى", "conf_informational": "غير مُقدَّر",
           "provided": "مُقدَّم", "not_supplied": "لم يُقدَّم المُدخل (لم يُفحص في هذا التقرير)", "not_provided": "لم يوجد ملف نموذج تهديد",
           "rejected": "مرفوض (تالف أو يحمل قيمة تشبه سراً)", "too_large": "كبير جداً (لم يُستخدم)", "valid": "المراجع سارية",
           "stale": "مراجع قديمة", "draft": "مسودة، لم تُراجَع", "reviewed": "راجعها مالك المشروع",
           "no_violation_found": "لم يجد الفحص مخالفة (ليس إثباتاً)", "violated": "مخالفة (مرشّحة، تحتاج إلى تحقق)",
           "not_checkable": "غير قابل للفحص", "vulnerability": "مرشّح ثغرة", "reintroduced": "نمط أُعيد إدخاله", "guard_missing": "حارس مفقود",
           "variant": "نمط مماثل", "incomplete": "غير مكتمل", "start": "النقطة الأولى", "rc_high": "ثقة المراجِع مرتفعة",
           "rc_medium": "ثقة المراجِع متوسطة", "rc_low": "ثقة المراجِع منخفضة"},
}


def label(lang: str, value) -> str:
    return ENUM[lang].get(str(value), str(value))


def conf_label(lang: str, value) -> str:
    """Confidence display label. The stored value `informational` stays (JSON compatibility) but is never shown with the severity word."""
    return label(lang, "conf_informational") if value == "informational" else label(lang, value)


COMMA = {"en": ", ", "ar": "، "}
SEMI = {"en": "; ", "ar": "؛ "}


def _first_sentence(s: str) -> str:
    """The first sentence of a product sentence string; a period inside `verbatim engine text` does not end it."""
    out = ""
    for i, part in enumerate(re.split(r"(`[^`]*`)", s)):
        hit = None if i % 2 else re.search(r"[.!?؟](?=\s|$)", part)
        if hit:
            return out + part[:hit.end()]
        out += part
    return out.strip()


def executive_overview(m: dict) -> dict:
    """First-page executive figures, derived only from the model's counts, completion status and SDI block (never stored independently:
    validate_model refuses a model whose overview differs). A non-comparable or baseline-less SDI carries no delta."""
    c, sd, a = m["summary"]["counts"], m["security_drift"], m["assessment"]
    if sd["comparability"] == "comparable" and sd["delta"] is not None:
        sdi = {"status": "comparable", "delta": sd["delta"], "reason": None}
    elif sd["baseline"]["value"] is None:
        sdi = {"status": "no_baseline", "delta": None, "reason": T[m["language"]]["baseline_none"]}
    else:
        sdi = {"status": "not_comparable", "delta": None, "reason": (sd["comparability_notes"] or [label(m["language"], "not_comparable")])[0]}
    return {"total_findings": c["total"], "corrected_scoped": c["by_remediation"]["corrected"], "unresolved": c["unresolved"],
            "false_positives": c["by_remediation"]["false_positive"], "confirmed_with_evidence": c["by_confidence"]["confirmed"],
            "assessment_completeness": {"status": a["completion_status"], "reason": _first_sentence(a["completion_detail"])},
            "sdi_comparison": sdi}


def verbatim(x) -> str:
    """Engine text quoted verbatim inside a localized sentence: a `code span` the renderers show left-to-right (D13)."""
    return "`" + " ".join(str(x).replace("`", "'").split()) + "`"


# Arabic names for the CWEs the product reports most; any other CWE falls back to the category label (D13: an English audit title in an
# Arabic report always gets an Arabic label next to it).
CWE_AR = {
    "CWE-20": "تحقق غير سليم من المدخلات", "CWE-22": "اجتياز المسارات", "CWE-78": "حقن أوامر نظام التشغيل", "CWE-79": "حقن السكربتات عبر المواقع (XSS)",
    "CWE-89": "حقن SQL", "CWE-94": "حقن الشيفرة", "CWE-200": "كشف معلومات حساسة", "CWE-209": "كشف معلومات عبر رسائل الخطأ",
    "CWE-250": "تشغيل بصلاحيات زائدة", "CWE-284": "تحكم غير سليم في الوصول", "CWE-285": "تفويض غير سليم", "CWE-287": "مصادقة غير سليمة",
    "CWE-295": "تحقق غير سليم من الشهادات", "CWE-306": "غياب المصادقة لوظيفة حساسة", "CWE-311": "غياب تشفير البيانات الحساسة",
    "CWE-312": "تخزين معلومات حساسة بنص واضح", "CWE-319": "نقل معلومات حساسة بنص واضح", "CWE-327": "تشفير ضعيف أو معطوب",
    "CWE-330": "عشوائية غير كافية", "CWE-338": "مولّد أرقام عشوائية ضعيف تشفيرياً", "CWE-352": "تزوير الطلبات عبر المواقع (CSRF)",
    "CWE-362": "حالة تسابق", "CWE-384": "تثبيت الجلسة", "CWE-400": "استهلاك موارد غير مضبوط", "CWE-434": "رفع ملفات بلا قيود",
    "CWE-502": "إلغاء تسلسل بيانات غير موثوقة", "CWE-532": "معلومات حساسة في السجلات", "CWE-601": "إعادة توجيه مفتوحة",
    "CWE-611": "كيانات XML خارجية (XXE)", "CWE-613": "انتهاء جلسة غير كافٍ", "CWE-614": "ملف تعريف ارتباط حساس بلا خاصية `Secure`",
    "CWE-639": "تجاوز التفويض عبر مفتاح يتحكم فيه المستخدم (IDOR)", "CWE-732": "صلاحيات غير صحيحة لمورد حساس", "CWE-770": "تخصيص موارد بلا حدود",
    "CWE-798": "بيانات اعتماد مضمَّنة في الشيفرة", "CWE-862": "غياب التفويض", "CWE-863": "تفويض غير صحيح", "CWE-918": "تزوير الطلبات من جهة الخادم (SSRF)",
    "CWE-937": "مكوّن بثغرات معروفة", "CWE-1004": "ملف تعريف ارتباط حساس بلا خاصية `HttpOnly`", "CWE-1104": "مكوّن غير مُصان من طرف ثالث",
    "CWE-1035": "مكوّن بثغرات معروفة",
}
_ARABIC = re.compile("[\u0600-\u06ff]")


def title_label(lang: str, title: str, cwe: str, category: str) -> Optional[str]:
    """Arabic reports: None when the audit title is already Arabic, else an Arabic label from the CWE (or the category)."""
    if lang != "ar" or _ARABIC.search(title or ""):
        return None
    return CWE_AR.get(cwe) or "نتيجة من فئة " + label("ar", category)


def gap_text(lang: str, g: dict) -> str:
    """A recorded coverage gap as report text: as recorded in English; in Arabic a localized sentence with the engine text quoted verbatim."""
    reason = str(g.get("reason") or g.get("kind"))
    if lang != "ar":
        return reason
    L, kind = T["ar"], str(g.get("kind") or "")
    if kind == "category_not_covered":
        return L["gap_category"].format(c=label("ar", g.get("category")))
    if kind.startswith("tool_"):
        return L["gap_tool"].format(t=verbatim(g.get("tool") or "?"), st=label("ar", kind), x=verbatim(reason))
    if kind == "iac_present_not_scanned":
        return L["gap_iac"].format(x=verbatim(reason))
    if kind == "iac_builtin_only":
        return L["gap_iac_builtin"].format(x=verbatim(reason))
    if kind == "dependency_not_checked_private":
        return L["gap_dep_private"].format(x=verbatim(reason))
    if kind.startswith("dependency_"):
        return L["gap_dep"].format(x=verbatim(reason))
    return L["gap_other"].format(k=verbatim(kind), x=verbatim(reason))


# ------------------------------------------------------------------ counts: the ONE function every format uses
def derive_counts(findings: List[dict]) -> dict:
    c = {"total": len(findings), "by_severity": {s: 0 for s in SEVERITIES}, "by_confidence": {s: 0 for s in CONFIDENCES},
         "by_remediation": {s: 0 for s in REMEDIATIONS}, "unresolved": 0}
    for f in findings:
        c["by_severity"][f["severity"]] += 1
        c["by_confidence"][f["confidence"]] += 1
        c["by_remediation"][f["remediation"]["status"]] += 1
        c["unresolved"] += f["remediation"]["status"] in UNRESOLVED
    return c


# ------------------------------------------------------------------ redaction
_HOMEISH = r"(?<![\w.~\-/])(?:/(?:Users|home|root|Volumes|private|mnt|var/folders|tmp)(?:/[^\s\"'<>()\[\]{},;`|]*)?|[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/][^\s\"'<>|]*|file://[^\s\"'<>]*)"


def _secret_patterns():
    from .secretscan import FORMATS
    pats = [re.compile(rx) for _, rx, _ in FORMATS]
    pats += [re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$))"),
             re.compile(r"(?i)\b(?:authorization|bearer|token|password|passwd|pwd|secret|api[_-]?key|cookie)\b\s*[:=]?\s*(?:bearer\s+)?"
                        r"((?=[^\s'\",;]*\d)[^\s'\",;]{8,})"),
             re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@")]
    return pats


def _host_identifiers(host: str) -> set:
    """The hostname is always an identifier, whole. Its first label is added only for a DNS name and only if it has a letter: an IP
    literal (v4 or v6, e.g. a DHCP-provided name) is kept whole but never split, so "192" from 192.168.1.107 cannot match ordinary
    report numbers (RC2-H1)."""
    if not host:
        return set()
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return {host}
    except ValueError:
        pass
    first = host.split(".")[0]
    return {host} | ({first} if re.search(r"[A-Za-z]", first) else set())


def _in_context(name: str) -> str:
    """`name` where it identifies a person or machine: a path segment (/name, \\name, ~name), name@ or @name."""
    n = re.escape(name)
    return r"(?:(?<=[/\\~])" + n + r"(?![A-Za-z0-9])|(?<![A-Za-z0-9])" + n + r"(?=@)|(?<=@)" + n + r"(?![A-Za-z0-9]))"


_VOCAB = None


def _product_vocabulary() -> set:
    """Lower-case words of the report's own static text (all languages, both modules) and fixed product names."""
    global _VOCAB
    if _VOCAB is None:
        words = set()

        def walk(o):
            if isinstance(o, str):
                words.update(w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9_\-]*", o))
            elif isinstance(o, dict):
                for k, v in o.items():
                    walk(k)
                    walk(v)
            elif isinstance(o, (list, tuple)):
                for x in o:
                    walk(x)
        walk(T)
        walk(ENUM)
        try:
            from . import reportrender as _rr
            walk(_rr.H)
        except ImportError:
            pass
        walk(["Alharazin Security", "alharazin-report/1", "sdi-findings/1", "sarif", "runner", "agent"])
        _VOCAB = words
    return _VOCAB


class Redactor:
    """Scrubs credential values, absolute local paths, the local username and hostname, e-mail addresses and international phone numbers
    from every string. `identifiers` adds names to treat like the username (tests use synthetic ones). `leaks` re-checks rendered output."""

    def __init__(self, identifiers: Iterable[str] = ()):
        ids = set(i for i in identifiers if i)
        try:
            ids.add(getpass.getuser())
        except (KeyError, OSError):  # no passwd entry (containers): nothing to add
            pass
        ids |= _host_identifiers(socket.gethostname())
        ids = sorted((i for i in ids if len(i) >= 3), key=len, reverse=True)
        vocab = _product_vocabulary()
        # A name that is also a word of the report's own text ("agent", "report", "runner"): matched only where it identifies someone (a
        # path segment, after "~", next to "@"), so the product's own wording is not taken for a leak. Other names: everywhere, as before.
        self.ids = [i for i in ids if i.lower() not in vocab]
        self.ambiguous = [i for i in ids if i.lower() in vocab]
        self.homes = sorted({p for p in (os.path.expanduser("~"), os.path.realpath(os.path.expanduser("~"))) if len(p) > 1}, key=len, reverse=True)
        self.secrets = _secret_patterns()
        self.count = 0

    def scrub(self, s: str) -> str:
        out = s
        for p in self.secrets:
            out = p.sub(lambda m: m.group(0).replace(m.group(1), "[REDACTED:credential]") if m.group(1) and not m.group(1).startswith("[REDACTED") else m.group(0), out)
        for h in self.homes:
            out = out.replace(h, "[REDACTED:path]")
        out = re.sub(_HOMEISH, "[REDACTED:path]", out)
        out = re.sub(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", "[REDACTED:email]", out)
        out = re.sub(r"(?<![\w+])\+\d[\d \-]{7,}\d", "[REDACTED:phone]", out)
        for i in self.ids:
            out = re.sub(r"(?<![A-Za-z0-9])" + re.escape(i) + r"(?![A-Za-z0-9])", "[REDACTED:identifier]", out, flags=re.I)
        for i in self.ambiguous:
            out = re.sub(_in_context(i), "[REDACTED:identifier]", out, flags=re.I)
        return out

    def walk(self, o):
        if isinstance(o, str):
            r = self.scrub(o)
            self.count += r != o
            return r
        if isinstance(o, list):
            return [self.walk(x) for x in o]
        if isinstance(o, dict):
            return {k: self.walk(v) for k, v in o.items()}
        return o

    def leaks(self, text: str) -> List[str]:
        """What still looks sensitive in a rendered output (kinds only, never the value)."""
        found = []
        for p in self.secrets:
            if any(m.group(1) and not m.group(1).startswith("[REDACTED") for m in p.finditer(text)):
                found.append("credential")
                break
        if any(h in text for h in self.homes) or re.search(_HOMEISH, text):
            found.append("absolute path")
        if any(re.search(r"(?<![A-Za-z0-9])" + re.escape(i) + r"(?![A-Za-z0-9])", text, flags=re.I) for i in self.ids) or \
                any(re.search(_in_context(i), text, flags=re.I) for i in self.ambiguous):
            found.append("local identifier")
        return found


# ------------------------------------------------------------------ forbidden-claims lint (spec section 8)
FORBIDDEN = [
    (re.compile(r"(?i)\bsecure\b"), "secure"),
    (re.compile(r"(?i)\bno (known )?vulnerabilit"), "no vulnerabilities"),
    (re.compile(r"(?i)\bguarantee"), "guaranteed"),
    (re.compile(r"(?i)\bcertified\b"), "certified"),
    (re.compile(r"(?i)\bcompliant\b"), "compliant"),
    (re.compile(r"\bVERIFIED\b"), "unqualified VERIFIED"),
    (re.compile(r"\bACCEPTED\b(?! \(scope: )"), "unqualified ACCEPTED"),
    (re.compile("\u2705"), "check mark without scope"),
    (re.compile(r"(?i)\b(parity|superior|better than|outperforms?)\b[^.\n]{0,40}\bcloudflare\b"), "competitor claim"),
]


# Arabic equivalents, matched on the text without diacritics/tatweel. Whole words only: "أمني" (security-related), "اعتماد" (credentials),
# "يتضمن" and "مضمَّنة" (embedded) are not claims; "آمن" (secure), "مضمون/ضمان" (guaranteed), "معتمد" (certified) and "متوافق" (compliant) are.
_AR_MARKS = re.compile("[\u064b-\u0652\u0670\u0640]")
_AW = "\u0621-\u064a"
AR_FORBIDDEN = [
    (re.compile(f"(?<![{_AW}])(?:ال|و|ف)?آمن(?:ة|ا|ان|تان|ون|ين)?(?![{_AW}])"), "secure (ar)"),
    (re.compile(f"مضمون|(?<![{_AW}])[نيت]ضمن(?![{_AW}])|(?<![{_AW}])(?:ال|ب|و)?ضمان"), "guaranteed (ar)"),
    (re.compile(f"خال(?:ي|ية)? من (?:أي |أية )?(?:ال)?ثغر|(?:لا توجد|لا يوجد|بلا|خلو من|عدم وجود) (?:أي |أية )?(?:ال)?ثغر"), "no vulnerabilities (ar)"),
    (re.compile("ثغر(?:ة|ات) حقيقي"), "unvalidated finding called real (ar)"),
    (re.compile(f"(?<![{_AW}])(?:ال)?معتمد(?:ة)?(?![{_AW}])"), "certified (ar)"),
    (re.compile(f"(?<![{_AW}])(?:ال)?متوافق(?:ة)?(?![{_AW}])"), "compliant (ar)"),
]


def lint_claims(text: str) -> List[str]:
    bare = _AR_MARKS.sub("", text)
    return [name for rx, name in FORBIDDEN if rx.search(text)] + [name for rx, name in AR_FORBIDDEN if rx.search(bare)]


def lint_copy(model: dict) -> dict:
    """The model with user-sourced narrative (finding text, project name) replaced by neutral placeholders, so the lint judges what the
    report itself claims, not quoted scanner text (a rule message may legitimately say 'set the Secure flag')."""
    m = copy.deepcopy(model)
    m["assessment"]["project_name"] = "project"
    for f in m["findings"]:
        for k in ("title", "description", "impact", "recommended_correction", "category"):
            f[k] = "finding text"
        f["title_label"] = "label" if f.get("title_label") else None    # CWE names (e.g. the cookie `Secure` flag) are not claims
        f["remediation"]["notes"] = "note" if f["remediation"]["notes"] else None
    for r in m["recommendations"]:
        r["title"] = "recommendation"
    ln = m.get("lenses") or {}             # 0.6.0 lenses: input text (rule titles, model titles, summaries, reasons, gaps) is quoted data
    for v in ln.values():
        for k in ("title", "summary", "why", "reason", "range", "reviewer"):
            for it in [v] + [x for key in ("findings", "candidates", "vulnerabilities", "hardening", "items", "stale", "results") for x in v.get(key) or []]:
                if isinstance(it, dict) and it.get(k):
                    it[k] = "input text"
        for key in ("gaps", "limitations"):
            if isinstance(v.get(key), list):
                v[key] = [g if isinstance(g, dict) else "input text" for g in v[key]]
                for g in v[key]:
                    if isinstance(g, dict):
                        g["text"] = "input text"
    for p_ in (m.get("security_drift") or {}).get("evolution") or []:
        p_["notes"] = ["input text" for _ in p_["notes"]]
    return m


# ------------------------------------------------------------------ schema validation (stdlib subset of JSON Schema)
def _schema() -> dict:
    from ._io import package_json
    return package_json("report_schema.json")


_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is(v, t) -> bool:
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t])


def schema_errors(v, s: Optional[dict] = None, path: str = "$") -> List[str]:
    """Supports the keywords report_schema.json uses: type, const, enum, required, properties, additionalProperties, items, minimum,
    minLength, minItems, pattern. Unknown keywords are ignored."""
    s = _schema() if s is None else s
    e: List[str] = []
    if "const" in s and v != s["const"]:
        return [f"{path}: must be {s['const']!r}"]
    if "enum" in s and v not in s["enum"]:
        return [f"{path}: {str(v)[:40]!r} not one of {s['enum']}"]
    if "type" in s:
        ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_is(v, t) for t in ts):
            return [f"{path}: should be {'/'.join(ts)}"]
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                e.append(f"{path}: missing '{k}'")
        props = s.get("properties", {})
        for k, x in v.items():
            if k in props:
                e += schema_errors(x, props[k], f"{path}.{k}")
            elif s.get("additionalProperties") is False:
                e.append(f"{path}: unexpected '{k}'")
    if isinstance(v, list):
        if len(v) < s.get("minItems", 0):
            e.append(f"{path}: needs at least {s['minItems']} item(s)")
        if "items" in s:
            for i, x in enumerate(v):
                e += schema_errors(x, s["items"], f"{path}[{i}]")
    if isinstance(v, str):
        if len(v) < s.get("minLength", 0):
            e.append(f"{path}: empty")
        if "pattern" in s and not re.search(s["pattern"], v):
            e.append(f"{path}: does not match {s['pattern']}")
    if _is(v, "number") and "minimum" in s and v < s["minimum"]:
        e.append(f"{path}: below {s['minimum']}")
    return e


def validate_model(m) -> List[str]:
    """Schema plus the model rules of spec section 2. Empty list = renderable."""
    if not isinstance(m, dict):
        return ["model is not an object"]
    if m.get("data_class") not in ("actual", "demonstration"):
        return ["data_class is mandatory (actual | demonstration)"]
    errs = schema_errors(m)
    if errs:
        return errs
    ids = [f["id"] for f in m["findings"]]
    if len(ids) != len(set(ids)):
        errs.append("duplicate finding ids")
    for f in m["findings"]:
        if f["confidence"] == "confirmed" and (f["evidence_status"] != "documented" or not f["evidence_refs"]):
            errs.append(f"finding {f['id']}: confirmed without a documented evidence record")
        if f["verification"]["status"] == "passed_scoped" and not f["verification"]["scope"].strip():
            errs.append(f"finding {f['id']}: passed_scoped without a verification scope")
        for loc in f["locations"]:
            if loc["path"].startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", loc["path"]) or ".." in loc["path"].split("/"):
                errs.append(f"finding {f['id']}: location is not repository-relative")
    if m["summary"]["counts"] != derive_counts(m["findings"]):
        errs.append("summary counts do not match the findings (derive_counts); refusing to render")
    # honesty invariants (owner review 2026-12-14): never complete with a scanner that did not complete; never a delta when not comparable
    if m["assessment"]["completion_status"] == "complete" and (any(s["status"] != "complete" for s in m["coverage"]["scanners"])
                                                                or m["coverage"]["units_total"] is None):
        errs.append("completion_status is complete but a scanner did not complete or no coverage ledger was supplied; refusing to render")
    if m["security_drift"]["delta"] is not None and m["security_drift"]["comparability"] != "comparable":
        errs.append("security_drift.delta is set for a non-comparable SDI; refusing to render")
    evo = m["security_drift"].get("evolution")
    if evo and (evo[-1]["value"] != m["security_drift"]["current"]["value"]
                or any(p["delta"] is not None for p in evo if p["comparability"] != "comparable")):
        errs.append("security_drift.evolution does not end at the current score or carries a delta for a non-comparable step; refusing to render")
    dr = (m.get("lenses") or {}).get("diff_review") or {}
    if set(dr.get("blocking") or []) - {x.get("id") for x in dr.get("findings") or []}:
        errs.append("lenses.diff_review.blocking references unknown candidate ids")
    if m["summary"].get("overview") != executive_overview(m):
        errs.append("summary.overview does not match the counts, completion status and SDI block; refusing to render")
    known = set(ids)
    if not set(m["summary"]["top_priorities"]) <= known or any(not set(r["finding_ids"]) <= known for r in m["recommendations"]) \
            or any(not set(g["matched_finding_ids"]) <= known for g in m.get("repair_gates", [])):
        errs.append("top_priorities/recommendations/repair_gates reference unknown finding ids")
    return errs


# ------------------------------------------------------------------ builder
def _data_class(doc: Optional[dict]) -> str:
    return str((doc or {}).get("data_class") or ((doc or {}).get("run") or {}).get("data_class") or "actual")


def _clip(s: str, n: int) -> str:
    """At most n characters, cut at whitespace only: redaction (finalize) runs after the model is built and matches whole tokens, so a
    credential, path or host name is kept whole or dropped, never cut into a fragment the patterns no longer recognise."""
    s = str(s)
    if len(s) <= n:
        return s
    head = s[:n - 3]
    return (head.rsplit(None, 1)[0] if re.search(r"\s", head) else "") + "..."


def _title(msg: str, rule: str) -> str:
    t = (msg or rule or "Finding").strip().split("\n")[0]
    t = re.split(r"(?<=[.!?])\s", t, maxsplit=1)[0]
    return _clip(t, 120)


MATCH_BASIS = ("id", "location", "file_cwe")


def _match_tier(f: dict, t: dict) -> Optional[int]:
    """How a fix-check target relates to a finding: 0 same id; 1 same file, line within 3 and same CWE or rule; 2 same file and CWE.
    Fix-check target ids are scanner fingerprints and differ from audit finding ids, so id alone is not enough (acceptance D1)."""
    if t.get("id") == f["id"]:
        return 0
    if not t.get("file") or t.get("file") != f["file"]:
        return None
    same_cwe = bool(f["cwe"]) and str(t.get("cwe") or "") == f["cwe"]
    try:
        near = abs(int(t.get("line") or 0) - int(f.get("line") or 0)) <= 3
    except (TypeError, ValueError):
        near = False
    if near and (same_cwe or (t.get("rule") and t.get("rule") == f["rule_id"])):
        return 1
    return 2 if same_cwe else None


def _ref(doc: Optional[dict]) -> Optional[str]:
    """The source commit a findings document records (merged audits keep it in report_provenance / input_runs), shortened to 12."""
    run = (doc or {}).get("run") or {}
    refs = [run.get("source_ref"), (run.get("report_provenance") or {}).get("git_head")] + \
           [r.get("source_ref") for r in run.get("input_runs") or [] if isinstance(r, dict)]
    ref = next((str(r) for r in refs if r and isinstance(r, str)), None)
    return ref[:12] if ref and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", ref) else ref


def git_ref(repo: str, timeout: int = 20) -> Optional[dict]:
    """{'head': short hash, 'branch': name} of a checkout, or None. Same hardened invocation as provenance (no repo hooks or fsmonitor,
    no global/system config, timeout). Only the hash and branch name leave this function, never a path."""
    import subprocess  # nosec B404 - fixed git argv through provenance._git, no shell
    from .provenance import _git
    try:
        h, b = _git(["rev-parse", "--short", "HEAD"], repo, timeout), _git(["rev-parse", "--abbrev-ref", "HEAD"], repo, timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if h.returncode or b.returncode or not h.stdout.strip():
        return None
    return {"head": h.stdout.strip(), "branch": b.stdout.strip()}


MODE_MAP = {"focused": "focused", "quick": "quick", "standard": "standard", "deep": "comprehensive", "comprehensive": "comprehensive"}


def mode_from(*docs) -> Optional[str]:
    """Assessment mode recorded by an input (a coverage ledger's `profile`, or a findings run block's `assessment_mode` / `profile`), else None.
    Never defaulted (acceptance C10: a standard audit was shown as quick)."""
    for d in docs:
        if isinstance(d, dict):
            for k in ("assessment_mode", "profile"):
                if str(d.get(k)) in MODE_MAP:
                    return MODE_MAP[str(d[k])]
    return None


def read_data_file(path: str, cap: int) -> Optional[bytes]:
    """Bytes of a regular file read as data, or None when it is missing, a symlink (final component), not a regular file or over `cap` bytes."""
    from . import _io
    try:
        return _io.read_regular(path, cap)            # WP-S2: identity-checked open, size from the open file
    except OSError:
        return None


_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]{0,63}")
MAX_MANIFEST_BYTES = 256 * 1024


def project_version_from(repo: str) -> Optional[str]:
    """A plain version string from the checkout's pyproject.toml ([project] or [tool.poetry]), package.json or setup.cfg ([metadata]), read as
    data only: nothing is executed or imported, `attr:` / `file:` / dynamic versions are not resolved, files are size-capped and never followed
    through a symlink. None when no plain version is recorded."""
    import configparser
    for name in ("pyproject.toml", "package.json", "setup.cfg"):
        data = read_data_file(os.path.join(repo, name), MAX_MANIFEST_BYTES)
        if data is None:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        v = None
        if name == "pyproject.toml":
            sec = None
            for line in text.splitlines():
                ln = line.strip()
                if ln.startswith("["):
                    m = re.fullmatch(r"\[\s*([A-Za-z0-9_.\-]+)\s*\]\s*(#.*)?", ln)
                    sec = m.group(1) if m else None
                elif sec in ("project", "tool.poetry"):
                    m = re.fullmatch(r"""version\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*(#.*)?""", ln)
                    if m:
                        v = m.group(1) if m.group(1) is not None else m.group(2)
                        break
        elif name == "package.json":
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            v = doc.get("version") if isinstance(doc, dict) else None
        else:
            cp = configparser.ConfigParser(interpolation=None)
            try:
                cp.read_string(text)
                v = cp.get("metadata", "version", fallback=None)
            except configparser.Error:
                continue
        if isinstance(v, str) and _VERSION_RE.fullmatch(v.strip()):
            return v.strip()
    return None


def _tool_status(st: str) -> str:
    return {"ok": "complete", "failed": "failed"}.get(st, "not_run")


_SHA = re.compile(r"[0-9a-f]{7,64}")
_DUP_OF = re.compile(r"\bduplicate\s+of\s+(?:(?:the|an?|audit|scanner)\s+)*(?:finding\s+)?[`'\"]?([A-Za-z0-9._:-]+)", re.I)


def _fix_not_applicable(doc: dict, fx: dict, L: dict, q) -> Optional[str]:
    """Why a fix-check report does not apply to this findings document, else None (D-Q1). An accepted result applies only to findings
    produced for the commit it graded (`tip`); a rejected one to findings of its base or tip. A findings document records its commits as
    the scan's `run.source_ref`, the audit's `run.report_provenance.git_head` and each merged input run's `source_ref` (an abbreviated hash
    counts as its prefix; a value that is not a hash is ignored). Every recorded commit must be a graded one, and the tree must be clean."""
    tip, base = str(fx.get("tip") or ""), str(fx.get("base") or "")
    graded = [c for c in ([tip] if fx.get("accepted") else [base, tip]) if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", c)]
    if not graded:
        return L["na_no_tip"]
    run = doc.get("run") or {}
    prov = run.get("report_provenance") if isinstance(run.get("report_provenance"), dict) else {}
    ins = [r for r in run.get("input_runs") or [] if isinstance(r, dict)]
    raw = [run.get("source_ref"), prov.get("git_head")] + [r.get("source_ref") for r in ins]
    refs = sorted({r for r in (str(x).split(" ")[0].lower() for x in raw if isinstance(x, str) and x.strip()) if _SHA.fullmatch(r)})
    t = q(graded[-1][:12])
    if not refs:
        return L["na_no_ref"].format(tip=t)
    for r in refs:
        if not any(c.startswith(r) for c in graded):
            return L["na_other"].format(ref=q(r[:12]), tip=t) + (L["na_base"] if base.startswith(r) else "")
    if any(d is True or (isinstance(d, str) and "(dirty)" in d) for d in [run.get("source_dirty"), prov.get("git_dirty")] + raw
           + [r.get("source_dirty") for r in ins]):
        return L["na_dirty"].format(tip=t)
    return None


# ------------------------------------------------------------------ 0.6.0 analysis lenses: presented from existing outputs, never re-analysed
LENS_KEYS = ("diff_review", "ai_security", "infrastructure", "history", "threat_model", "invariants", "domains", "dependencies")
LENS_INPUTS = {"recon": "sdi-architecture/1", "history": "alharazin-history/1", "diff_review": "alharazin-diff-review/1",
               "orchestration": "alharazin-orchestration/1"}
LENS_CAP = 50
_HEX = re.compile(r"[0-9a-f]{7,64}")


def _sev_any(v) -> str:
    s = str(v or "").strip()
    return s.lower() if s.lower() in SEVERITIES else _SEV.get(s.upper(), "medium")


def _line(v) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 1 else None


def _short(v) -> Optional[str]:
    v = str(v or "")
    return v[:12] if _HEX.fullmatch(v) else (_clip(v, 80) or None)


def _texts(xs, q, cap=30) -> List[str]:
    return [q(str(x)) for x in (xs or [])[:cap] if isinstance(x, (str, int, float)) and str(x).strip()]


def _dicts(xs) -> List[dict]:
    return [x for x in (xs if isinstance(xs, list) else []) if isinstance(x, dict)]


def _cwe(v) -> str:
    v = str(v or "")
    return v if re.fullmatch(r"CWE-\d+", v) else ""


def build_lenses(lang: str, doc: dict, *, recon: Optional[dict] = None, threat_review: Optional[dict] = None, history: Optional[dict] = None,
                 diff_review: Optional[dict] = None, orchestration: Optional[dict] = None) -> dict:
    """Facts of the 0.6.0 outputs for the report (no new analysis): AI and agent security, the threat model, stated invariants, security
    domains, dependency-check gaps, infrastructure (hardening apart from vulnerabilities), the history lens and a change review. A lens whose
    input was not given is `not_supplied`, never empty-and-clean. Engine and model text is quoted verbatim in Arabic (D13)."""
    q = verbatim if lang == "ar" else str
    sid = lambda i: re.sub(r"[^A-Za-z0-9._:-]", "-", str(i))[:80] or "?"
    out = {k: {"status": "not_supplied"} for k in LENS_KEYS}
    recon = recon or {}

    if isinstance(diff_review, dict):
        d = diff_review
        recs = []
        for r in _dicts(d.get("findings")):
            # Blocking results must never disappear due to a UI presentation cap.
            rc = str(r.get("confidence") or "")
            recs.append({"id": sid(r.get("id")), "title": q(_clip(r.get("title") or r.get("cwe") or "", 200)), "severity": _sev_any(r.get("severity")),
                         "confidence": "rc_" + rc if rc in ("high", "medium", "low") else "unknown", "kind": "hardening" if r.get("kind") == "hardening" else "vulnerability",
                         "cwe": _cwe(r.get("cwe")), "file": str(r.get("file") or ""), "line": _line(r.get("line")), "blocking": bool(r.get("blocking"))})
        rv = d.get("reviewer") if isinstance(d.get("reviewer"), dict) else {}
        out["diff_review"] = {"status": "provided", "base": _short(d.get("base")), "head": _short(d.get("head")),
                              "review_status": "complete" if d.get("status") == "complete" else "incomplete",
                              "reviewer": q(_clip(rv.get("state") or "not recorded", 80)), "simulated": bool(rv.get("simulated")),
                              "findings": recs, "blocking": [x["id"] for x in recs if x["blocking"]], "gaps": _texts(d.get("gaps"), q)}

    ai = recon.get("ai_analysis")
    if isinstance(ai, dict):
        cands = _dicts(ai.get("candidates"))
        sdk = ai.get("sdks") if isinstance(ai.get("sdks"), dict) else {}
        out["ai_security"] = {
            "status": "provided",
            "counts": {"files": len(sdk), "surfaces": len(_dicts(ai.get("surfaces"))), "tools": len(_dicts(ai.get("tools"))),
                       "candidates": sum(c.get("kind") != "hardening" for c in cands), "hardening": sum(c.get("kind") == "hardening" for c in cands)},
            "candidates": [{"id": sid(c.get("id")), "rule_id": str(c.get("rule_id") or ""), "kind": "hardening" if c.get("kind") == "hardening" else "vulnerability",
                            "severity": _sev_any(c.get("severity")), "cwe": _cwe(c.get("cwe")),
                            "owasp_llm": [_clip(o, 10) for o in (c.get("owasp_llm") or []) if isinstance(o, str)][:6],
                            "file": str(c.get("file") or ""), "line": _line(c.get("line")),
                            "title": str(c["title_ar"]) if lang == "ar" and _ARABIC.search(str(c.get("title_ar") or "")) else q(str(c.get("title") or c.get("rule_id") or ""))}
                           for c in cands[:LENS_CAP]],
            "limitations": _texts(ai.get("limitations"), q, 10)}

    tools = doc.get("tools") or []
    infra = [f for f in doc.get("findings") or [] if f.get("tool") == "alharazin-infra" and f.get("verdict") != "rejected"]
    ic = recon.get("infra_checks") if isinstance(recon.get("infra_checks"), dict) else None
    if any(t.get("tool") == "alharazin-infra" for t in tools) or infra or ic:
        rows = [(sid(f["id"]), f.get("rule_id"), f.get("severity"), f.get("cwe"), f.get("file"), f.get("line"), _title(f.get("message", ""), f.get("rule_id", "")),
                 (f.get("evidence") or {}).get("kind")) for f in infra]
        if not rows and ic:                                     # recon only (no scan merged): the recon's own infra candidates
            rows = [(sid(f"{f.get('rule_id')}:{f.get('file')}:{f.get('line')}"), f.get("rule_id"), f.get("severity"), f.get("cwe"), f.get("file"), f.get("line"),
                     _title(f.get("message", ""), f.get("rule_id", "")), f.get("kind")) for f in _dicts(ic.get("findings"))]
        item = lambda r: {"id": r[0], "rule_id": str(r[1] or ""), "severity": _sev_any(r[2]), "cwe": _cwe(r[3]), "file": str(r[4] or ""),
                          "line": _line(r[5]), "title": q(str(r[6]))}
        out["infrastructure"] = {"status": "provided", "vulnerabilities": [item(r) for r in rows if r[7] != "hardening"][:LENS_CAP],
                                 "hardening": [item(r) for r in rows if r[7] == "hardening"][:LENS_CAP]}

    if isinstance(history, dict):
        items = []
        for c in _dicts(history.get("candidates")):
            k = next((k for k in ("reintroduced", "reverted", "guard-missing", "variant") if str(c.get("rule_id") or "").startswith(f"history-{k}-")), None)
            k = "reintroduced" if k == "reverted" else k     # a reverted security fix is shown as a reintroduced weakness (its title says "reverted")
            if k:
                ev = c.get("evidence") if isinstance(c.get("evidence"), dict) else {}
                items.append({"kind": k.replace("-", "_"), "severity": _sev_any(c.get("severity")), "cwe": _cwe(c.get("cwe")), "file": str(c.get("file") or ""),
                              "line": _line(c.get("line")), "fix_commit": _short(ev.get("fix_commit")), "title": q(_clip(c.get("title") or "", 200))})
        out["history"] = {"status": "provided", "range": q(_clip(history.get("range") or "", 120)), "fixes": len(_dicts(history.get("fixes"))),
                          "counts": {k: sum(i["kind"] == k for i in items) for k in ("reintroduced", "guard_missing", "variant")},
                          "items": items[:LENS_CAP], "gaps": _texts(history.get("gaps"), q)}

    tm = threat_review if isinstance(threat_review, dict) else next(
        (x for x in (recon.get("threat_model"), (diff_review or {}).get("threat_model"), (history or {}).get("threat_model")) if isinstance(x, dict) and x), None)
    if tm:
        st = str(tm.get("status") or "").replace(" ", "_")
        rs = str(tm.get("review_state") or "not recorded").replace(" ", "_")
        sha = str(tm.get("sha256") or "")
        stale = [{"section": str(x.get("section") or ""), "id": str(x.get("id") or ""), "ref": str(x.get("ref") or ""), "why": q(str(x.get("why") or ""))}
                 for x in _dicts(tm.get("stale"))]
        why = tm.get("reason") or "; ".join(map(str, tm.get("errors") or []))
        out["threat_model"] = {"status": st if st in ("valid", "stale", "refused", "provided", "not_provided", "rejected", "too_large") else "refused",
                               "path": str(tm.get("path") or "") or None, "sha256": sha if re.fullmatch(r"[0-9a-f]{64}", sha) else None,
                               "review_state": rs if rs in ("draft", "reviewed") else "not_recorded", "stale_count": len(stale), "stale": stale[:LENS_CAP],
                               "unlisted_entry_points": len(tm["unlisted_entry_points"]) if isinstance(tm.get("unlisted_entry_points"), list) else None,
                               "reason": q(_clip(why, 400)) if why else None}

    si = recon.get("stated_invariants")
    if isinstance(si, dict):
        cov = si.get("coverage") if isinstance(si.get("coverage"), dict) else {}
        res = _dicts((si.get("assertions") or {}).get("results") if isinstance(si.get("assertions"), dict) else [])
        res = [r for r in res if r.get("status") in ("no_violation_found", "violated", "not_checkable")]
        gaps = _dicts(si.get("gaps"))
        out["invariants"] = {"status": "provided",
                             "counts": {**{k: int(cov.get(k) or 0) for k in ("documents", "statements", "structured", "for_review")}, "gaps": len(gaps),
                                        **{s: sum(r["status"] == s for r in res) for s in ("violated", "no_violation_found", "not_checkable")}},
                             "results": [{"id": sid(r.get("id")), "kind": str(r.get("kind") or ""), "status": r["status"], "summary": q(_clip(r.get("summary") or "", 300))}
                                         for r in res[:LENS_CAP]],
                             "gaps": [q(_clip(f"{g.get('source') or g.get('statement') or g.get('assertion') or ''}: {g.get('why') or ''}".strip(": "), 300)) for g in gaps[:30]]}

    if isinstance(orchestration, dict):
        from .unitreview import class_coverage
        cc = class_coverage(orchestration)
        out["domains"] = {"status": "provided", "total": cc["total"], "covered": list(cc["covered"]), "not_covered": list(cc["not_covered"]),
                          "stack_unknown_units": int(cc["stack_unknown_units"])}

    dgaps = [g for g in doc.get("coverage_gaps") or [] if str(g.get("kind") or "").startswith("dependency_") or g.get("category") == "dependencies"]
    dtools = [t for t in tools if t.get("category") == "dependencies"]
    if dgaps or dtools:
        out["dependencies"] = {"status": "provided", "scanners": [{"name": str(t.get("tool")), "status": _tool_status(t.get("status"))} for t in dtools],
                               "gaps": [{"kind": str(g.get("kind") or ""), "tool": str(g.get("tool") or "") or None, "text": gap_text(lang, g)} for g in dgaps[:LENS_CAP]]}
    return out


def sdi_evolution(docs: List[dict], lang: str) -> List[dict]:
    """SDI over three or more scans (oldest first, the current scan last) with the same drift engine as the before/after block: one point per
    scan; a step whose scans are not comparable (core reasons or a scan-scope change) carries no delta."""
    from .findings import to_snapshot
    from .core import analyze, Weights
    q = verbatim if lang == "ar" else str
    snaps = [to_snapshot(d, f"p{i}") for i, d in enumerate(docs)]
    rep = analyze(snaps, Weights())
    pts = []
    for i, (d, s) in enumerate(zip(docs, snaps)):
        st = rep.steps[i - 1] if i else None
        notes = [T[lang]["engine_note"].format(x=verbatim(x)) if lang == "ar" else x for x in (st.incomparable_reasons if st else [])]
        if st:
            a, b = (docs[i - 1].get("run") or {}).get("scan_root", "."), (d.get("run") or {}).get("scan_root", ".")
            if a != b:
                notes.append(T[lang]["scope_changed"].format(a=q(a), b=q(b)))
        pts.append({"label": T[lang]["point"].format(n=i + 1), "ref": _ref(d), "value": round(rep.scores[i], 4), "finding_count": len(s.findings),
                    "delta": round(st.sdi, 4) if st and not notes else None,
                    "comparability": "start" if not st else "not_comparable" if notes else "comparable",
                    "new": len(st.new) + len(st.reintroduced) if st else None, "reintroduced": len(st.reintroduced) if st else None,
                    "absent_under_scanner": len(st.disappeared) if st else None, "notes": notes})
    return pts


def build_model(findings_doc, *, baseline_doc=None, fix_report: Optional[dict] = None, coverage_ledger: Optional[dict] = None,
                demo: bool = False, lang: str = "en", project_name: Optional[str] = None, isolation_mode: Optional[str] = None,
                completion: Optional[str] = None, completion_note: Optional[str] = None, assessment_mode: Optional[str] = None,
                host_platform: str = "unknown", report_id: Optional[str] = None, generated_at: Optional[str] = None,
                identifiers: Iterable[str] = (), project_version: Optional[str] = None, repo_ref: Optional[dict] = None,
                fix_verification: Optional[dict] = None, recon: Optional[dict] = None, threat_review: Optional[dict] = None,
                history: Optional[dict] = None, diff_review: Optional[dict] = None, orchestration: Optional[dict] = None,
                series: Iterable[dict] = ()) -> dict:
    """`fix_verification` is the repairverify.verify result for `fix_report`, checked by the caller in this process (G3); without an
    accepting one, an accepted repair is an unverified repair claim, never corrected / passed (scoped).
    0.6.0 inputs, presented as they are (build_lenses): `recon` (architecture.json: AI analysis, threat model, stated invariants, infra
    checks), `threat_review` (`threat-model review --json`), `history` (history.json), `diff_review` (diff-review review.json),
    `orchestration` (orchestration.json: security domains). `series`: earlier findings documents, oldest first, before the baseline (if
    any) and the current scan, for the SDI evolution (three or more points)."""
    from .findings import validate as validate_findings, trusted_view, to_snapshot
    from .core import analyze, score, Weights
    if lang not in T:
        raise ReportError("lang must be en or ar")
    L = T[lang]
    q = verbatim if lang == "ar" else str          # engine text inside an Arabic sentence is quoted verbatim (D13)
    want = "demonstration" if demo else "actual"
    series = list(series or [])
    lens_in = {"recon": recon, "threat_review": threat_review, "history": history, "diff_review": diff_review, "orchestration": orchestration}
    for name, d in [("findings", findings_doc), ("baseline", baseline_doc)] + [(f"series[{i}]", d) for i, d in enumerate(series)] + list(lens_in.items()):
        if d is not None and _data_class(d) != want:
            raise ReportError(f"refusing to mix data classes: {name} input is '{_data_class(d)}', report is '{want}'")
    for name, d in lens_in.items():                 # fail closed: a lens input of the wrong kind is refused, never partly read
        if d is None:
            continue
        ok = isinstance(d, dict) and (d.get("status") in ("valid", "stale", "refused") if name == "threat_review" else d.get("schema") == LENS_INPUTS[name])
        if not ok:
            raise ReportError(f"invalid {name} input: expected " + ("a `threat-model review --json` result" if name == "threat_review" else LENS_INPUTS[name]))
    for name, d in [("findings", findings_doc), ("baseline", baseline_doc)] + [(f"series[{i}]", d) for i, d in enumerate(series)]:
        if d is not None:
            errs = validate_findings(dict(d))
            if errs:
                raise ReportError(f"invalid {name} document: " + "; ".join(errs[:3]))
    raw_confirmed = {f["id"] for d in (findings_doc, baseline_doc) if d is not None for f in dict(d)["findings"] if f.get("verdict") == "confirmed"}
    doc = trusted_view(findings_doc)        # a document not verified in this process cannot carry `confirmed` (same rule as sarif-export)
    base = trusted_view(baseline_doc) if baseline_doc is not None else None
    run = doc.get("run") or {}
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    gen = generated_at or now.isoformat().replace("+00:00", "Z")
    day = gen[:10]
    # drift per finding follows the SDI snapshots: rejected findings are outside SDI, so they are compared with every baseline id
    base_ids = {f["id"] for f in base["findings"] if f["verdict"] != "rejected"} if base else None
    base_all = {f["id"] for f in base["findings"]} if base else None
    cur_ids = {f["id"] for f in doc["findings"]}

    fx = fix_report or {}
    na = _fix_not_applicable(doc, fx, L, q) if fx else None
    fv = fix_verification if isinstance(fix_verification, dict) else {}
    fix_ok = fv.get("ok") is True
    failed = [str(c.get("check")) for c in fv.get("checks") or [] if isinstance(c, dict) and not c.get("ok")]
    unv = L["unverified"].format(why=L["unv_failed"].format(x=SEMI[lang].join(map(q, failed))) if failed else L["unv_not_run"])
    targets = [t for t in fx.get("targets") or [] if isinstance(t, dict)]
    scanner = str(fx.get("scanner") or L["scanner_default"])
    # match every fix-check target: current findings, then baseline findings absent now (the corrected one usually is); best tier wins
    pool = [(f, "current") for f in doc["findings"] if f["verdict"] != "rejected"]
    if base:
        pool += [(f, "absent") for f in base["findings"] if f["verdict"] != "rejected" and f["id"] not in cur_ids]
    sid = lambda i: re.sub(r"[^A-Za-z0-9._:-]", "-", i)[:80]
    gates, hit, absent_hit = [], set(), {}
    for t in targets:
        if na:                                                     # D-Q1: graded at another commit (or not tied to one): applied to nothing
            gates.append((t, None, [], na))
            continue
        tiers = [((tr, src == "absent"), f, src) for f, src in pool for tr in [_match_tier(f, t)] if tr is not None]
        top = min((k for k, _, _ in tiers), default=None)          # best tier; a current finding wins a tie with an absent one
        sel = [(f, src) for k, f, src in tiers if k == top]
        best = top[0] if top else None
        if fx.get("accepted") and sel and sel[0][1] == "current":   # D-Q1: the targeted finding is still open here, so it was not corrected
            gates.append((t, None, [], L["na_open"].format(ids=COMMA[lang].join(q(sid(f["id"])) for f, _ in sel))))
            continue
        for f, src in sel:
            hit.add(f["id"])
            if src == "absent":
                absent_hit[f["id"]] = f
        gates.append((t, best, [f["id"] for f, _ in sel], None))
    absent_run = (base or {}).get("run") or {}

    live_ids = {f["id"] for f in doc["findings"] if f["verdict"] != "rejected"}
    findings = []
    for f, src in [(f, "current") for f in doc["findings"]] + [(f, "absent") for f in absent_hit.values()]:
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        sev = _SEV.get(f["severity"], "medium")
        confirmed = f["verdict"] == "confirmed" and ev.get("evidence_status") == "verified" and bool(ev.get("evidence_id"))
        if f["verdict"] == "rejected" or ev.get("kind") == "hardening":
            conf = "informational"
        else:
            conf = "confirmed" if confirmed else "needs_validation"
        notes = None
        rem = {"status": "open", "approval_scope": None, "changed_locations": [], "notes": None}
        ver = {"status": "not_run", "scope": "", "scanners": [], "tests": [], "human_review_required": True}
        if f["verdict"] == "rejected":
            dup = _DUP_OF.search(str(f.get("triage_reason") or ""))
            # D-Q6: a rejection that names a listed, not rejected finding as the original is a merged duplicate, not a false positive
            rem["status"] = "duplicate" if dup and dup.group(1).rstrip(".,;:") in live_ids else "false_positive"
            notes = L["fp_note"].format(x=q(f.get("triage_reason", "")))
        elif f["id"] in raw_confirmed and not confirmed:
            notes = L["file_downgrade"]
        if fx and f["id"] in hit and f["verdict"] != "rejected":
            approval = L["approval"].format(p=q(str(fx.get("plan_sha256") or ""))).strip() if fx.get("plan_sha256") else str(fx.get("gate_settings") or "")
            sc = [{"name": scanner, "version": next((x for x in scanner.split(" ")[1:] if x[:1].isdigit()), "unknown"), "result": ""}]
            if fx.get("accepted") and not fix_ok:                  # G3: the JSON alone is a claim, not a result
                rem.update(status="unverified_repair", approval_scope=approval or None)
                ver.update(status="unverified_repair", scope=unv)
                notes = " ".join(x for x in (notes, unv) if x)
            elif fx.get("accepted"):
                notes = " ".join(x for x in (notes, L["verified"]) if x)
                rem.update(status="corrected", approval_scope=approval or None, changed_locations=[f["file"]] if f.get("file") else [])
                sc[0]["result"] = L["res_absent"]
                ver.update(status="passed_scoped", scanners=sc,
                           scope=L["gate_scope"].format(s=verbatim(scanner), v=verbatim(fx.get("verdict") or "")) if lang == "ar" else
                           str(fx.get("verdict") or "").rstrip(".") + ". " + L["absent"].format(s=scanner),
                           tests=[{"name": L["test_cmd"], "result": "pass"}] + ([{"name": L["sec_tests"], "result": "pass"}] if fx.get("test_backed") else []))
            else:
                rem.update(status="approved", approval_scope=approval or None)
                sc[0]["result"] = L["res_rejected"]
                ver.update(status="failed", scope=L["gate_failed"].format(x=q("; ".join(map(str, fx.get("gate_failures") or [])) or str(fx.get("verdict", "")))),
                           scanners=sc)
        rem["notes"] = notes
        loc = [] if f["file"] in ("", "_UNKNOWN_") else [{"path": f["file"], "start_line": f["line"] if f["line"] >= 1 else None,
                                                         "end_line": f["line"] if f["line"] >= 1 else None, "component": None}]
        title = _title(f["message"], f["rule_id"])
        findings.append({
            "id": re.sub(r"[^A-Za-z0-9._:-]", "-", f["id"])[:80], "title": title, "title_label": title_label(lang, title, f["cwe"], f["category"]),
            "category": f["category"],
            "cwe": [f["cwe"]] if re.fullmatch(r"CWE-\d+", f["cwe"]) else [], "severity": sev, "confidence": conf,
            "evidence_status": "documented" if confirmed else ("partial" if ev.get("evidence_id") else "missing"),
            "evidence_refs": [str(ev["evidence_id"])] if confirmed else [],
            "description": f["message"] or f["rule_id"], "locations": loc,
            "impact": str(ev.get("impact") or L["impact"]),
            "recommended_correction": str(ev.get("remediation") or ev.get("recommendation") or ev.get("fix") or L["fix_generic"]),
            "remediation": rem, "verification": ver, "first_seen": None,
            "last_seen": str((absent_run if src == "absent" else run).get("started_at") or "")[:10] or None,
            "drift_state": "absent_under_scanner" if src == "absent" else "unknown" if base_ids is None else
            ("persistent" if f["id"] in (base_all if f["verdict"] == "rejected" else base_ids) else "new")})
    findings.sort(key=lambda x: (_RANK[x["severity"]], x["remediation"]["status"] not in UNRESOLVED, x["id"]))
    repair_gates = []
    for t, best, ids, why in gates:
        verdict = str(fx.get("verdict") or ("accepted by the repair gate (scoped check)" if fx.get("accepted") else "rejected by the repair gate")).rstrip(".")
        tid, tfile = str(t.get("id") or "?"), str(t.get("file") or "?")
        basis = MATCH_BASIS[best] if best is not None else "none"
        st = L["gate_matched"].format(id=q(tid), file=q(tfile), verdict=q(verdict), ids=COMMA[lang].join(q(sid(i)) for i in ids),
                                      basis=label(lang, "match_" + basis)) if ids else L["gate_unmatched"].format(id=q(tid), file=q(tfile), verdict=q(verdict))
        if why:
            st = L["gate_na"].format(reason=why, id=q(tid), file=q(tfile))
        elif fx.get("accepted") and not fix_ok:
            st += " " + unv
        repair_gates.append({"target_id": tid, "file": tfile, "line": t["line"] if isinstance(t.get("line"), int) and t["line"] >= 1 else None,
                             "rule": str(t["rule"]) if t.get("rule") else None, "cwe": str(t["cwe"]) if t.get("cwe") else None,
                             "result": "not_applicable" if why else ("passed_scoped" if fix_ok else "unverified_repair") if fx.get("accepted") else "failed", "verdict": verdict,
                             "match": basis, "matched_finding_ids": [sid(i) for i in ids], "statement": st})

    # coverage
    tools = doc.get("tools") or []
    gaps = doc.get("coverage_gaps") or []
    limitations = [g["reason"] for g in gaps if g.get("kind") == "limitation" and g.get("reason")]
    from .findings import LIMITATION_GAPS
    limitations += [x for x in LIMITATION_GAPS if x not in limitations]
    if lang == "ar":                    # the two fixed engine limitation sentences are UI text, not scan data; any other is quoted verbatim
        tr = dict(zip(LIMITATION_GAPS, (L["gap_authz"], L["gap_rules"])))
        limitations = [tr[x] if x in tr else L["engine_note"].format(x=verbatim(x)) for x in limitations]
    unchecked = [gap_text(lang, g) for g in gaps if g.get("kind") != "limitation"]
    checked = sorted({t["category"] for t in tools if t.get("status") == "ok"})
    units = {"units_total": None, "units_completed": None, "units_failed": None, "units_skipped": None}   # no ledger: not provided, never zero
    excluded = []
    open_units = 0
    if coverage_ledger:
        from .audit import ledger_summary
        cnt = ledger_summary(coverage_ledger)["counts"]
        units = {"units_total": sum(cnt.values()), "units_completed": cnt["covered"] + cnt["candidate"], "units_failed": cnt["blocked"],
                 "units_skipped": cnt["deferred"] + cnt["out_of_scope"]}
        open_units = cnt["planned"] + cnt["in_progress"] + cnt["blocked"] + cnt["deferred"]
        excluded = [str(u.get("entry_point")) for u in coverage_ledger.get("units", []) if u.get("status") == "out_of_scope"]
        if open_units:
            limitations.append(L["partial_units"].format(n=open_units))
    limitations.append(L["h05"])
    sbx = fx.get("sandbox") if isinstance(fx.get("sandbox"), dict) else {}
    agent_boxed = bool((sbx.get("scope") or {}).get("agent")) and sbx.get("effective") == "docker"
    if fx and not agent_boxed:          # fix-check: the agent ran outside the tool; say so in the limitations, whatever the reviewer isolation
        limitations.append(L["host"])
    mode = isolation_mode or (("container" if agent_boxed else "host") if fx else "unknown")
    if mode == "os-sandbox":
        from .reviewiso import RESTRICTIONS
        named = list(L["restrictions"]) if lang == "ar" and len(L["restrictions"]) == len(RESTRICTIONS) else \
            [x if lang == "en" else L["engine_note"].format(x=verbatim(x)) for x in RESTRICTIONS]
        iso = {"mode": mode, "classification": "restricted", "limitations": [L["sandbox"]] + named}
        limitations += [L["sandbox"]] + [x for x in named if x not in limitations]
    elif mode == "container":
        iso = {"mode": mode, "classification": "unverified", "limitations": [L["container"]]}
    elif mode == "host":
        iso = {"mode": mode, "classification": "unverified", "limitations": [L["host"]] + ([L["agent_iso"].format(x=verbatim(fx["agent_isolation"])) if lang == "ar" else str(fx["agent_isolation"])]
                                                                 if fx.get("agent_isolation") else [])}
    else:
        iso = {"mode": "unknown", "classification": "not_applicable", "limitations": []}
    if mode != "os-sandbox":            # C10: the macOS reviewer isolation is always stated, also when it was not used
        limitations.append(L["no_sandbox"])

    # completion
    bad = [t["tool"] for t in tools if t.get("status") != "ok"]
    why = []
    if bad:
        why.append(L["failed_tools"].format(x=COMMA[lang].join(map(q, bad))))
    if run.get("required_missing"):
        why.append(L["required_missing"].format(x=COMMA[lang].join(map(q, map(str, run["required_missing"])))))
    cats = [label(lang, str(g.get("category"))) for g in gaps if g.get("kind") == "category_not_covered"]
    if cats:
        why.append(L["cat_missing"].format(x=COMMA[lang].join(cats)))
    if open_units:
        why.append(L["partial_units"].format(n=open_units))
    if not coverage_ledger:             # coverage not established: never complete (owner review 2026-12-14)
        why.append(L["no_ledger"])
    if tools and not any(t.get("status") == "ok" for t in tools):
        status = "failed"
        why.insert(0, L["no_tools"])
    else:
        status = "partial" if why else "complete"
    if completion:
        if completion == "complete" and status != "complete":
            raise ReportError("refusing to mark an incomplete assessment complete: " + " ".join(why))
        status = completion
    if completion_note:
        why.insert(0, q(completion_note))
    detail = " ".join(why) or L["complete"]

    # SDI with the existing drift engine
    cur_snap = to_snapshot(doc, "current")
    w = Weights()
    sd = {"method": "SDI", "baseline": {"label": L["before"], "value": None, "finding_count": None},
          "current": {"label": L["after"], "value": round(score(cur_snap, w), 4), "finding_count": len(cur_snap.findings)},
          "delta": None, "new": None, "persistent": None, "absent_under_scanner": None, "comparability": "unknown",
          "comparability_notes": [L["baseline_none"], L["score_note"]]}
    if base is not None:
        b_snap = to_snapshot(base, "baseline")
        step = analyze([b_snap, cur_snap], w).steps[0]
        notes = [L["engine_note"].format(x=verbatim(x)) if lang == "ar" else x for x in step.incomparable_reasons]
        a_scope, b_scope = (base.get("run") or {}).get("scan_root", "."), run.get("scan_root", ".")
        if a_scope != b_scope:
            notes.append(L["scope_changed"].format(a=q(a_scope), b=q(b_scope)))
        sd.update(baseline={"label": L["before"], "value": round(step.score_from, 4), "finding_count": len(b_snap.findings)},
                  delta=round(step.sdi, 4), new=len(step.new) + len(step.reintroduced), persistent=step.persistent,
                  absent_under_scanner=len(step.disappeared), comparability="not_comparable" if notes else "comparable",
                  comparability_notes=notes + [L["score_note"]])

    def component(snap):
        sev = {s: 0 for s in SEVERITIES}
        for x in snap.findings.values():
            sev[_SEV.get(str(x.severity).upper(), "medium")] += 1
        return {"finding_count": len(snap.findings), "by_severity": sev, "loc_normalized": bool(w.normalize_by_loc and snap.loc_effective > 0)}
    snaps = [cur_snap] + ([b_snap] if base is not None else [])
    unknown_w = w.cwe_weights.get("_UNKNOWN_", 1.0)
    sd["method_inputs"] = {        # what core.score used, read from the Weights object (weights.py), never restated here
        "formula": L["sdi_formula"],
        "severity_multipliers": {_SEV[k]: v for k, v in w.severity_multipliers.items() if k in _SEV},
        "cwe_weights": {c: w.cwe_weights.get(c, unknown_w) for c in sorted({x.cwe for s_ in snaps for x in s_.findings.values()})},
        "unknown_cwe_weight": unknown_w, "loc_unit": w.loc_unit,
        "components": {"before": component(b_snap) if base is not None else None, "after": component(cur_snap)}}

    evo = [trusted_view(d) for d in series] + ([base] if base is not None else []) + [doc]
    if len(evo) >= 3:                   # two points are the before/after block above
        sd["evolution"] = sdi_evolution(evo, lang)
    n_rej = sum(f["verdict"] == "rejected" for f in doc["findings"])
    if n_rej:
        sd["comparability_notes"].insert(-1, L["sdi_rejected"].format(n=n_rej))

    # summary, recommendations, appendix
    summary, recs = _summary(findings, lang, status)
    glossary_en = [("Severity", "How harmful the weakness could be if exploitable; separate from confidence."),
                   ("Confidence", "How strongly the finding is supported. Confirmed requires a documented evidence record. Not rated: confidence was "
                                  "not assessed (hardening notes and findings rejected by triage)."),
                   ("Remediation status", "What has been done about the finding: open, approved for repair, unverified repair claim (not accepted "
                                          "by verify-repair), absent under scanner after repair (scoped), accepted risk, false positive or not applicable. Separate from severity and confidence."),
                   ("Scoped verification", "The result of the scoped repair-gate check for a finding, shown with the exact scope it covers. Not a "
                                           "project-wide verdict."),
                   ("Automated evaluation", "Checks the tool runs by itself (scanner re-run, tests, patch gates). They run as the same OS user as the "
                                            "coding agent (RESTRICTED, H-05) and are not tamper-proof. Not a model review and not a human review."),
                   ("Model review", "A review by an AI model. It is an independent model review only when the reviewing model is from a different model "
                                    "family than the author and did not see the author's reasoning; otherwise it is a separate pass of the same family. "
                                    "Never a human review."),
                   ("Independent human review", "A review by a named person who did not write the change. This report records none; it is still required."),
                   ("Repair gate", "Scoped automated checks on a patch: targeted findings absent under the configured scanner rules and tests passing. Not a project-wide verdict."),
                   ("Absent under scanner", "The scanner no longer reports the finding with the same rules; it is not proof the weakness is gone."),
                   ("Security Drift Index (SDI)", "Difference between heuristic weighted finding scores of two comparable scans.")]
    glossary_ar = [("الشدة", "مدى الضرر المحتمل إن كان الضعف قابلاً للاستغلال؛ وهي مستقلة عن الثقة."),
                   ("الثقة", "مدى قوة الأدلة الداعمة للنتيجة. لا تكون النتيجة «مؤكَّدة» إلا بسجل دليل موثَّق. «غير مُقدَّر»: لم تُقدَّر الثقة "
                             "(ملاحظات التحصين والنتائج المرفوضة عند الفرز)."),
                   ("حالة المعالجة", "ما اتُّخذ بشأن النتيجة: مفتوحة، أو موافَق على إصلاحها، أو ادعاء إصلاح غير متحقَّق منه (لم يُقبل عند إعادة التحقق)، أو غير ظاهرة تحت الماسح بعد الإصلاح (محدودة النطاق)، أو خطر مقبول، أو إنذار "
                                     "كاذب، أو لا تنطبق. وهي مستقلة عن الشدة والثقة."),
                   ("التحقق المحدود النطاق", "حصيلة فحص بوابة الإصلاح المحدود النطاق لنتيجة ما، معروضةً مع النطاق الدقيق الذي يغطيه. وليس حكماً على المشروع كله."),
                   ("التقييم الآلي", "فحوص تشغّلها الأداة بنفسها (إعادة تشغيل الماسح، والاختبارات، وبوابات التعديل). تعمل بمستخدم نظام التشغيل نفسه الذي "
                                      "يعمل به الوكيل (مقيَّد، H-05)، وليست مقاومة للعبث. وليست مراجعة نموذج ولا مراجعة بشرية."),
                   ("مراجعة النموذج", "مراجعة يجريها نموذج ذكاء اصطناعي. لا تُسمّى مراجعة نموذج مستقلة إلا إذا كان النموذج المراجِع من عائلة نماذج غير عائلة "
                                       "المؤلف ولم يطّلع على استدلاله؛ وفيما عدا ذلك فهي مراجعة منفصلة من العائلة نفسها. وليست مراجعة بشرية أبداً."),
                   ("المراجعة البشرية المستقلة", "مراجعة يجريها شخص مسمّى لم يكتب التعديل. لا يسجّل هذا التقرير أي مراجعة منها، وهي ما زالت لازمة."),
                   ("بوابة الإصلاح", "فحوص آلية محدودة النطاق على التعديل: عدم ظهور النتائج المستهدفة تحت قواعد الماسح المهيَّأة، ونجاح الاختبارات. "
                                     "وليست حكماً على المشروع كله."),
                   ("غير ظاهر تحت الماسح", "لم يعد الماسح يُبلغ عن النتيجة بالقواعد نفسها؛ وهذا ليس إثباتاً لزوال الضعف."),
                   ("مؤشر الانجراف الأمني (SDI)", "الفرق بين درجات النتائج الموزونة التقديرية لفحصين قابلين للمقارنة.")]
    name = project_name or os.path.basename(str(run.get("repo_root") or run.get("target") or "").rstrip("/")) or L["unnamed"]
    cur_ref = _ref(doc)
    if repo_ref:
        head = f"{repo_ref['branch']}@{repo_ref['head']}" if repo_ref.get("branch") not in (None, "", "HEAD") else repo_ref["head"]
        cur_ref = head if not cur_ref or cur_ref.startswith(repo_ref["head"]) or repo_ref["head"].startswith(cur_ref) \
            else L["head_differs"].format(ref=cur_ref, head=head)
    model = {
        "schema": SCHEMA_ID, "report_id": report_id or str(uuid.uuid4()), "generated_at": gen, "language": lang, "data_class": want,
        "product": {**PRODUCT, "version": __version__, "candidate_commit": None},
        "assessment": {"title": L["title"], "date": day, "project_name": name, "project_version": project_version or None,
                       "repository_ref": cur_ref, "baseline_ref": _ref(base) if base else None,
                       "authorized_scope": [str(run.get("scan_root") or ".")], "excluded_scope": excluded,
                       "assessment_mode": assessment_mode or mode_from(coverage_ledger, run) or "not_recorded",
                       "host_platform": host_platform, "completion_status": status, "completion_detail": detail},
        "summary": summary,
        "findings": findings,
        "coverage": {**units, "scanners": [{"name": t["tool"], "version": str(t.get("version", "unknown")), "scope": str(run.get("scan_root") or "."),
                                            "status": _tool_status(t.get("status"))} for t in tools],
                     "checked_areas": checked, "unchecked_areas": unchecked, "limitations": limitations, "isolation": iso},
        "security_drift": sd, "repair_gates": repair_gates, "recommendations": recs,
        "lenses": build_lenses(lang, doc, **lens_in),
        "appendix": {"methodology": L["method"],
                     "evidence_index": [{"id": r, "kind": "evidence-record", "redacted_ref": r} for f in findings for r in f["evidence_refs"]],
                     "glossary": [{"term": a, "definition": b} for a, b in (glossary_ar if lang == "ar" else glossary_en)]},
        "redaction": {"applied": True, "rules_version": RULES_VERSION, "redacted_field_count": 0},
    }
    return finalize(model, identifiers)


def _summary(findings: List[dict], lang: str, status: str):
    """Headline, executive summary, counts, top priorities and recommendations, derived from the findings only (build_model and distrust)."""
    L, q = T[lang], (verbatim if lang == "ar" else str)
    counts = derive_counts(findings)
    unresolved = [f for f in findings if f["remediation"]["status"] in UNRESOLVED]
    st_label = label(lang, status)
    headline = L["headline"].format(total=counts["total"], unresolved=counts["unresolved"], status=st_label) if findings \
        else L["headline_empty"].format(status=st_label)
    bs, bc = counts["by_severity"], counts["by_confidence"]
    exec_s = (L["exec"].format(total=counts["total"], crit=bs["critical"], high=bs["high"], med=bs["medium"], low=bs["low"], info=bs["informational"],
                               confirmed=bc["confirmed"], nv=bc["needs_validation"], unresolved=counts["unresolved"]) if findings else L["empty"])
    groups: Dict[tuple, List[dict]] = {}
    for f in unresolved:
        groups.setdefault((f["category"], tuple(f["cwe"])), []).append(f)
    recs = []
    for (cat, cwe), fs in sorted(groups.items(), key=lambda kv: (min(_RANK[f["severity"]] for f in kv[1]), -len(kv[1]), kv[0])):
        top = min(fs, key=lambda f: _RANK[f["severity"]])
        recs.append({"priority": len(recs) + 1, "title": L["rec_title"].format(n=len(fs), category=label(lang, cat), cwe=(" (" + COMMA[lang].join(map(q, cwe)) + ")") if cwe else ""),
                     "rationale": L["rec_rationale"].format(sev=label(lang, top["severity"]), conf=conf_label(lang, top["confidence"])),
                     "finding_ids": [f["id"] for f in fs], "effort": "unknown"})
        if len(recs) == 10:
            break
    return {"headline": headline, "executive_summary": exec_s, "counts": counts, "top_priorities": [f["id"] for f in unresolved[:5]]}, recs


def distrust(model: dict) -> dict:
    """G4: a model re-rendered from a file (`report --model`) was not verified in this process. `confirmed` becomes needs_validation (as
    findings.trusted_view does) and corrected / passed (scoped) an unverified repair claim (as G3 does); every derived figure follows."""
    lang = model.get("language") if model.get("language") in T else "en"
    L = T[lang]
    unv = L["unverified"].format(why=L["unv_not_run"])
    for f in model.get("findings") or []:
        rem, ver = f.get("remediation") or {}, f.get("verification") or {}
        add = []
        if f.get("confidence") == "confirmed":
            f.update(confidence="needs_validation", evidence_status="partial", evidence_refs=[])
            add.append(L["file_downgrade"])
        if rem.get("status") == "corrected":
            rem["status"] = "unverified_repair"
            if ver.get("status") == "passed_scoped":
                ver.update(status="unverified_repair", scope=unv)
            add.append(unv)
        if add:
            rem["notes"] = " ".join([x for x in [str(rem.get("notes") or "").replace(L["verified"], "").strip()] if x] + add)
    for g in model.get("repair_gates") or []:
        if g.get("result") == "passed_scoped":
            g.update(result="unverified_repair", statement=str(g.get("statement", "")) + " " + unv)
    try:
        summary, recs = _summary(model["findings"], lang, model["assessment"]["completion_status"])
        model["summary"].update(summary)
        model["recommendations"] = recs
        model["appendix"]["evidence_index"] = [x for x in model["appendix"]["evidence_index"] if any(x.get("id") in f["evidence_refs"] for f in model["findings"])]
    except (KeyError, TypeError, AttributeError):   # malformed model: validate_model names what is missing
        pass
    return model


def finalize(model: dict, identifiers: Iterable[str] = ()) -> dict:
    """Redact every string, then validate. Raises ReportError when invalid or when anything sensitive survives redaction."""
    r = Redactor(identifiers)
    out = r.walk(model)
    sd = out.get("security_drift")
    if isinstance(sd, dict) and sd.get("comparability") != "comparable":
        sd["delta"] = None              # a non-comparable or baseline-less SDI is never presented as a delta, in any format
    for p in (sd.get("evolution") if isinstance(sd, dict) and isinstance(sd.get("evolution"), list) else []):
        if isinstance(p, dict) and p.get("comparability") != "comparable":
            p["delta"] = None
    out["redaction"] = {"applied": True, "rules_version": RULES_VERSION, "redacted_field_count": r.count + int((model.get("redaction") or {}).get("redacted_field_count") or 0)}
    for f in out.get("findings", []):
        for loc in f.get("locations", []):
            if "[REDACTED" in loc["path"] and loc["path"].startswith("[REDACTED:path]"):
                loc["path"] = "[REDACTED:path]"
    try:
        for k in ("duplicate", "unverified_repair"):                 # a model written before these statuses existed
            out["summary"]["counts"]["by_remediation"].setdefault(k, 0)
        out["summary"]["overview"] = executive_overview(out)
    except (KeyError, TypeError, AttributeError):  # malformed model: validate_model names what is missing
        pass
    errs = validate_model(out)
    if errs:
        raise ReportError("invalid report model: " + "; ".join(errs[:5]))
    left = r.leaks(json.dumps(out, ensure_ascii=False))
    if left:
        raise ReportError("redaction failure (" + ", ".join(left) + "); nothing was rendered")
    return out
