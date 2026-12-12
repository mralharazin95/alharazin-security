"""Routing rerun 3 (2026-12-12, acceptance/routing-rerun3). In conversational-rerun2 an isolated Arabic audit prompt routed to an
unrelated user-level `security-audit` skill: the `sdi-security` description had no Arabic trigger phrases. Two isolated runs also had
their first review rejected ("unknown key(s): severity_reviewed"): a review takes `severity` + `severity_reason`, and the skill only
documented `severity_reviewed` (a candidate key). These tests pin both fixes. They cannot show that a host picks the skill; that is
measured in acceptance/routing-rerun3."""
import os
import re
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from alharazin_security import _io, auditio


def skill(name):
    return _io.oread(os.path.join(ROOT, "skills", name, "SKILL.md"), encoding="utf-8")


def description(name):
    m = re.match(r"---\n(.*?)\n---\n", skill(name), re.S)
    return dict(l.split(": ", 1) for l in m.group(1).split("\n") if ": " in l)["description"]


class ArabicTriggers(unittest.TestCase):
    def test_entry_description_carries_arabic_trigger_phrases(self):
        d = description("alharazin-security")
        for phrase in ("افحص المشروع أمنيًا", "اكتشف الثغرات", "تدقيق أمني", "فحص أمني للكود", "تقرير أمني شامل",
                       "جاهز للنشر من الناحية الأمنية"):
            self.assertIn(phrase, d, phrase)

    def test_entry_description_keeps_english_triggers_and_fits_the_limit(self):
        d = description("alharazin-security")
        for phrase in ("audit", "vulnerabilities", "security report", "ready to deploy"):
            self.assertIn(phrase, d.lower(), phrase)
        self.assertLessEqual(len(d), 1024)  # Agent Skills frontmatter limit


class ReviewKeys(unittest.TestCase):
    def test_skill_states_review_keys_explicitly(self):
        t = skill("alharazin-security-audit")
        self.assertIn("A review uses `severity` + `severity_reason`, not `severity-reviewed`", t)

    def test_documented_review_example_is_valid_and_brace_free(self):
        blocks = [b for b in re.findall(r"```text\n(.*?)```", skill("alharazin-security-audit"), re.S) if "== review" in b]
        self.assertTrue(blocks)
        body = blocks[0].split("<<'EOF'\n", 1)[1].rsplit("\nEOF", 1)[0]
        self.assertNotRegex(body, r"[{}]")
        self.assertNotIn("severity-reviewed", body)
        doc = auditio.validate_reviews(auditio.parse_text_submission(body, "review"))
        self.assertEqual(doc["reviews"][0]["severity"], "MEDIUM")

    def test_validator_still_rejects_severity_reviewed_in_a_review(self):
        body = "== review\nid: x\nseverity-reviewed: LOW\nseverity-reason: r\nevidence.reasoning: r\n" \
               "evidence.reproduction-evidence: none\nevidence.validation-limitations: code reading only\n"
        with self.assertRaisesRegex(auditio.AuditIOError, "severity_reviewed"):
            auditio.validate_reviews(auditio.parse_text_submission(body, "review"))


if __name__ == "__main__":
    unittest.main()


class SessionStartRouting(unittest.TestCase):
    """Phase C: the host shortens the skill listing when many skills are installed (only recently used skills keep their
    description), so the plugin also ships a fixed SessionStart note. Pins its shape; acceptance/phaseC measures the effect."""

    def test_hook_only_prints_the_shipped_note_and_the_note_routes_to_a_real_skill(self):
        import json
        h = json.loads(_io.oread(os.path.join(ROOT, "hooks", "hooks.json"), encoding="utf-8"))
        [[entry]] = [[x for g in h["hooks"]["SessionStart"] for x in g["hooks"]]]
        self.assertEqual(entry, {"type": "command", "timeout": 5,
                                 "command": 'r="${CLAUDE_PLUGIN_ROOT:-$PLUGIN_ROOT}"; [ -n "$r" ] && [ -f "$r/hooks/routing.md" ] && cat "$r/hooks/routing.md"; exit 0'})
        note = _io.oread(os.path.join(ROOT, "hooks", "routing.md"), encoding="utf-8")
        self.assertIn("`alharazin-security:alharazin-security`", note)
        self.assertTrue(os.path.exists(os.path.join(ROOT, "skills", "alharazin-security", "SKILL.md")))
        self.assertIn("approved the frozen repair plan", note)
        self.assertIn("Do not load it for unrelated work", note)
        self.assertLess(len(note), 1200)  # it is paid for in every session

    def test_entry_skill_requires_the_full_plan_fingerprint(self):
        # Phase C e2e adv-1 showed `3b50a267…3197`; the user must be able to compare the whole value they approve.
        self.assertIn("plan fingerprint written out in full (all 64 hex characters, never shortened)", skill("alharazin-security"))

    def test_entry_skill_puts_the_no_hand_fix_rule_before_everything_else(self):
        # Codex 2026-12-12 n-en/n-ar: with Docker blocked by the host sandbox the agent fixed by hand (and edited a security check).
        t = skill("alharazin-security")
        i = t.index("## Hard rule for any request to fix")
        self.assertLess(i, t.index("## Before anything: check readiness"))
        self.assertIn("If `fix-plan` cannot run", t); self.assertIn("Never fix by hand instead, and never edit tests, security checks or scanner rules.", t)

    def test_every_skill_a_host_can_pick_for_audit_and_fix_carries_the_rule_first(self):
        # Codex round 2: natural-language "audit ... fix" requests loaded alharazin-security-audit, never the entry skill.
        for name in ("alharazin-security", "alharazin-security-audit", "alharazin-security-workflows"):
            t = skill(name)
            self.assertIn("## Hard rule for any request to fix", t, name)
            self.assertEqual(t.index("## Hard rule for any request to fix"), t.index("\n## ") + 1, name)
