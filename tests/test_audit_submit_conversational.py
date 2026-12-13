"""Conversational rerun (2026-12-11, acceptance/conversational-rerun): with Bash(alharazin-security:*) allowed, Claude Code's built-in
command check still denied every `alharazin-security audit-submit ... <<'EOF' {json}` ("Contains brace with quote character (expansion
obfuscation)"). Host probes (acceptance/conversational-rerun2/host-probe/) showed that the `--format text` heredoc runs, and
that a body with a brace next to a quote is denied. The skills must therefore submit in text form, with no braces, as one
plain `alharazin-security` command."""
import os
import re
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from alharazin_security import _io, auditio


def skill(name):
    return _io.oread(os.path.join(ROOT, "skills", name, "SKILL.md"), encoding="utf-8")


class AuditSubmitConversational(unittest.TestCase):
    def test_audit_skill_submits_candidates_in_text_form(self):
        t = skill("alharazin-security-audit")
        self.assertIn("alharazin-security audit-submit --repo . --kind candidates --format text <<'EOF'", t)
        self.assertNotIn("candidates JSON on stdin", t)
        self.assertNotIn("write the JSON (contract below) to stdin", t)

    def test_documented_text_example_is_valid_and_brace_free(self):
        blocks = [b for b in re.findall(r"```text\n(.*?)```", skill("alharazin-security-audit"), re.S) if "== candidate" in b]
        self.assertTrue(blocks)
        body = blocks[0].split("<<'EOF'\n", 1)[1].rsplit("\nEOF", 1)[0]
        self.assertNotRegex(body, r"[{}]")  # the host denies a brace next to a quote; the skill bans braces outright
        doc = auditio.validate_candidates(auditio.parse_text_submission(body, "candidates"))
        self.assertTrue(doc["candidates"])

    def test_skills_ban_braces_and_compound_commands(self):
        for name in ("alharazin-security-audit", "alharazin-security"):
            low = skill(name).lower()
            self.assertIn("--format text", low, name)
            self.assertIn("no `{` or `}`", low, name)
            self.assertIn("one plain `alharazin-security", low, name)


if __name__ == "__main__":
    unittest.main()
