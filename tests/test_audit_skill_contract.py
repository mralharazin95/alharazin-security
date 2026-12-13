"""Skill text contract for the native audit workflow. This checks what the skill SAYS (stop on denial, one write route, no broad
permissions, partial report). It cannot show how Claude Code or Codex behave; that needs an owner-run native test."""
import json
import os
import re
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from alharazin_security import _io
SK = _io.oread(os.path.join(ROOT, "skills", "alharazin-security-audit", "SKILL.md"), encoding="utf-8")


class SkillContract(unittest.TestCase):
    def test_declares_filesystem_operations_before_acting(self):
        self.assertIn("Authorization and artifacts", SK)
        for c in ("alharazin-security recon", "audit-submit --kind candidates", "audit-report"):
            self.assertIn(c, SK)

    def test_denial_means_stop_without_workarounds(self):
        low = SK.lower()
        for phrase in ("if any command or file operation is denied", "do not retry it", "different tool, command, flag, path or script",
                       "partial report in the conversation", "nothing else was changed"):
            self.assertIn(phrase, low)

    def test_no_permission_manipulation_and_no_broad_shell(self):
        low = SK.lower()
        self.assertIn("never change permission settings", low)
        self.assertIn("broad shell access", low)
        self.assertNotRegex(low, r"(dangerously|bypass-permissions|--permission-mode\s+(bypass|accept)|disable.*classifier)")

    def test_single_write_route_and_repair_separate(self):
        self.assertIn("ONLY by two commands", SK)
        self.assertIn("Repair is a different operation", SK)
        self.assertNotRegex(SK, r"(?m)^\s*Write `audit-notes\.md`")
        self.assertNotIn("python3 skills/alharazin-security-audit/scripts/emit_findings.py candidates.json", SK)

    def test_eight_steps_present_in_order(self):
        keys = ["Scope and authorization", "Architecture reconnaissance", "Deterministic scanners", "Candidate discovery", "Candidate review",
                "Authorized artifact submission", "Report generation", "Coverage and limitations"]
        pos = [SK.index(k) for k in keys]
        self.assertEqual(pos, sorted(pos))

    def test_documented_example_passes_the_real_validator(self):
        from alharazin_security import auditio
        blocks = re.findall(r"```json\n(.*?)```", SK, re.S)
        ex = [b for b in blocks if '"candidates"' in b]
        self.assertTrue(ex)
        doc = json.loads(ex[0])
        auditio.validate_candidates(doc)

    def test_round2_features_are_documented(self):
        """NAT-R2-02/03/06/07/08: the skill must document the routes it expects the host to use."""
        for phrase in ("audit-submit --repo . --kind review", "sdi-audit-reviews/1", "--format text", "byte-identical",
                       "severity_reason", "severity_original", "scanner_raw", "can never set `confirmed`",
                       "MISMATCH", "file_missing", "--post-run", "unexpected artifact", "origin is not attributed"):
            self.assertIn(phrase, SK)

    def test_denial_policy_has_no_staging_and_no_owner_workaround(self):
        """Round 3 owner test: the agent staged a candidates file in a system scratchpad (outside the declared
        artifact destinations) and, after the host blocked it, suggested the owner run the submission manually.
        The skill must forbid staging files anywhere and must never suggest a way around a denial."""
        self.assertIn("never stage", SK.lower())
        self.assertIn("stdin", SK)
        self.assertNotIn("run it themselves or approve it", SK)
        self.assertNotIn("approve the denied", SK.lower())

    def test_skills_install_with_new_text(self):
        import importlib.util, tempfile, shutil
        spec = importlib.util.spec_from_file_location("inst", os.path.join(ROOT, "skills", "install.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        m.install("claude", "project", d, d)
        got = _io.oread(os.path.join(d, ".claude", "skills", "alharazin-security-audit", "SKILL.md"), encoding="utf-8")
        self.assertEqual(got, SK)


if __name__ == "__main__":
    unittest.main()
