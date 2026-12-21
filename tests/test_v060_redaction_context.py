"""0.6.0 integration: an account name that is also a word of the report's own text (agent, report, finding, runner) made every report
refuse ("local identifier") and could rewrite product strings. Such a name is now redacted where it identifies someone (path segment, ~,
next to @); any other name is still redacted everywhere. Synthetic names only."""
import os, sys, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security import reportmodel as RM


def redactor(user):
    with mock.patch("getpass.getuser", return_value=user), mock.patch("socket.gethostname", return_value="h0st-zz9.invalid"):
        return RM.Redactor()


class ContextAwareIdentifiers(unittest.TestCase):
    def test_common_word_name_keeps_product_text(self):
        for user in ("agent", "report", "finding", "runner", "security"):
            r = redactor(user)
            self.assertIn(user, r.ambiguous)
            text = f"Alharazin Security {user} text: the {user} step ran"
            self.assertEqual(r.scrub(text), text, user)
            self.assertEqual(r.leaks(text), [], user)

    def test_common_word_name_is_still_redacted_where_it_identifies_someone(self):
        r = redactor("agent")
        for s in ("/Users/agent/project/app.py", "/home/agent/x", "C:\\Users\\agent\\x", "~agent/x", "ssh agent@build-1", "git@agent"):
            out = r.scrub(s)
            self.assertNotRegex(out.lower(), r"(?<![a-z])agent(?![a-z])", s)
            self.assertEqual(r.leaks(out), [], s)
            self.assertIn("local identifier", r.leaks(s) or ["local identifier"], s)
        self.assertEqual(r.leaks("/Users/agent/x"), ["absolute path", "local identifier"])

    def test_other_names_are_redacted_everywhere_as_before(self):
        r = redactor("zq-owner77")
        self.assertEqual(r.ambiguous, [])
        self.assertEqual(r.scrub("built by zq-owner77 today"), "built by [REDACTED:identifier] today")
        self.assertEqual(r.leaks("built by zq-owner77 today"), ["local identifier"])

    def test_hostname_label_that_is_a_product_word_is_context_only(self):
        with mock.patch("getpass.getuser", return_value="zq-owner77"), mock.patch("socket.gethostname", return_value="report.corp.invalid"):
            r = RM.Redactor()
        self.assertIn("report", r.ambiguous)
        self.assertIn("report.corp.invalid", r.ids)                # the full host name is still redacted everywhere
        self.assertEqual(r.scrub("see report.corp.invalid"), "see [REDACTED:identifier]")


if __name__ == "__main__":
    unittest.main()
