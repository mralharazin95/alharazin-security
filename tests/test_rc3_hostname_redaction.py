"""RC2-H1 regression: the local hostname is redacted whole; an IP-literal hostname (v4 or v6) is never split into labels, so ordinary
report numbers such as 192 cannot make the PDF/leak check refuse the report. Redaction of the host itself is unchanged."""
import os, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from alharazin_security import reportmodel as RM
from alharazin_security import reportrender as RR
from test_report_formats import fixture_model, browser, TEXT_FORMATS

NUMERIC = "Line 192 of 168 lines; 1 of 107 checks; port 8080; fe80 rows; 2001 db8 entries"


def redactor(host):
    with mock.patch.object(RM.socket, "gethostname", return_value=host):
        return RM.Redactor()


class HostIdentifiers(unittest.TestCase):
    def test_regular_hostname_whole_and_first_label(self):
        r = redactor("Build-Box-7.corp.example")
        self.assertIn("Build-Box-7.corp.example", r.ids)
        self.assertIn("Build-Box-7", r.ids)
        out = r.scrub("ran on Build-Box-7 and build-box-7.corp.example")
        self.assertNotIn("Build-Box-7", out)
        self.assertNotIn("build-box-7", out)
        self.assertEqual(r.leaks("seen on build-box-7"), ["local identifier"])

    def test_ipv4_hostname_redacted_whole_never_split(self):
        r = redactor("192.168.1.107")
        self.assertIn("192.168.1.107", r.ids)
        self.assertNotIn("192", r.ids)
        self.assertEqual(r.scrub("host 192.168.1.107 up"), "host [REDACTED:identifier] up")
        self.assertEqual(r.leaks("host 192.168.1.107"), ["local identifier"])
        self.assertEqual(r.leaks(NUMERIC), [])
        self.assertEqual(r.scrub(NUMERIC), NUMERIC)

    def test_ipv6_hostname_redacted_whole_never_split(self):
        for host in ("2001:db8::42", "fe80::1ab:2cd%en0"):
            r = redactor(host)
            self.assertIn(host, r.ids)
            self.assertFalse([i for i in r.ids if i != host and host.startswith(i)], r.ids)
            self.assertEqual(r.scrub("bound to " + host), "bound to [REDACTED:identifier]")
            self.assertEqual(r.leaks("bound to " + host), ["local identifier"])
            self.assertEqual(r.leaks(NUMERIC), [])

    def test_numeric_dns_first_label_not_added(self):
        r = redactor("1234.example.net")
        self.assertIn("1234.example.net", r.ids)
        self.assertNotIn("1234", r.ids)
        self.assertEqual(r.leaks("1234 findings"), [])
        self.assertEqual(r.leaks("on 1234.example.net"), ["local identifier"])

    def test_explicit_identifiers_unchanged(self):
        with mock.patch.object(RM.socket, "gethostname", return_value="10.0.0.5"):
            r = RM.Redactor(identifiers=["zqtester7731"])
        self.assertEqual(r.leaks("by zqtester7731"), ["local identifier"])


class RenderWithIpHostname(unittest.TestCase):
    def test_all_formats_render_with_numeric_content_and_ip_hostname(self):
        for host in ("192.168.1.107", "2001:db8::42"):
            with mock.patch.object(RM.socket, "gethostname", return_value=host):
                m = fixture_model()
                m["findings"][0]["description"] = NUMERIC
                fmts = list(RR.FORMATS) if browser() else list(TEXT_FORMATS)
                with tempfile.TemporaryDirectory() as d:
                    res = RR.render_all(m, d, fmts)
                    self.assertTrue(res["ok"], res)
                    self.assertEqual(sorted(o["format"] for o in res["outputs"] if o["status"] == "ok"), sorted(fmts))
                    for n in os.listdir(d):
                        with open(os.path.join(d, n), "rb") as fh:
                            data = fh.read()
                        text = RR.pdf_streams_text(data) if n.endswith(".pdf") else data.decode("utf-8")
                        self.assertNotIn(host, text, f"{host!r} leaked into {n}")

    def test_unredacted_ip_hostname_still_refused(self):
        with mock.patch.object(RM.socket, "gethostname", return_value="192.168.1.107"):
            m = fixture_model()
            m["findings"][0]["description"] = "seen on 192.168.1.107"   # injected after redaction: must stay fail-closed
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(RM.ReportError):
                    RR.render_all(m, d, list(TEXT_FORMATS))
                self.assertEqual(os.listdir(d), [])


if __name__ == "__main__":
    unittest.main()
