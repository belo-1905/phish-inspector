"""Tests for phish-inspector. Run: python3 -m unittest -v"""

import unittest

import phish_inspector as pi


def message(**headers):
    body = headers.pop("body", "Hello.")
    lines = [f"{k.replace('_', '-')}: {v}" for k, v in headers.items()]
    return "\n".join(lines) + "\nSubject: test\n\n" + body


class HeaderTests(unittest.TestCase):
    def test_auth_failure_is_high(self):
        raw = message(From="PayPal <service@paypal.com>",
                      Authentication_Results="mx; spf=fail; dkim=fail; dmarc=fail")
        result = pi.analyse_message(raw)
        rules = {f["rule"] for f in result["findings"]}
        self.assertIn("auth_fail", rules)

    def test_missing_auth_results_is_low_not_fatal(self):
        result = pi.analyse_message(message(From="a@example.com"))
        finding = next(f for f in result["findings"] if f["rule"] == "no_auth_results")
        self.assertEqual(finding["severity"], "low")

    def test_lookalike_domain(self):
        raw = message(From="PayPal <service@paypal-secure.top>",
                      Authentication_Results="mx; spf=pass")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("lookalike_domain", rules)

    def test_real_brand_domain_is_not_a_lookalike(self):
        self.assertFalse(pi._looks_like_lookalike("paypal.com", "paypal"))
        self.assertTrue(pi._looks_like_lookalike("paypal-secure.top", "paypal"))

    def test_display_name_spoof(self):
        raw = message(From='"Apple Support" <help@apple-id-verify.top>',
                      Authentication_Results="mx; spf=pass")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("display_name_spoof", rules)

    def test_reply_to_mismatch(self):
        raw = message(From="billing@realbank.com", Reply_To="replies@mailbox-2026.xyz",
                      Authentication_Results="mx; spf=pass")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("reply_to_mismatch", rules)


class LinkTests(unittest.TestCase):
    def test_ip_literal_link(self):
        raw = message(From="a@example.com", Authentication_Results="mx; spf=pass",
                      body="Sign in at http://45.12.3.9/login.php now")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("ip_literal_url", rules)

    def test_punycode_link(self):
        raw = message(From="a@example.com", Authentication_Results="mx; spf=pass",
                      body="Visit https://xn--pypal-4ve.com/login")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("punycode_url", rules)

    def test_userinfo_trick(self):
        raw = message(From="a@example.com", Authentication_Results="mx; spf=pass",
                      body="Go to http://paypal.com@evil-host.top/session")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("userinfo_url", rules)

    def test_anchor_text_hides_destination(self):
        html = ('<p><a href="http://10.0.0.9/x.php">https://www.paypal.com/signin</a></p>')
        raw = ("From: a@example.com\nAuthentication-Results: mx; spf=pass\n"
               "MIME-Version: 1.0\nContent-Type: text/html\n\n" + html)
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("anchor_mismatch", rules)


class ContentTests(unittest.TestCase):
    def test_urgency_language(self):
        raw = message(From="a@example.com", Authentication_Results="mx; spf=pass",
                      body="Your account has been suspended. Verify your account within 24 hours.")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("urgency", rules)

    def test_double_extension_attachment(self):
        raw = ("From: a@example.com\nAuthentication-Results: mx; spf=pass\n"
               "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n"
               "--b\nContent-Type: application/octet-stream\n"
               "Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\n\n"
               "MZfake\n--b--\n")
        rules = {f["rule"] for f in pi.analyse_message(raw)["findings"]}
        self.assertIn("dangerous_attachment", rules)


class SampleTests(unittest.TestCase):
    def test_phishing_sample_scores_high(self):
        result = pi.analyse_message(pi.SAMPLE_EMAIL)
        self.assertGreaterEqual(result["score"], 55)
        self.assertEqual(result["tone"], "high")

    def test_legitimate_sample_is_quiet(self):
        with open("sample-legit.eml", encoding="utf-8") as handle:
            raw = handle.read()
        result = pi.analyse_message(raw)
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["tone"], "low")

    def test_garbage_input_does_not_crash(self):
        result = pi.analyse_message("not an email at all")
        self.assertIn("verdict", result)

    def test_html_report_escapes_script(self):
        raw = message(From='<script>alert(1)</script>@x.com',
                      Authentication_Results="mx; spf=pass")
        html = pi.render_html(pi.analyse_message(raw))
        self.assertNotIn("<script>alert(1)</script>", html)


if __name__ == "__main__":
    unittest.main()
