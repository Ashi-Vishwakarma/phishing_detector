"""
Comprehensive unit & integration test suite for the Phishing Detector.
Run with:  python -m unittest discover -s tests -v
"""

import json
import sys
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import analyzer
import cli
import ml_model
import threat_intel


class TestThreatIntel(unittest.TestCase):
    def test_registered_domain_multi_level(self):
        self.assertEqual(threat_intel.registered_domain("login.sbi.co.in"), "sbi.co.in")
        self.assertEqual(threat_intel.registered_domain("sub.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(threat_intel.registered_domain("docs.github.com"), "github.com")

    def test_homograph_detection(self):
        # Cyrillic 'а' (U+0430) in pаypal.com -> punycode xn--pypal-3ve.com
        puny = "p\u0430ypal.com".encode("idna").decode("ascii")
        susp, decoded, reason = threat_intel.detect_homograph(puny)
        self.assertTrue(susp)
        self.assertIn("Mixed", reason)

    def test_typosquatting_leetspeak(self):
        hit = threat_intel.detect_typosquatting("paypa1-secure.xyz")
        self.assertIsNotNone(hit)
        self.assertEqual(hit[0], "paypal")

        hit2 = threat_intel.detect_typosquatting("rnicrosoft-login.com")
        self.assertIsNotNone(hit2)
        self.assertEqual(hit2[0], "microsoft")

        # Official domain must not trigger typosquatting
        self.assertIsNone(threat_intel.detect_typosquatting("www.paypal.com"))

    def test_ssrf_guard_rejects_private_ips(self):
        self.assertFalse(threat_intel._is_public_ip("127.0.0.1"))
        self.assertFalse(threat_intel._is_public_ip("10.0.0.1"))
        self.assertFalse(threat_intel._is_public_ip("192.168.1.10"))
        self.assertFalse(threat_intel._is_public_ip("169.254.169.254"))
        self.assertTrue(threat_intel._is_public_ip("8.8.8.8"))


class TestUrlAnalyzer(unittest.TestCase):
    def setUp(self):
        self.bl = {"malicious-example.test"}
        self.al = {"github.com", "google.com", "paypal.com"}

    def test_defanged_url_normalization(self):
        self.assertEqual(
            analyzer.normalize_url("hxxps://evil[.]tk[:]8443/login"),
            "https://evil.tk:8443/login",
        )

    def test_ip_variants(self):
        self.assertTrue(analyzer.is_ip("192.168.1.1"))
        self.assertTrue(analyzer.is_ip("3232235777"))  # DWORD IP
        self.assertTrue(analyzer.is_ip("0x7f.0.0.1"))
        self.assertTrue(analyzer.is_ip("2001:db8::1"))
        self.assertFalse(analyzer.is_ip("example.com"))

    def test_phishing_url_high_score(self):
        rep = analyzer.analyze_url(
            "http://paypal.com.verify-account-login.tk/signin.php?user=123",
            blacklist=self.bl, allowlist=self.al,
        )
        self.assertEqual(rep.verdict, "PHISHING")
        self.assertGreaterEqual(rep.score, 55)
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("URL-021", rule_ids)

    def test_typosquat_url_detected(self):
        rep = analyzer.analyze_url("https://paypa1-support.xyz/login", blacklist=self.bl, allowlist=self.al)
        self.assertEqual(rep.verdict, "PHISHING")
        self.assertTrue(any(f.rule_id == "URL-006" for f in rep.findings))

    def test_open_redirect_detected(self):
        rep = analyzer.analyze_url(
            "https://www.google.com/url?q=http://evil-phish.tk/login",
            blacklist=self.bl, allowlist=self.al,
        )
        self.assertTrue(any(f.rule_id == "URL-014" for f in rep.findings))

    def test_false_positive_resistance_on_legit_urls(self):
        legit_urls = [
            "https://github.com/paypal/paypal-checkout-sdk",
            "https://www.apple.com/iphone-16-pro/",
            "https://en.wikipedia.org/wiki/Phishing",
            "https://docs.python.org/3/library/email.html",
        ]
        for u in legit_urls:
            rep = analyzer.analyze_url(u, blacklist=self.bl, allowlist=self.al)
            self.assertEqual(rep.verdict, "LIKELY SAFE", f"False positive on {u}: {rep.findings}")


class TestEmailAnalyzer(unittest.TestCase):
    def test_phishing_email_with_folded_headers_and_html(self):
        raw = (
            'From: "PayPal Security <security@paypal.com>" <alert@evil-host.tk>\n'
            'Reply-To: collector@mail-drop.xyz\n'
            'Return-Path: <bounce@mail-drop.xyz>\n'
            'Authentication-Results: mx.example.org;\n'
            '    spf=fail smtp.mailfrom=mail-drop.xyz;\n'
            '    dkim=none;\n'
            '    dmarc=fail header.from=paypal.com\n'
            'Subject: URGENT: Verify your password immediately\n\n'
            'Dear Customer, your account will be permanently closed within 24 hours.\n'
            '<form action="http://evil-host.tk/steal.php"><input name="pw"></form>\n'
            '<a href="http://evil-host.tk/login">https://www.paypal.com/security</a>\n'
        )
        rep = analyzer.analyze_email(raw)
        self.assertEqual(rep.verdict, "PHISHING")
        self.assertGreaterEqual(rep.score, 80)
        self.assertEqual(rep.auth.spf, "fail")
        self.assertEqual(rep.auth.dmarc, "fail")
        self.assertFalse(rep.auth.aligned)
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("HDR-002", rule_ids)
        self.assertIn("HTM-002", rule_ids)
        self.assertIn("HTM-003", rule_ids)

    def test_zero_width_obfuscation_detected(self):
        raw = "Subject: Update\nFrom: a@b.com\n\nPlease ver\u200bif\u200by your pass\u200bword now."
        rep = analyzer.analyze_email(raw)
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("TXT-008", rule_ids)
        self.assertIn("TXT-002", rule_ids)

    def test_benign_email_is_likely_safe(self):
        raw = (
            "From: Alice <alice@company.com>\n"
            "Reply-To: alice@company.com\n"
            "Return-Path: <alice@company.com>\n"
            "Authentication-Results: mx.company.com; spf=pass; dkim=pass; dmarc=pass\n"
            "Subject: Sprint planning notes\n\n"
            "Hi team, here are the notes from today's meeting. "
            "See https://github.com/company/repo for details.\n"
        )
        rep = analyzer.analyze_email(raw)
        self.assertEqual(rep.verdict, "LIKELY SAFE")
        self.assertLess(rep.score, 28)

    def test_eml_attachment_double_extension(self):
        msg = EmailMessage()
        msg["From"] = "billing@vendor-portal.tk"
        msg["Subject"] = "Overdue Invoice"
        msg.set_content("Please open the attached invoice.")
        msg.add_attachment(b"MZfake", maintype="application", subtype="octet-stream", filename="invoice.pdf.exe")

        with tempfile.TemporaryDirectory() as tmp:
            eml_path = Path(tmp) / "test.eml"
            eml_path.write_bytes(msg.as_bytes())
            rep = analyzer.analyze_eml_file(str(eml_path))
            self.assertEqual(rep.verdict, "PHISHING")
            self.assertEqual(len(rep.attachments), 1)
            self.assertTrue(any(f.rule_id == "ATT-001" for f in rep.findings))


class TestMLPipelineAndCLI(unittest.TestCase):
    def test_ml_models_load_and_predict(self):
        url_clf = ml_model.load_or_train()
        email_clf = ml_model.load_or_train_email()
        self.assertIsNotNone(url_clf)
        self.assertIsNotNone(email_clf)

        p_phish = url_clf.predict_proba("http://paypal-login-verify.tk/secure/index.php")
        p_legit = url_clf.predict_proba("https://docs.python.org/3/library/os.html")
        self.assertGreater(p_phish, 0.7)
        self.assertLess(p_legit, 0.3)

        ep_phish = email_clf.predict_proba("Urgent: verify your password and OTP immediately or account suspended.")
        ep_legit = email_clf.predict_proba("Hi team, attached are the sprint planning meeting notes for Tuesday.")
        self.assertGreater(ep_phish, 0.7)
        self.assertLess(ep_legit, 0.3)

    def test_cli_json_output_and_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "out.json"
            code = cli.main(["--url", "http://paypa1-support.xyz/login", "--out", str(out_file), "--json"])
            self.assertEqual(code, 2)
            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(data["verdict"], "PHISHING")
            self.assertGreaterEqual(data["score"], 55)


if __name__ == "__main__":
    unittest.main()
