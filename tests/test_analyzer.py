import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from phishlens.analyzer import analyze


class AnalyzerTests(unittest.TestCase):
    def test_benign_and_awareness_text_stay_low(self):
        self.assertEqual(analyze(text="Yarın toplantı 14.00").risk, "LOW")
        self.assertEqual(analyze(text="Never share your password with another person.").risk, "LOW")

    def test_turkish_phishing_is_high_and_explainable(self):
        result = analyze(
            text=(
                "Hesabınız askıya alındı. Hemen şifrenizi doğrula: "
                "http://paypa1-login.example/login"
            )
        )
        self.assertEqual(result.risk, "HIGH")
        codes = {finding.code for finding in result.findings}
        self.assertIn("urgency_language", codes)
        self.assertIn("brand_lookalike", codes)

    def test_english_phishing_is_high_and_explainable(self):
        result = analyze(
            text="Urgent account suspended, verify now http://micr0soft-login.example/signin"
        )
        self.assertEqual(result.risk, "HIGH")
        self.assertIn("credential_path", {finding.code for finding in result.findings})

    def test_ip_and_malformed_urls_have_specific_findings(self):
        ip_result = analyze(url="http://127.0.0.1/login")
        malformed_result = analyze(url="http://[")
        self.assertIn("ip_literal", {finding.code for finding in ip_result.findings})
        self.assertIn("malformed_url", {finding.code for finding in malformed_result.findings})

    def test_input_is_bounded_before_analysis(self):
        result = analyze(text=("a" * 10_000) + " urgent password http://paypa1.example/login")
        self.assertEqual(result.risk, "LOW")
        self.assertEqual(result.findings, ())

    def test_none_is_empty_and_non_string_input_is_rejected(self):
        self.assertEqual(analyze(text=None, url=None).risk, "LOW")
        with self.assertRaises(TypeError):
            analyze(text=123)


if __name__ == "__main__":
    unittest.main()
