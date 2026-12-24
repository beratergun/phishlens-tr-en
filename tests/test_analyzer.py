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

    def test_phrases_match_only_at_the_start_of_a_word(self):
        for text in ("The facility opens at nine.", "A vehement reply", "Our carbon footprint report"):
            self.assertEqual(analyze(text=text).findings, (), text)
        for text in ("Acilen dönüş yapın", "(acil) duyuru"):
            self.assertEqual([f.code for f in analyze(text=text).findings], ["urgency_language"], text)
        for text in ("Şifreniz sona erdi", "Your OTP is needed"):
            self.assertEqual([f.code for f in analyze(text=text).findings], ["credential_request"], text)

    def test_turkish_capital_letters_are_recognised(self):
        self.assertEqual([f.code for f in analyze(text="ACİL DURUM").findings], ["urgency_language"])
        self.assertEqual(
            [f.code for f in analyze(text="ŞİFRENİZİ DOĞRULAYIN").findings],
            ["urgency_language", "credential_request"],
        )
        self.assertEqual([f.code for f in analyze(url="https://ornek.example/GİRİŞ").findings], ["credential_path"])
        self.assertEqual(analyze(text="İSTANBUL TOPLANTISI").findings, ())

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
