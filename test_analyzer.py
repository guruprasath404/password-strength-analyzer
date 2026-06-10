"""
Unit tests for the Password Strength Analyzer
"""

import unittest
from password_analyzer import analyze_password


class TestPasswordAnalyzer(unittest.TestCase):

    # ── Length checks ──────────────────────────────────────────────
    def test_too_short(self):
        r = analyze_password("ab1!")
        self.assertFalse(r["checks"]["min_length"])

    def test_minimum_length(self):
        r = analyze_password("Abcde1!x")
        self.assertTrue(r["checks"]["min_length"])

    def test_great_length(self):
        r = analyze_password("Abcdefgh1234567!")
        self.assertTrue(r["checks"]["great_length"])

    # ── Character-type checks ──────────────────────────────────────
    def test_no_uppercase(self):
        r = analyze_password("abcde123!")
        self.assertFalse(r["checks"]["has_uppercase"])

    def test_no_lowercase(self):
        r = analyze_password("ABCDE123!")
        self.assertFalse(r["checks"]["has_lowercase"])

    def test_no_digits(self):
        r = analyze_password("Abcdefgh!")
        self.assertFalse(r["checks"]["has_digit"])

    def test_no_special_chars(self):
        r = analyze_password("Abcde1234")
        self.assertFalse(r["checks"]["has_special"])

    def test_all_character_types(self):
        r = analyze_password("Abcde123!")
        self.assertTrue(r["checks"]["has_lowercase"])
        self.assertTrue(r["checks"]["has_uppercase"])
        self.assertTrue(r["checks"]["has_digit"])
        self.assertTrue(r["checks"]["has_special"])

    # ── Pattern / weakness checks ──────────────────────────────────
    def test_sequential_digits(self):
        r = analyze_password("Pass123word!")
        self.assertFalse(r["checks"]["no_sequential_digits"])

    def test_no_sequential_digits(self):
        r = analyze_password("Pass857word!")
        self.assertTrue(r["checks"]["no_sequential_digits"])

    def test_repeated_chars(self):
        r = analyze_password("Passsword1!")
        self.assertFalse(r["checks"]["no_repeated_chars"])

    def test_common_word_password(self):
        r = analyze_password("password123!")
        self.assertFalse(r["checks"]["no_common_words"])

    def test_common_word_admin(self):
        r = analyze_password("Admin@1234")
        self.assertFalse(r["checks"]["no_common_words"])

    # ── Strength labels ────────────────────────────────────────────
    def test_very_weak(self):
        r = analyze_password("abc")
        self.assertEqual(r["strength"], "Very Weak")

    def test_weak(self):
        r = analyze_password("abcde123")
        self.assertIn(r["strength"], ("Weak", "Very Weak"))

    def test_very_strong(self):
        r = analyze_password("X!9kLm#2pQr&wZ5v")
        self.assertEqual(r["strength"], "Very Strong")
        self.assertEqual(r["score"], 100)

    # ── Score bounds ───────────────────────────────────────────────
    def test_score_range(self):
        for pw in ["a", "password", "Abcde1!x", "X!9kLm#2pQr&wZ5v"]:
            r = analyze_password(pw)
            self.assertGreaterEqual(r["score"], 0)
            self.assertLessEqual(r["score"], 100)

    # ── Feedback ───────────────────────────────────────────────────
    def test_feedback_short_password(self):
        r = analyze_password("abc")
        combined = " ".join(r["feedback"])
        self.assertIn("short", combined.lower())

    def test_feedback_excellent_password(self):
        r = analyze_password("X!9kLm#2pQr&wZ5v")
        combined = " ".join(r["feedback"])
        self.assertIn("excellent", combined.lower())

    # ── Suggestions ────────────────────────────────────────────────
    def test_suggestions_for_weak_password(self):
        r = analyze_password("abcdefgh")
        self.assertGreater(len(r["suggestions"]), 0)

    def test_no_suggestions_for_strong_password(self):
        r = analyze_password("X!9kLm#2pQr&wZ5v")
        self.assertEqual(len(r["suggestions"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
