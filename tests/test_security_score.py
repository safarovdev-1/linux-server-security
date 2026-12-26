
import unittest

from scripts.security_score import (
    calculate_security_score,
    get_security_rating
)


class TestSecurityScore(unittest.TestCase):

    def test_empty_findings(self):
        self.assertEqual(
            calculate_security_score([]), 100
        )

    def test_critical_finding(self):
        findings = [("CRITICAL", "Critical issue")]
        self.assertEqual(
            calculate_security_score(findings), 75
        )

    def test_high_finding(self):
        findings = [("HIGH", "High issue")]
        self.assertEqual(
            calculate_security_score(findings), 85
        )

    def test_multiple_findings(self):
        findings = [
            ("HIGH", "Issue 1"),
            ("MEDIUM", "Issue 2")
        ]
        self.assertEqual(
            calculate_security_score(findings), 77
        )

    def test_score_never_below_zero(self):
        findings = [
            ("CRITICAL", "Issue")
            for _ in range(10)
        ]
        self.assertEqual(
            calculate_security_score(findings), 0
        )

    def test_score_never_above_100(self):
        findings = [("PASS", "Secure")]
        self.assertEqual(
            calculate_security_score(findings), 100
        )

    def test_excellent_rating(self):
        self.assertEqual(
            get_security_rating(95), "EXCELLENT"
        )

    def test_good_rating(self):
        self.assertEqual(
            get_security_rating(80), "GOOD"
        )

    def test_moderate_rating(self):
        self.assertEqual(
            get_security_rating(60), "MODERATE"
        )

    def test_poor_rating(self):
        self.assertEqual(
            get_security_rating(30), "POOR"
        )

    def test_critical_rating(self):
        self.assertEqual(
            get_security_rating(10), "CRITICAL"
        )


if __name__ == "__main__":
    unittest.main()
    
