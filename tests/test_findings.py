
import unittest

from scripts.findings import SecurityFinding


class TestSecurityFinding(unittest.TestCase):

    def setUp(self):
        self.finding = SecurityFinding(
            severity="high",
            category="SSH",
            title="Root login enabled",
            message="Direct root SSH login is enabled.",
            recommendation="Set PermitRootLogin to no."
        )

    def test_finding_creation(self):
        self.assertEqual(
            self.finding.severity,
            "HIGH"
        )

    def test_severity_normalization(self):
        self.assertEqual(
            self.finding.severity,
            "HIGH"
        )

    def test_to_dict(self):
        result = self.finding.to_dict()

        self.assertEqual(result["category"], "SSH")
        self.assertEqual(result["severity"], "HIGH")
        self.assertEqual(
            result["recommendation"],
            "Set PermitRootLogin to no."
        )

    def test_invalid_severity(self):
        with self.assertRaises(ValueError):
            SecurityFinding(
                severity="UNKNOWN",
                category="SSH",
                title="Test",
                message="Test message",
                recommendation="Fix the issue."
            )

    def test_empty_title(self):
        with self.assertRaises(ValueError):
            SecurityFinding(
                severity="HIGH",
                category="SSH",
                title=" ",
                message="Test",
                recommendation="Fix the issue."
            )

    def test_empty_message(self):
        with self.assertRaises(ValueError):
            SecurityFinding(
                severity="HIGH",
                category="SSH",
                title="Test",
                message="",
                recommendation="Fix the issue."
            )

    def test_immutable_finding(self):
        with self.assertRaises(AttributeError):
            self.finding.severity = "LOW"


if __name__ == "__main__":
    unittest.main()
    
