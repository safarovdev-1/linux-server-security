
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from scripts import ssh_audit
from scripts.findings import SecurityFinding


class TestSSHAudit(unittest.TestCase):
    """Test structured SSH security auditing."""

    SECURE_SETTINGS = {
        "permitrootlogin": "no",
        "passwordauthentication": "no",
        "pubkeyauthentication": "yes",
        "permitemptypasswords": "no",
        "x11forwarding": "no",
        "maxauthtries": "3",
    }

    def run_audit(self, settings):
        """Run audit with mocked SSH settings."""

        output = StringIO()

        with patch(
            "scripts.ssh_audit.get_ssh_settings",
            return_value=settings,
        ):
            with redirect_stdout(output):
                findings = ssh_audit.audit_ssh()

        return findings, output.getvalue()

    def test_secure_configuration(self):
        findings, output = self.run_audit(
            self.SECURE_SETTINGS
        )

        self.assertTrue(findings)
        self.assertTrue(
            all(isinstance(item, SecurityFinding)
                for item in findings)
        )
        self.assertIn("[PASS]", output)

    def test_insecure_root_login(self):
        settings = self.SECURE_SETTINGS.copy()
        settings["permitrootlogin"] = "yes"

        findings, _ = self.run_audit(settings)

        self.assertTrue(
            any(
                item.severity == "HIGH"
                and item.category == "SSH"
                for item in findings
            )
        )

    def test_password_authentication_enabled(self):
        settings = self.SECURE_SETTINGS.copy()
        settings["passwordauthentication"] = "yes"

        findings, _ = self.run_audit(settings)

        self.assertTrue(
            any(
                item.severity == "MEDIUM"
                for item in findings
            )
        )

    def test_empty_passwords_enabled(self):
        settings = self.SECURE_SETTINGS.copy()
        settings["permitemptypasswords"] = "yes"

        findings, _ = self.run_audit(settings)

        self.assertTrue(
            any(
                item.severity == "CRITICAL"
                for item in findings
            )
        )

    def test_high_max_auth_tries(self):
        settings = self.SECURE_SETTINGS.copy()
        settings["maxauthtries"] = "10"

        findings, _ = self.run_audit(settings)

        self.assertTrue(
            any(
                item.severity == "MEDIUM"
                and "MaxAuthTries" in item.title
                or (
                    item.severity == "MEDIUM"
                    and "attempts" in item.title
                )
                for item in findings
            )
        )

    def test_invalid_max_auth_tries(self):
        settings = self.SECURE_SETTINGS.copy()
        settings["maxauthtries"] = "invalid"

        findings, _ = self.run_audit(settings)

        self.assertTrue(
            any(
                "Invalid" in item.title
                for item in findings
            )
        )

    def test_zero_max_auth_tries(self):
        settings = self.SECURE_SETTINGS.copy()
        settings["maxauthtries"] = "0"

        findings, _ = self.run_audit(settings)

        self.assertTrue(
            any(
                "Invalid" in item.title
                for item in findings
            )
        )

    def test_missing_configuration(self):
        findings, output = self.run_audit(None)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].severity,
            "WARNING",
        )
        self.assertIn("[ERROR]", output)

    def test_recommendations_are_present(self):
        settings = self.SECURE_SETTINGS.copy()
        settings["permitrootlogin"] = "yes"

        findings, _ = self.run_audit(settings)

        root_finding = next(
            item for item in findings
            if item.severity == "HIGH"
        )

        self.assertTrue(root_finding.recommendation)


if __name__ == "__main__":
    unittest.main()
    
