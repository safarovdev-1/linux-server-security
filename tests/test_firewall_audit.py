"""Unit tests for the firewall security auditor."""

import io
import subprocess
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from scripts import firewall_audit
from scripts.findings import SecurityFinding


class TestRunCommand(unittest.TestCase):

    @patch("scripts.firewall_audit.shutil.which", return_value=None)
    def test_missing_command(self, mock_which):
        self.assertIsNone(
            firewall_audit.run_command(["missing-command"])
        )

    @patch("scripts.firewall_audit.subprocess.run")
    @patch(
        "scripts.firewall_audit.shutil.which",
        return_value="/usr/bin/example",
    )
    def test_successful_command(self, mock_which, mock_run):
        mock_run.return_value = SimpleNamespace(
            returncode=0,
            stdout="  active\n",
        )

        result = firewall_audit.run_command(["example"])

        self.assertEqual(result, "active")

    @patch("scripts.firewall_audit.subprocess.run")
    @patch(
        "scripts.firewall_audit.shutil.which",
        return_value="/usr/bin/example",
    )
    def test_nonzero_exit(self, mock_which, mock_run):
        mock_run.return_value = SimpleNamespace(
            returncode=1,
            stdout="error",
        )

        self.assertIsNone(
            firewall_audit.run_command(["example"])
        )

    @patch(
        "scripts.firewall_audit.subprocess.run",
        side_effect=subprocess.TimeoutExpired("example", 10),
    )
    @patch(
        "scripts.firewall_audit.shutil.which",
        return_value="/usr/bin/example",
    )
    def test_timeout(self, mock_which, mock_run):
        self.assertIsNone(
            firewall_audit.run_command(["example"])
        )

    @patch(
        "scripts.firewall_audit.subprocess.run",
        side_effect=OSError("permission denied"),
    )
    @patch(
        "scripts.firewall_audit.shutil.which",
        return_value="/usr/bin/example",
    )
    def test_os_error(self, mock_which, mock_run):
        self.assertIsNone(
            firewall_audit.run_command(["example"])
        )


class TestAuditFirewall(unittest.TestCase):

    def run_audit(self, ufw=None, firewalld=None, iptables=None):
        with (
            patch(
                "scripts.firewall_audit.audit_ufw",
                return_value=ufw,
            ),
            patch(
                "scripts.firewall_audit.audit_firewalld",
                return_value=firewalld,
            ),
            patch(
                "scripts.firewall_audit.audit_iptables",
                return_value=iptables,
            ),
            redirect_stdout(io.StringIO()),
        ):
            return firewall_audit.audit_firewall()

    def test_ufw_active(self):
        findings = self.run_audit(ufw="Status: active")
        self.assertEqual(findings[0].severity, "PASS")

    def test_ufw_inactive(self):
        findings = self.run_audit(ufw="Status: inactive")
        self.assertEqual(findings[0].severity, "HIGH")

    def test_ufw_unclear(self):
        findings = self.run_audit(ufw="Unexpected output")
        self.assertEqual(findings[0].severity, "WARNING")

    def test_firewalld_running(self):
        findings = self.run_audit(firewalld="running")
        self.assertEqual(findings[0].severity, "PASS")

    def test_firewalld_inactive(self):
        findings = self.run_audit(firewalld="not running")
        self.assertEqual(findings[0].severity, "HIGH")

    def test_iptables_rules_detected(self):
        findings = self.run_audit(
            iptables="-P INPUT DROP\n-A INPUT -p tcp"
        )
        self.assertEqual(findings[0].severity, "INFO")
        self.assertIn("2 iptables rule lines", findings[0].message)

    def test_empty_iptables(self):
        findings = self.run_audit(iptables="")
        self.assertEqual(findings[0].severity, "WARNING")

    def test_no_firewall_available(self):
        findings = self.run_audit()
        self.assertEqual(findings[0].severity, "WARNING")

    def test_ufw_has_priority(self):
        findings = self.run_audit(
            ufw="Status: active",
            firewalld="not running",
            iptables="",
        )
        self.assertEqual(findings[0].title, "UFW firewall active")

    def test_finding_objects(self):
        findings = self.run_audit(ufw="Status: active")

        self.assertTrue(
            all(isinstance(item, SecurityFinding) for item in findings)
        )

        self.assertTrue(
            all(item.category == "FIREWALL" for item in findings)
        )


if __name__ == "__main__":
    unittest.main()
