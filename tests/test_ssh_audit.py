
import unittest
from unittest.mock import patch
from io import StringIO
from contextlib import redirect_stdout

from scripts import ssh_audit


class TestSSHAudit(unittest.TestCase):

    @patch("scripts.ssh_audit.get_ssh_settings")
    def test_secure_configuration(self, mock_settings):
        mock_settings.return_value = {
            "permitrootlogin": "no",
            "passwordauthentication": "no",
            "pubkeyauthentication": "yes",
            "permitemptypasswords": "no",
            "x11forwarding": "no",
            "maxauthtries": "3"
        }

        output = StringIO()

        with redirect_stdout(output):
            ssh_audit.audit_ssh()

        self.assertIn("[PASS]", output.getvalue())

    @patch("scripts.ssh_audit.get_ssh_settings")
    def test_insecure_root_login(self, mock_settings):
        mock_settings.return_value = {
            "permitrootlogin": "yes",
            "passwordauthentication": "no",
            "pubkeyauthentication": "yes",
            "permitemptypasswords": "no",
            "x11forwarding": "no",
            "maxauthtries": "3"
        }

        output = StringIO()

        with redirect_stdout(output):
            ssh_audit.audit_ssh()

        self.assertIn("[HIGH]", output.getvalue())

    @patch("scripts.ssh_audit.get_ssh_settings")
    def test_password_authentication(self, mock_settings):
        mock_settings.return_value = {
            "permitrootlogin": "no",
            "passwordauthentication": "yes",
            "pubkeyauthentication": "yes",
            "permitemptypasswords": "no",
            "x11forwarding": "no",
            "maxauthtries": "3"
        }

        output = StringIO()

        with redirect_stdout(output):
            ssh_audit.audit_ssh()

        self.assertIn("[MEDIUM]", output.getvalue())

    @patch("scripts.ssh_audit.get_ssh_settings")
    def test_missing_configuration(self, mock_settings):
        mock_settings.return_value = None

        output = StringIO()

        with redirect_stdout(output):
            ssh_audit.audit_ssh()

        self.assertIn("[ERROR]", output.getvalue())

    @patch("scripts.ssh_audit.get_ssh_settings")
    def test_high_max_auth_tries(self, mock_settings):
        mock_settings.return_value = {
            "permitrootlogin": "no",
            "passwordauthentication": "no",
            "pubkeyauthentication": "yes",
            "permitemptypasswords": "no",
            "x11forwarding": "no",
            "maxauthtries": "10"
        }

        output = StringIO()

        with redirect_stdout(output):
            ssh_audit.audit_ssh()

        self.assertIn("[MEDIUM]", output.getvalue())


if __name__ == "__main__":
    unittest.main()
    
