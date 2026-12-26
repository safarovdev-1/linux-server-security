
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "scripts")
)

import system_audit


class TestSystemAudit(unittest.TestCase):

    @patch("system_audit.shutil.which")
    def test_command_available(self, mock_which):
        mock_which.return_value = "/usr/bin/ssh"

        self.assertTrue(
            system_audit.check_command("ssh")
        )

    @patch("system_audit.shutil.which")
    def test_command_unavailable(self, mock_which):
        mock_which.return_value = None

        self.assertFalse(
            system_audit.check_command("unknown-tool")
        )

    @patch("system_audit.subprocess.run")
    def test_run_command(self, mock_run):
        mock_run.return_value.stdout = "Debian"
        mock_run.return_value.stderr = ""

        result = system_audit.run_command(
            ["uname", "-s"]
        )

        self.assertEqual(result, "Debian")

    @patch("system_audit.subprocess.run")
    def test_command_error(self, mock_run):
        mock_run.side_effect = OSError(
            "Command failed"
        )

        result = system_audit.run_command(
            ["invalid-command"]
        )

        self.assertEqual(
            result,
            "Unable to retrieve information"
        )


if __name__ == "__main__":
    unittest.main()
  
