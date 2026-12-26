
import json
import tempfile
import unittest
from pathlib import Path

from scripts.json_report import generate_json_report


class TestJSONReport(unittest.TestCase):

    def test_report_creation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"

            result = generate_json_report(
                [("HIGH", "Root login enabled")],
                85,
                "GOOD",
                str(path)
            )

            self.assertTrue(result)
            self.assertTrue(path.exists())

    def test_report_content(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"

            findings = [
                ("HIGH", "Root login enabled"),
                ("MEDIUM", "Password authentication enabled"),
                ("PASS", "Public key enabled")
            ]

            generate_json_report(
                findings, 77, "GOOD", str(path)
            )

            with path.open(encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(
                report["security"]["score"], 77
            )
            self.assertEqual(
                report["summary"]["high"], 1
            )
            self.assertEqual(
                report["summary"]["medium"], 1
            )
            self.assertEqual(
                report["summary"]["pass"], 1
            )
            self.assertEqual(
                report["summary"]["total_findings"], 3
            )

    def test_empty_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"

            result = generate_json_report(
                [], 100, "EXCELLENT", str(path)
            )

            self.assertTrue(result)


if __name__ == "__main__":
    unittest.main()
    
