
import json
import tempfile
import unittest
from pathlib import Path

from scripts.json_report import generate_json_report


class TestJSONReport(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.report_path = Path(self.temp_dir.name) / "report.json"

    def tearDown(self):
        self.temp_dir.cleanup()

    def generate(self, findings, score=80, rating="GOOD"):
        return generate_json_report(
            findings=findings,
            score=score,
            rating=rating,
            output_path=str(self.report_path)
        )

    def read_report(self):
        with self.report_path.open(encoding="utf-8") as file:
            return json.load(file)

    def test_report_creation(self):
        result = self.generate([
            ("HIGH", "Root login enabled")
        ])

        self.assertTrue(result)
        self.assertTrue(self.report_path.exists())

    def test_report_content(self):
        self.generate([
            ("HIGH", "Root login enabled"),
            ("MEDIUM", "Password authentication enabled"),
            ("PASS", "Public key enabled")
        ], score=77)

        report = self.read_report()

        self.assertEqual(report["security"]["score"], 77)
        self.assertEqual(report["summary"]["high"], 1)
        self.assertEqual(report["summary"]["medium"], 1)
        self.assertEqual(report["summary"]["pass"], 1)
        self.assertEqual(report["summary"]["total_findings"], 3)

    def test_empty_findings(self):
        self.assertTrue(self.generate([], 100, "EXCELLENT"))

        report = self.read_report()

        self.assertEqual(report["summary"]["total_findings"], 0)

    def test_unknown_severity(self):
        self.generate([
            ("UNKNOWN_LEVEL", "Unknown issue")
        ])

        report = self.read_report()

        self.assertEqual(report["summary"]["unknown"], 1)
        self.assertEqual(
            report["findings"][0]["severity"], "UNKNOWN"
        )

    def test_invalid_score(self):
        result = self.generate([], 150)

        self.assertFalse(result)
        self.assertFalse(self.report_path.exists())

    def test_invalid_finding(self):
        result = self.generate([
            ("HIGH",)
        ])

        self.assertFalse(result)

    def test_unicode_support(self):
        self.generate([
            ("INFO", "Xavfsizlik tekshiruvi muvaffaqiyatli")
        ])

        report = self.read_report()

        self.assertIn(
            "Xavfsizlik",
            report["findings"][0]["message"]
        )

    def test_report_version(self):
        self.generate([])

        report = self.read_report()

        self.assertEqual(report["report_version"], "1.1.0")

    def test_multiple_severities(self):
        self.generate([
            ("CRITICAL", "Issue 1"),
            ("HIGH", "Issue 2"),
            ("LOW", "Issue 3"),
            ("WARNING", "Issue 4"),
            ("INFO", "Issue 5"),
            ("PASS", "Issue 6")
        ])

        report = self.read_report()
        summary = report["summary"]

        self.assertEqual(summary["critical"], 1)
        self.assertEqual(summary["high"], 1)
        self.assertEqual(summary["low"], 1)
        self.assertEqual(summary["warning"], 1)
        self.assertEqual(summary["info"], 1)
        self.assertEqual(summary["pass"], 1)


if __name__ == "__main__":
    unittest.main()
    
