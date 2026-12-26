
"""Unit tests for the combined security report module."""

import json
import tempfile
import unittest
from pathlib import Path

from scripts.findings import SecurityFinding
from scripts.report import (
    build_report,
    calculate_risk_score,
    get_risk_level,
    save_json_report,
)


def finding(severity: str) -> SecurityFinding:
    return SecurityFinding(
        severity=severity,
        category="TEST",
        title=f"{severity} test",
        message="Test finding.",
        recommendation="No action required for this test.",
    )


class TestRiskScoring(unittest.TestCase):

    def test_score_uses_severity_weights(self):
        findings = [
            finding("CRITICAL"),
            finding("HIGH"),
            finding("MEDIUM"),
            finding("LOW"),
            finding("WARNING"),
            finding("INFO"),
            finding("PASS"),
        ]
        self.assertEqual(calculate_risk_score(findings), 24)

    def test_score_is_capped_at_100(self):
        findings = [finding("CRITICAL") for _ in range(11)]
        self.assertEqual(calculate_risk_score(findings), 100)

    def test_zero_risk_score(self):
        self.assertEqual(
            calculate_risk_score(
                [finding("INFO"), finding("PASS")]
            ),
            0,
        )

    def test_risk_levels(self):
        expected = {
            0: "MINIMAL",
            1: "LOW",
            19: "LOW",
            20: "MEDIUM",
            39: "MEDIUM",
            40: "HIGH",
            69: "HIGH",
            70: "CRITICAL",
            100: "CRITICAL",
        }

        for score, level in expected.items():
            with self.subTest(score=score):
                self.assertEqual(get_risk_level(score), level)

    def test_rejects_out_of_range_score(self):
        with self.assertRaises(ValueError):
            get_risk_level(101)

    def test_rejects_boolean_score(self):
        with self.assertRaises(TypeError):
            get_risk_level(True)


class TestBuildReport(unittest.TestCase):

    def test_builds_summary_and_findings(self):
        findings = [
            finding("HIGH"),
            finding("PASS"),
            finding("WARNING"),
        ]

        report = build_report(
            findings,
            generated_at="2026-12-26T10:00:00+00:00",
            hostname="test-server",
        )

        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(
            report["generated_at"],
            "2026-12-26T10:00:00+00:00",
        )
        self.assertEqual(report["hostname"], "test-server")
        self.assertEqual(report["summary"]["total_findings"], 3)
        self.assertEqual(
            report["summary"]["severity_counts"]["HIGH"], 1
        )
        self.assertEqual(
            report["summary"]["severity_counts"]["PASS"], 1
        )
        self.assertEqual(
            report["summary"]["severity_counts"]["WARNING"], 1
        )
        self.assertEqual(report["summary"]["risk_score"], 8)
        self.assertEqual(report["summary"]["risk_level"], "LOW")
        self.assertEqual(len(report["findings"]), 3)

    def test_empty_report(self):
        report = build_report([], hostname="empty-server")

        self.assertEqual(report["summary"]["total_findings"], 0)
        self.assertEqual(report["summary"]["risk_score"], 0)
        self.assertEqual(
            report["summary"]["risk_level"], "MINIMAL"
        )

    def test_rejects_non_finding_items(self):
        with self.assertRaises(TypeError):
            build_report(["not a finding"])


class TestSaveJsonReport(unittest.TestCase):

    def test_writes_valid_json(self):
        report = build_report(
            [finding("MEDIUM")],
            hostname="json-server",
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            output = (
                Path(temporary_directory)
                / "nested"
                / "report.json"
            )

            returned_path = save_json_report(report, output)

            self.assertEqual(returned_path, output)
            self.assertTrue(output.is_file())

            loaded = json.loads(
                output.read_text(encoding="utf-8")
            )

            self.assertEqual(loaded, report)
            self.assertEqual(loaded["hostname"], "json-server")


if __name__ == "__main__":
    unittest.main()
    
