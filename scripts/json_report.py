
#!/usr/bin/env python3
"""
Linux Server Security Auditor
JSON Security Report Generator

Version: 1.1.0
"""

import json
from datetime import datetime, timezone
from pathlib import Path


REPORT_VERSION = "1.1.0"

VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "WARNING",
    "INFO",
    "PASS"
}


def generate_json_report(
    findings,
    score,
    rating,
    output_path="security_report.json"
):
    """
    Generate and save a structured JSON security report.

    Args:
        findings: List of (severity, message) tuples.
        score: Security score from 0 to 100.
        rating: Security rating.
        output_path: Destination JSON file.

    Returns:
        True if successful, otherwise False.
    """

    try:
        score = int(score)

        if not 0 <= score <= 100:
            raise ValueError("Score must be between 0 and 100.")

        if not isinstance(findings, (list, tuple)):
            raise TypeError("Findings must be a list or tuple.")

        summary = {
            "total_findings": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "warning": 0,
            "info": 0,
            "pass": 0,
            "unknown": 0
        }

        formatted_findings = []

        for finding in findings:

            if not isinstance(finding, (list, tuple)):
                raise ValueError("Invalid finding format.")

            if len(finding) != 2:
                raise ValueError("Each finding needs severity and message.")

            severity, message = finding

            severity = str(severity).strip().upper()
            message = str(message).strip()

            if not message:
                message = "No description provided."

            if severity not in VALID_SEVERITIES:
                summary["unknown"] += 1
                severity = "UNKNOWN"
            else:
                summary[severity.lower()] += 1

            formatted_findings.append({
                "severity": severity,
                "message": message
            })

        summary["total_findings"] = len(formatted_findings)

        report = {
            "report_version": REPORT_VERSION,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "project": "Linux Server Security Auditor",
            "security": {
                "score": score,
                "rating": str(rating).upper()
            },
            "summary": summary,
            "findings": formatted_findings
        }

        path = Path(output_path)

        path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with path.open("w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False
            )

        print(f"[SUCCESS] Report saved: {path}")

        return True

    except (OSError, TypeError, ValueError) as error:

        print(f"[ERROR] Report generation failed: {error}")

        return False


if __name__ == "__main__":

    sample_findings = [
        ("HIGH", "Root SSH login is enabled."),
        ("MEDIUM", "Password authentication is enabled."),
        ("PASS", "Public key authentication is enabled."),
        ("INFO", "Firewall configuration inspected.")
    ]

    generate_json_report(
        findings=sample_findings,
        score=77,
        rating="GOOD"
    )
    
