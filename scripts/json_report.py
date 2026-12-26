
#!/usr/bin/env python3
"""
JSON Security Report Generator
"""

import json
from datetime import datetime, timezone
from pathlib import Path


def generate_json_report(
    findings,
    score,
    rating,
    output_path="security_report.json"
):
    """Generate and save a structured security report."""

    report = {
        "report_version": "1.0",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "project": "Linux Server Security Auditor",
        "security": {
            "score": max(0, min(100, score)),
            "rating": rating
        },
        "summary": {
            "total_findings": len(findings),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "warning": 0,
            "info": 0,
            "pass": 0
        },
        "findings": []
    }

    for severity, message in findings:
        severity = severity.upper()

        if severity in report["summary"]:
            report["summary"][severity.lower()] += 1

        report["findings"].append({
            "severity": severity,
            "message": str(message)
        })

    path = Path(output_path)

    try:
        path.parent.mkdir(parents=True, exist_ok=True)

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
        ("PASS", "Public key authentication is enabled.")
    ]

    generate_json_report(
        findings=sample_findings,
        score=77,
        rating="GOOD"
    )
    
