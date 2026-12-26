
#!/usr/bin/env python3
"""
Combined Linux Server Security Audit Report.

Collects system, SSH and firewall findings and exports JSON.
This module does not modify system security configuration.
"""

import json
import platform
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from scripts.firewall_audit import audit_firewall
from scripts.findings import SecurityFinding, VALID_SEVERITIES
from scripts.ssh_audit import audit_ssh
from scripts.system_audit import audit_system


SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
    "WARNING": 1,
    "INFO": 0,
    "PASS": 0,
}


def collect_findings() -> list[SecurityFinding]:
    """Run all auditors and combine their findings."""

    findings = []
    findings.extend(audit_system())
    findings.extend(audit_ssh())
    findings.extend(audit_firewall())

    return findings


def calculate_risk_score(
    findings: Iterable[SecurityFinding],
) -> int:
    """Calculate a capped risk score from 0 to 100."""

    score = sum(
        SEVERITY_WEIGHTS[finding.severity]
        for finding in findings
    )

    return min(score, 100)


def get_risk_level(score: int) -> str:
    """Convert a risk score into a readable risk level."""

    if not isinstance(score, int) or isinstance(score, bool):
        raise TypeError("Risk score must be an integer.")

    if not 0 <= score <= 100:
        raise ValueError(
            "Risk score must be between 0 and 100."
        )

    if score >= 70:
        return "CRITICAL"
    if score >= 40:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    if score >= 1:
        return "LOW"

    return "MINIMAL"


def build_report(
    findings: Iterable[SecurityFinding],
    generated_at: str | None = None,
    hostname: str | None = None,
) -> dict:
    """Build a JSON-serializable security report."""

    items = list(findings)

    if not all(
        isinstance(item, SecurityFinding)
        for item in items
    ):
        raise TypeError(
            "All findings must be SecurityFinding objects."
        )

    counts = Counter(
        item.severity for item in items
    )

    severity_counts = {
        severity: counts.get(severity, 0)
        for severity in sorted(VALID_SEVERITIES)
    }

    risk_score = calculate_risk_score(items)

    return {
        "schema_version": "1.0",
        "generated_at": generated_at or datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds"),
        "hostname": hostname or platform.node(),
        "summary": {
            "total_findings": len(items),
            "severity_counts": severity_counts,
            "risk_score": risk_score,
            "risk_level": get_risk_level(risk_score),
        },
        "findings": [
            item.to_dict() for item in items
        ],
    }


def save_json_report(
    report: dict,
    output_path: str | Path = "security-audit-report.json",
) -> Path:
    """Save the report as UTF-8 JSON."""

    path = Path(output_path)
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        ) + "\n",
        encoding="utf-8",
    )

    return path


def main() -> None:
    """Run all auditors and save the combined report."""

    print(
        "\nStarting combined Linux server security audit..."
    )

    findings = collect_findings()
    report = build_report(findings)

    output_path = save_json_report(report)
    summary = report["summary"]

    print("\n" + "=" * 55)
    print("       COMBINED SECURITY AUDIT SUMMARY")
    print("=" * 55)

    print(
        f"Total findings: "
        f"{summary['total_findings']}"
    )
    print(
        f"Risk score: "
        f"{summary['risk_score']}/100"
    )
    print(
        f"Risk level: "
        f"{summary['risk_level']}"
    )
    print(
        f"JSON report: {output_path.resolve()}"
    )

    print("=" * 55)


if __name__ == "__main__":
    main()
    
