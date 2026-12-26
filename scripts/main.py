
#!/usr/bin/env python3
"""
Linux Server Security Auditor
Main Controller

Version: 2.0.0
"""

import sys
from pathlib import Path

from scripts.report import (
    collect_findings,
    build_report,
    save_json_report,
)

from scripts.html_report import generate_html_report


BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR.parent / "reports"


def main() -> int:
    """Run the complete Linux security audit."""

    print("\n" + "=" * 60)
    print("          LINUX SERVER SECURITY AUDITOR")
    print("                    VERSION 2.0.0")
    print("=" * 60)

    try:
        print("\n[INFO] Starting security audit...")

        findings = collect_findings()

        report = build_report(findings)

        summary = report["summary"]

        print("\n" + "=" * 60)
        print("                SECURITY SUMMARY")
        print("=" * 60)

        print(f"Hostname: {report['hostname']}")
        print(f"Total findings: {summary['total_findings']}")
        print(f"Risk score: {summary['risk_score']}/100")
        print(f"Risk level: {summary['risk_level']}")

        print("\nSeverity breakdown:")

        for severity, count in summary["severity_counts"].items():
            print(f"  {severity}: {count}")

        REPORT_DIR.mkdir(parents=True, exist_ok=True)

        json_path = save_json_report(
            report,
            REPORT_DIR / "security_report.json",
        )

        print(f"\n[SUCCESS] JSON report: {json_path}")

        html_findings = [
            (
                item.severity,
                f"{item.category}: {item.title} - "
                f"{item.message} Recommendation: "
                f"{item.recommendation}"
            )
            for item in findings
        ]

        html_success = generate_html_report(
            findings=html_findings,
            score=100 - summary["risk_score"],
            rating=summary["risk_level"],
            output_path=str(
                REPORT_DIR / "security_dashboard.html"
            ),
        )

        if not html_success:
            print("[ERROR] HTML report generation failed.")
            return 1

        print("[SUCCESS] HTML dashboard generated.")

        print("\n" + "=" * 60)
        print("[SUCCESS] SECURITY AUDIT COMPLETED")
        print("=" * 60)

        return 0

    except KeyboardInterrupt:
        print("\n[WARNING] Audit interrupted by user.")
        return 130

    except Exception as error:
        print(f"\n[ERROR] Security audit failed: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
    
