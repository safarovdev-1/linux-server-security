
#!/usr/bin/env python3
"""
Linux Server Security Auditor
Main Controller

Version: 1.1.0
"""

import re
import subprocess
import sys
from pathlib import Path

from scripts.security_score import (
    calculate_security_score,
    get_security_rating,
    display_security_score
)

from scripts.json_report import generate_json_report
from scripts.html_report import generate_html_report


BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR.parent / "reports"

AUDITORS = [
    ("SYSTEM", "system_audit.py"),
    ("SSH", "ssh_audit.py"),
    ("FIREWALL", "firewall_audit.py")
]

SEVERITY_PATTERN = re.compile(
    r"^\[(CRITICAL|HIGH|MEDIUM|LOW|WARNING|INFO|PASS)\]\s*(.*)$",
    re.IGNORECASE
)


def run_auditor(name, filename):
    """Execute an individual security auditor."""

    script = BASE_DIR / filename

    print(f"\n{'=' * 50}")
    print(f"RUNNING {name} SECURITY AUDIT")
    print("=" * 50)

    if not script.is_file():
        print(f"[WARNING] Auditor not found: {filename}")
        return [("WARNING", f"{name} auditor is missing.")]

    try:
        result = subprocess.run(
            [sys.executable, str(script)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False
        )

        if result.stdout:
            print(result.stdout)

        if result.stderr:
            print("[DIAGNOSTIC]")
            print(result.stderr)

        findings = []

        for line in result.stdout.splitlines():
            match = SEVERITY_PATTERN.match(line.strip())

            if match:
                findings.append((
                    match.group(1).upper(),
                    match.group(2).strip()
                ))

        if result.returncode != 0:
            findings.append((
                "WARNING",
                f"{name} auditor exited with code {result.returncode}."
            ))

        if not findings:
            findings.append((
                "INFO",
                f"{name} auditor produced no parseable findings."
            ))

        return findings

    except subprocess.TimeoutExpired:
        return [("WARNING", f"{name} auditor timed out.")]

    except OSError as error:
        return [("WARNING", f"{name} execution failed: {error}")]


def main():
    """Run all auditors and generate reports."""

    print("\n" + "=" * 50)
    print("       LINUX SERVER SECURITY AUDITOR")
    print("                 VERSION 1.1.0")
    print("=" * 50)

    all_findings = []

    for name, filename in AUDITORS:
        findings = run_auditor(name, filename)
        all_findings.extend(findings)

    print("\n" + "=" * 50)
    print("           FINAL SECURITY REPORT")
    print("=" * 50)

    score = calculate_security_score(all_findings)
    rating = get_security_rating(score)

    display_security_score(all_findings)

    print(f"\nTotal findings: {len(all_findings)}")
    print(f"Security rating: {rating}")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    json_success = generate_json_report(
        findings=all_findings,
        score=score,
        rating=rating,
        output_path=str(REPORT_DIR / "security_report.json")
    )

    html_success = generate_html_report(
        findings=all_findings,
        score=score,
        rating=rating,
        output_path=str(REPORT_DIR / "security_dashboard.html")
    )

    print("\n" + "=" * 50)
    print("             REPORT STATUS")
    print("=" * 50)

    print(f"[{'SUCCESS' if json_success else 'ERROR'}] JSON Report")
    print(f"[{'SUCCESS' if html_success else 'ERROR'}] HTML Dashboard")

    if json_success and html_success:
        print("\n[SUCCESS] Security audit completed.")
        print("[SUCCESS] All reports generated.")
    else:
        print("\n[WARNING] Some reports could not be generated.")

    print("=" * 50)

    return 0 if json_success and html_success else 1


if __name__ == "__main__":
    sys.exit(main())
    
