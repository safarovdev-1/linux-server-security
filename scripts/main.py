
#!/usr/bin/env python3
"""
Linux Server Security Auditor
Main Controller

Version: 1.0.0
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


BASE_DIR = Path(__file__).resolve().parent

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
        return []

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
            print("[INFO] Auditor diagnostic output:")
            print(result.stderr)

        findings = []

        for line in result.stdout.splitlines():
            match = SEVERITY_PATTERN.match(line.strip())

            if match:
                severity = match.group(1).upper()
                message = match.group(2).strip()

                findings.append((severity, message))

        if result.returncode != 0:
            findings.append((
                "WARNING",
                f"{name} auditor exited with code "
                f"{result.returncode}."
            ))

        if not findings:
            findings.append((
                "INFO",
                f"{name} auditor produced no parseable findings. "
                "Manual review required."
            ))

        return findings

    except subprocess.TimeoutExpired:
        print(f"[WARNING] {name} auditor timed out.")

        return [(
            "WARNING",
            f"{name} auditor timed out."
        )]

    except OSError as error:
        print(f"[ERROR] Could not run {name}: {error}")

        return [(
            "WARNING",
            f"{name} execution failed: {error}"
        )]


def main():
    """Run all security audits and generate reports."""

    print("\n" + "=" * 50)
    print("       LINUX SERVER SECURITY AUDITOR")
    print("                 VERSION 1.0.0")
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

    report_created = generate_json_report(
        findings=all_findings,
        score=score,
        rating=rating,
        output_path="reports/security_report.json"
    )

    if report_created:
        print("\n[SUCCESS] Security audit completed.")
        print("[SUCCESS] JSON report generated.")
    else:
        print("\n[ERROR] Could not generate JSON report.")

    print("=" * 50)

    return 0 if report_created else 1


if __name__ == "__main__":
    sys.exit(main())
    
