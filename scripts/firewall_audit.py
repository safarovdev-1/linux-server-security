
#!/usr/bin/env python3
"""
Firewall Security Auditor
Read-only Linux firewall security checker.

Python: 3.12
"""

import shutil
import subprocess

from scripts.findings import SecurityFinding


COMMAND_TIMEOUT = 10


def run_command(command: list[str]) -> str | None:
    """Execute a read-only system command safely."""

    executable = shutil.which(command[0])

    if not executable:
        return None

    try:
        result = subprocess.run(
            [executable, *command[1:]],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            check=False,
        )

        if result.returncode != 0:
            return None

        return result.stdout.strip()

    except (subprocess.TimeoutExpired, OSError):
        return None


def audit_ufw() -> str | None:
    """Check UFW firewall status."""

    return run_command(["ufw", "status", "verbose"])


def audit_firewalld() -> str | None:
    """Check firewalld status."""

    return run_command(["firewall-cmd", "--state"])


def audit_iptables() -> str | None:
    """Inspect IPv4 firewall rules."""

    return run_command(["iptables", "-S"])


def audit_firewall() -> list[SecurityFinding]:
    """Run firewall security checks."""

    findings: list[SecurityFinding] = []

    def add_finding(
        severity: str,
        title: str,
        message: str,
        recommendation: str,
    ) -> None:
        findings.append(
            SecurityFinding(
                severity=severity,
                category="FIREWALL",
                title=title,
                message=message,
                recommendation=recommendation,
            )
        )

    ufw = audit_ufw()
    firewalld = audit_firewalld()
    iptables = audit_iptables()

    if ufw is not None:
        normalized = ufw.lower()

        if "status: active" in normalized:
            add_finding(
                "PASS",
                "UFW firewall active",
                "UFW firewall is active.",
                "Review firewall rules regularly.",
            )

        elif "status: inactive" in normalized:
            add_finding(
                "HIGH",
                "UFW firewall inactive",
                "UFW firewall is inactive.",
                "Review firewall policy and enable it "
                "after verifying remote access rules.",
            )

        else:
            add_finding(
                "WARNING",
                "UFW status unclear",
                ufw,
                "Inspect UFW configuration manually.",
            )

    elif firewalld is not None:
        if firewalld.lower() == "running":
            add_finding(
                "PASS",
                "Firewalld active",
                "Firewalld service is running.",
                "Review firewall zones and rules regularly.",
            )

        else:
            add_finding(
                "HIGH",
                "Firewalld inactive",
                f"Firewalld state: {firewalld}",
                "Review firewall configuration.",
            )

    elif iptables is not None:
        rules = [
            line.strip()
            for line in iptables.splitlines()
            if line.strip()
        ]

        if rules:
            add_finding(
                "INFO",
                "iptables rules detected",
                f"Detected {len(rules)} iptables rule lines.",
                "Review INPUT, OUTPUT and FORWARD policies.",
            )

        else:
            add_finding(
                "WARNING",
                "No iptables rules detected",
                "iptables returned no rules.",
                "Inspect firewall policy and default chains.",
            )

    else:
        add_finding(
            "WARNING",
            "Firewall status unavailable",
            "No supported firewall could be inspected.",
            "Install or configure a firewall manager "
            "and verify its status.",
        )

    print("\n" + "=" * 50)
    print("       FIREWALL SECURITY AUDIT")
    print("=" * 50)

    for finding in findings:
        print(
            f"[{finding.severity}] "
            f"{finding.title}: {finding.message}"
        )

    print("=" * 50)
    print(f"Total findings: {len(findings)}")

    return findings


if __name__ == "__main__":
    audit_firewall()
    
