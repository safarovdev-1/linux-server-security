
#!/usr/bin/env python3
"""
Firewall Security Auditor
Read-only Linux firewall security checker.
"""

import shutil
import subprocess


def run_command(command):
    """Execute a read-only system command."""

    executable = shutil.which(command[0])

    if not executable:
        return None

    try:
        result = subprocess.run(
            [executable, *command[1:]],
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )

        if result.returncode == 0:
            return result.stdout

    except (subprocess.TimeoutExpired, OSError):
        pass

    return None


def audit_ufw():
    """Check UFW firewall status."""

    output = run_command(["ufw", "status", "verbose"])

    if output is None:
        return None

    return output


def audit_firewalld():
    """Check firewalld status."""

    output = run_command(["firewall-cmd", "--state"])

    if output is None:
        return None

    return output.strip()


def audit_iptables():
    """Inspect IPv4 firewall rules."""

    output = run_command(["iptables", "-S"])

    if output is None:
        return None

    return output


def audit_firewall():
    """Run firewall security checks."""

    findings = []

    ufw = audit_ufw()
    firewalld = audit_firewalld()
    iptables = audit_iptables()

    if ufw:
        if "Status: active" in ufw:
            findings.append(("PASS", "UFW firewall is active."))
        elif "Status: inactive" in ufw:
            findings.append(("HIGH", "UFW firewall is inactive."))
        else:
            findings.append(("INFO", "UFW status is unclear."))

    elif firewalld:
        if firewalld.lower() == "running":
            findings.append(
                ("PASS", "Firewalld service is running.")
            )
        else:
            findings.append(
                ("HIGH", "Firewalld is not running.")
            )

    elif iptables:
        rules = [
            line.strip()
            for line in iptables.splitlines()
            if line.strip()
        ]

        if rules:
            findings.append(
                ("INFO", "iptables rules detected. Review required.")
            )
        else:
            findings.append(
                ("HIGH", "No iptables rules detected.")
            )

    else:
        findings.append(
            ("WARNING", "No supported firewall could be inspected.")
        )

    print("\n" + "=" * 45)
    print("      FIREWALL SECURITY AUDIT")
    print("=" * 45)

    for severity, message in findings:
        print(f"[{severity}] {message}")

    print("=" * 45)
    print(f"Total findings: {len(findings)}")


if __name__ == "__main__":
    audit_firewall()
  
