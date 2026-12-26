
#!/usr/bin/env python3
"""
Linux Server Security Auditor
Structured, read-only system security audit.

Python: 3.12
"""

import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

try:
    from scripts.findings import SecurityFinding
except ModuleNotFoundError:
    from findings import SecurityFinding


COMMAND_TIMEOUT = 5
SSH_CONFIG = Path("/etc/ssh/sshd_config")

SECURITY_TOOLS = (
    "ssh",
    "ufw",
    "iptables",
    "nft",
    "fail2ban-client",
)


def check_command(command: str) -> bool:
    """Check whether a command is available in PATH."""

    return shutil.which(command) is not None


def run_command(command: list[str]) -> str:
    """
    Execute a command safely without invoking a shell.

    Returns command output or a diagnostic message.
    """

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            check=False,
        )

        output = result.stdout.strip() or result.stderr.strip()

        if result.returncode != 0 and not output:
            return (
                f"Command exited with code "
                f"{result.returncode}"
            )

        return output or "No output available"

    except subprocess.TimeoutExpired:
        return "Command timed out"

    except OSError:
        return "Unable to execute command"


def audit_system() -> list[SecurityFinding]:
    """
    Perform a read-only Linux system security audit.

    Returns:
        A list of structured SecurityFinding objects.
    """

    findings: list[SecurityFinding] = []

    def add_finding(
        severity: str,
        title: str,
        message: str,
        recommendation: str,
    ) -> None:
        """Create and store a structured finding."""

        findings.append(
            SecurityFinding(
                severity=severity,
                category="SYSTEM",
                title=title,
                message=message,
                recommendation=recommendation,
            )
        )

    print("=" * 55)
    print("       LINUX SERVER SECURITY AUDITOR")
    print("=" * 55)

    audit_date = datetime.now(
        timezone.utc
    ).isoformat(timespec="seconds")

    print(f"Audit date: {audit_date}")
    print(f"Hostname: {platform.node()}")
    print(f"OS: {platform.system()}")
    print(f"Release: {platform.release()}")
    print(f"Architecture: {platform.machine()}")

    # Operating system information

    add_finding(
        "INFO",
        "Operating system information",
        (
            f"OS: {platform.system()}, "
            f"Release: {platform.release()}, "
            f"Architecture: {platform.machine()}"
        ),
        "Keep the operating system and kernel updated.",
    )

    # System privileges

    print("\n[ SYSTEM PRIVILEGES ]")

    if hasattr(os, "geteuid"):
        if os.geteuid() == 0:
            add_finding(
                "INFO",
                "Audit running with root privileges",
                "The security audit is running as root.",
                (
                    "Use a regular account where possible. "
                    "Request elevated privileges only when "
                    "a specific check requires them."
                ),
            )
        else:
            add_finding(
                "PASS",
                "Regular user execution",
                "The audit is running without root privileges.",
                "No action required.",
            )

    # Security tools

    print("\n[ SECURITY TOOLS ]")

    for tool in SECURITY_TOOLS:
        available = check_command(tool)

        if available:
            add_finding(
                "INFO",
                f"{tool} available",
                f"The {tool} command is installed.",
                "Verify that the tool is configured correctly.",
            )
            print(f"{tool}: AVAILABLE")
        else:
            add_finding(
                "INFO",
                f"{tool} unavailable",
                f"The {tool} command was not found.",
                (
                    "Install and configure this tool "
                    "if it is required by your security policy."
                ),
            )
            print(f"{tool}: NOT FOUND")

    # SSH configuration existence

    print("\n[ SSH CONFIGURATION ]")

    try:
        if SSH_CONFIG.is_file():
            add_finding(
                "INFO",
                "SSH configuration file found",
                f"Configuration file exists: {SSH_CONFIG}",
                "Run the dedicated SSH security audit.",
            )
            print("[INFO] SSH configuration file exists.")
        else:
            add_finding(
                "INFO",
                "SSH configuration file unavailable",
                "The standard SSH server configuration was not found.",
                "Verify whether an SSH server is installed.",
            )
            print("[INFO] SSH server config not found.")

    except OSError:
        add_finding(
            "WARNING",
            "SSH configuration check failed",
            "Unable to inspect the SSH configuration path.",
            "Check filesystem access and permissions.",
        )

    # Firewall status

    print("\n[ FIREWALL STATUS ]")

    if check_command("ufw"):
        output = run_command(["ufw", "status"])

        print(output)

        normalized = output.lower()

        if normalized.startswith("status: active"):
            add_finding(
                "PASS",
                "UFW firewall active",
                "UFW reports that the firewall is active.",
                "Review firewall rules regularly.",
            )

        elif normalized.startswith("status: inactive"):
            add_finding(
                "HIGH",
                "UFW firewall inactive",
                "UFW reports that the firewall is inactive.",
                (
                    "Review firewall policy and enable "
                    "a suitable firewall after verifying "
                    "remote access rules."
                ),
            )

        else:
            add_finding(
                "WARNING",
                "UFW status could not be determined",
                output,
                "Inspect UFW status manually.",
            )

    else:
        add_finding(
            "INFO",
            "UFW unavailable",
            "UFW is not installed or is not available in PATH.",
            "Check whether another firewall manager is configured.",
        )
        print("[INFO] UFW is not installed.")

    # Final output

    print("\n[ STRUCTURED AUDIT FINDINGS ]")

    for finding in findings:
        print(
            f"[{finding.severity}] "
            f"{finding.title}: {finding.message}"
        )

    print("\n" + "=" * 55)
    print("             AUDIT COMPLETED")
    print(f"Total findings: {len(findings)}")
    print("=" * 55)

    return findings


if __name__ == "__main__":
    audit_system()
    
