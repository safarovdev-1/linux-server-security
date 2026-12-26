
#!/usr/bin/env python3
"""
SSH Security Auditor
Read-only SSH configuration security checker.

Python: 3.12
"""

import shutil
import subprocess
from pathlib import Path
from typing import Any

try:
    from scripts.findings import SecurityFinding
except ModuleNotFoundError:
    from findings import SecurityFinding


SSH_CONFIG = Path("/etc/ssh/sshd_config")
COMMAND_TIMEOUT = 5


def get_ssh_settings() -> dict[str, str] | None:
    """Get effective SSH settings using sshd -T."""

    sshd = shutil.which("sshd")

    if sshd:
        try:
            result = subprocess.run(
                [sshd, "-T"],
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT,
                check=False,
            )

            if result.returncode == 0:
                settings = {}

                for line in result.stdout.splitlines():
                    parts = line.split(None, 1)

                    if len(parts) == 2:
                        settings[parts[0].lower()] = (
                            parts[1].strip()
                        )

                return settings

        except (subprocess.TimeoutExpired, OSError):
            pass

    settings: dict[str, str] = {}

    try:
        with SSH_CONFIG.open(
            "r",
            encoding="utf-8"
        ) as file:
            for line in file:
                line = line.strip()

                if not line or line.startswith("#"):
                    continue

                parts = line.split(None, 1)

                if len(parts) == 2:
                    key = parts[0].lower()
                    settings.setdefault(
                        key,
                        parts[1].strip()
                    )

    except OSError:
        return None

    return settings


def audit_ssh() -> list[SecurityFinding]:
    """Audit SSH configuration and return structured findings."""

    settings = get_ssh_settings()
    findings: list[SecurityFinding] = []

    if settings is None:
        finding = SecurityFinding(
            severity="WARNING",
            category="SSH",
            title="SSH configuration unavailable",
            message="Cannot read SSH configuration.",
            recommendation=(
                "Check SSH configuration file permissions "
                "and sshd availability."
            ),
        )

        findings.append(finding)

        print("[ERROR] Cannot read SSH configuration.")
        print(f"[{finding.severity}] {finding.message}")

        return findings

    def add_finding(
        severity: str,
        title: str,
        message: str,
        recommendation: str,
    ) -> None:
        """Create and store a validated security finding."""

        findings.append(
            SecurityFinding(
                severity=severity,
                category="SSH",
                title=title,
                message=message,
                recommendation=recommendation,
            )
        )

    def check_setting(
        key: str,
        expected: str,
        severity: str,
        title: str,
        message: str,
        recommendation: str,
    ) -> None:
        """Check one SSH configuration parameter."""

        actual = settings.get(key)

        if actual is None:
            add_finding(
                "INFO",
                f"{key} not found",
                f"{key} is not available in effective settings.",
                "Verify the SSH configuration and effective defaults.",
            )
            return

        if actual.strip().lower() != expected.lower():
            add_finding(
                severity,
                title,
                f"{message} Current value: {actual}",
                recommendation,
            )
            return

        add_finding(
            "PASS",
            f"{key} configured correctly",
            f"{key} is set to {expected}.",
            "No action required.",
        )

    check_setting(
        "permitrootlogin",
        "no",
        "HIGH",
        "Root SSH login enabled",
        "Direct root SSH login should be disabled.",
        "Set PermitRootLogin to no.",
    )

    check_setting(
        "passwordauthentication",
        "no",
        "MEDIUM",
        "SSH password authentication enabled",
        "Password authentication is enabled.",
        "Disable PasswordAuthentication after verifying "
        "working public-key access.",
    )

    check_setting(
        "pubkeyauthentication",
        "yes",
        "HIGH",
        "Public key authentication disabled",
        "Public key authentication should be enabled.",
        "Enable PubkeyAuthentication and verify key-based access.",
    )

    check_setting(
        "permitemptypasswords",
        "no",
        "CRITICAL",
        "Empty SSH passwords permitted",
        "SSH configuration permits empty passwords.",
        "Set PermitEmptyPasswords to no.",
    )

    check_setting(
        "x11forwarding",
        "no",
        "LOW",
        "SSH X11 forwarding enabled",
        "X11 forwarding is enabled.",
        "Disable X11Forwarding unless explicitly required.",
    )

    max_tries = settings.get("maxauthtries")

    if max_tries is None:
        add_finding(
            "INFO",
            "MaxAuthTries not found",
            "MaxAuthTries is missing from effective settings.",
            "Verify the effective SSH configuration.",
        )

    else:
        try:
            value = int(max_tries)

            if value < 1:
                raise ValueError

            if value > 6:
                add_finding(
                    "MEDIUM",
                    "SSH authentication attempts too high",
                    f"MaxAuthTries is too high: {value}",
                    "Set MaxAuthTries to 6 or lower.",
                )
            else:
                add_finding(
                    "PASS",
                    "SSH authentication attempts limited",
                    f"MaxAuthTries is set to {value}.",
                    "No action required.",
                )

        except ValueError:
            add_finding(
                "INFO",
                "Invalid MaxAuthTries value",
                f"MaxAuthTries has an invalid value: {max_tries}",
                "Verify MaxAuthTries in the SSH configuration.",
            )

    print("\n" + "=" * 45)
    print("       SSH SECURITY AUDIT REPORT")
    print("=" * 45)

    for finding in findings:
        print(
            f"[{finding.severity}] "
            f"{finding.title}: {finding.message}"
        )

    print("=" * 45)
    print(f"Total findings: {len(findings)}")

    return findings


if __name__ == "__main__":
    audit_ssh()
    
