
#!/usr/bin/env python3
"""
SSH Security Auditor
Read-only SSH configuration security checker.
"""

import shutil
import subprocess
from pathlib import Path


SSH_CONFIG = Path("/etc/ssh/sshd_config")


def get_ssh_settings():
    """Get effective SSH settings using sshd -T."""

    sshd = shutil.which("sshd")

    if sshd:
        try:
            result = subprocess.run(
                [sshd, "-T"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False
            )

            if result.returncode == 0:
                settings = {}

                for line in result.stdout.splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        settings[parts[0].lower()] = parts[1].strip()

                return settings

        except (subprocess.TimeoutExpired, OSError):
            pass

    # Fallback: read the main SSH configuration file.
    settings = {}

    try:
        with SSH_CONFIG.open("r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()

                if not line or line.startswith("#"):
                    continue

                parts = line.split(None, 1)

                if len(parts) == 2:
                    key = parts[0].lower()
                    settings.setdefault(key, parts[1].strip())

    except OSError:
        return None

    return settings


def audit_ssh():
    """Audit SSH settings and return security findings."""

    settings = get_ssh_settings()

    if settings is None:
        print("[ERROR] Cannot read SSH configuration.")
        return

    findings = []

    def check(key, expected, severity, message):
        actual = settings.get(key)

        if actual is None:
            findings.append(("INFO", f"{key}: setting not found"))
        elif actual.lower() != expected.lower():
            findings.append(
                (severity, f"{message} Current value: {actual}")
            )
        else:
            findings.append(
                ("PASS", f"{key} is configured correctly.")
            )

    check(
        "permitrootlogin",
        "no",
        "HIGH",
        "Direct root SSH login should be disabled."
    )

    check(
        "passwordauthentication",
        "no",
        "MEDIUM",
        "Password authentication is enabled."
    )

    check(
        "pubkeyauthentication",
        "yes",
        "HIGH",
        "Public key authentication should be enabled."
    )

    check(
        "permitemptypasswords",
        "no",
        "CRITICAL",
        "Empty passwords are permitted."
    )

    check(
        "x11forwarding",
        "no",
        "LOW",
        "X11 forwarding is enabled."
    )

    max_tries = settings.get("maxauthtries")

    if max_tries:
        try:
            if int(max_tries) > 6:
                findings.append(
                    ("MEDIUM", f"MaxAuthTries is too high: {max_tries}")
                )
            else:
                findings.append(
                    ("PASS", f"MaxAuthTries: {max_tries}")
                )
        except ValueError:
            findings.append(("INFO", "Invalid MaxAuthTries value."))

    print("\n" + "=" * 45)
    print("       SSH SECURITY AUDIT REPORT")
    print("=" * 45)

    for severity, message in findings:
        print(f"[{severity}] {message}")

    print("=" * 45)
    print(f"Total findings: {len(findings)}")


if __name__ == "__main__":
    audit_ssh()
    
