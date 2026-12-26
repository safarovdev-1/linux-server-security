
#!/usr/bin/env python3
"""
Linux Server Security Auditor
A read-only security audit tool.
"""

import os
import platform
import shutil
import subprocess
from datetime import datetime


def check_command(command):
    return shutil.which(command) is not None


def run_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False
        )
        return result.stdout.strip() or result.stderr.strip()
    except (subprocess.TimeoutExpired, OSError):
        return "Unable to retrieve information"


def audit_system():
    print("=" * 55)
    print("       LINUX SERVER SECURITY AUDITOR")
    print("=" * 55)

    print(f"Audit date: {datetime.now().isoformat(timespec='seconds')}")
    print(f"Hostname: {platform.node()}")
    print(f"OS: {platform.system()}")
    print(f"Release: {platform.release()}")
    print(f"Architecture: {platform.machine()}")

    print("\n[ SYSTEM PRIVILEGES ]")

    if hasattr(os, "geteuid"):
        if os.geteuid() == 0:
            print("[WARNING] Running as root.")
        else:
            print("[OK] Running as a regular user.")

    print("\n[ SECURITY TOOLS ]")

    tools = ["ssh", "ufw", "iptables", "fail2ban-client"]

    for tool in tools:
        status = "AVAILABLE" if check_command(tool) else "NOT FOUND"
        print(f"{tool}: {status}")

    print("\n[ SSH CONFIGURATION ]")

    ssh_config = "/etc/ssh/sshd_config"

    if os.path.isfile(ssh_config):
        print("[OK] SSH configuration file exists.")

        try:
            with open(ssh_config, "r", encoding="utf-8") as file:
                lines = file.readlines()

            settings = [
                "PermitRootLogin",
                "PasswordAuthentication",
                "PubkeyAuthentication"
            ]

            for setting in settings:
                found = False

                for line in lines:
                    line = line.strip()

                    if line.startswith("#"):
                        continue

                    parts = line.split()

                    if len(parts) >= 2 and parts[0].lower() == setting.lower():
                        print(f"{setting}: {parts[1]}")
                        found = True
                        break

                if not found:
                    print(f"{setting}: Not explicitly configured")

        except PermissionError:
            print("[WARNING] Permission denied reading SSH config.")
    else:
        print("[INFO] SSH server config not found.")

    print("\n[ FIREWALL STATUS ]")

    if check_command("ufw"):
        print(run_command(["ufw", "status"]))
    else:
        print("[INFO] UFW is not installed.")

    print("\n" + "=" * 55)
    print("             AUDIT COMPLETED")
    print("=" * 55)


if __name__ == "__main__":
    audit_system()
    
