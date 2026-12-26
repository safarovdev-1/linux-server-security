
# Installation Guide

This guide explains how to run the Linux Server Security Auditor.

## 1. Requirements

- Debian or Ubuntu Linux
- Python 3.8 or newer
- Terminal access

No external Python packages are required.

## 2. Clone the Repository

```bash
git clone https://github.com/safarovdev-1/linux-server-security.git
```

Enter the project directory:

```bash
cd linux-server-security
```

## 3. Run the Security Auditor

Execute:

```bash
python3 scripts/system_audit.py
```

For additional system information, run with appropriate permissions only when necessary.

## 4. What Does It Check?

The current version checks:

- Operating system information
- System architecture
- Current user privileges
- Security tool availability
- SSH server configuration
- UFW firewall status

## 5. Permissions

Some system information may require elevated permissions.

The auditor is designed to be read-only and does not intentionally modify system configurations.

## 6. Troubleshooting

### Python Not Found

Install Python:

```bash
sudo apt update
sudo apt install python3 -y
```

### Permission Denied

Check file permissions and your access to system configuration files.

## 7. Security Notice

This tool is intended for authorized system auditing.

Always obtain permission before auditing systems you do not own.

---

**Project:** Linux Server Security Auditor

**Author:** Humoyun Safarov

**GitHub:** https://github.com/safarovdev-1
