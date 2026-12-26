
# Linux Server Security Guide

A practical guide to Linux server security and hardening.

## 1. SSH Security

SSH provides remote access to Linux servers.

Recommended practices:

- Use SSH key authentication.
- Disable direct root login when appropriate.
- Use strong authentication methods.
- Keep SSH software updated.
- Restrict access to trusted users and networks.

Check SSH service:

```bash
sudo systemctl status ssh
```

## 2. Firewall Protection

A firewall controls incoming and outgoing network traffic.

Check UFW status:

```bash
sudo ufw status verbose
```

Before enabling a firewall on a remote server, ensure SSH access is allowed to avoid locking yourself out.

## 3. User Account Security

Review system users and permissions.

List logged-in users:

```bash
who
```

Review user accounts:

```bash
getent passwd
```

Follow the principle of least privilege.

## 4. System Updates

Regular updates help protect against known vulnerabilities.

On Debian and Ubuntu:

```bash
sudo apt update
sudo apt upgrade
```

Review updates before applying them to production servers.

## 5. Intrusion Prevention

Fail2ban can help protect services against repeated failed authentication attempts.

Check its status:

```bash
sudo fail2ban-client status
```

## 6. System Monitoring

Monitor important system resources:

```bash
uptime
free -h
df -h
```

Review system logs regularly:

```bash
sudo journalctl -p warning -n 50
```

## 7. Backup Strategy

Maintain regular backups of:

- Important configuration files
- Application data
- Databases
- Critical system information

Test backup restoration periodically.

## 8. Security Best Practices

- Use strong passwords and SSH keys.
- Apply security updates regularly.
- Minimize unnecessary services.
- Monitor authentication logs.
- Restrict administrative access.
- Maintain tested backups.

## Disclaimer

This guide is intended for educational and authorized defensive security purposes.

Always test configuration changes in a controlled environment.

---

**Author:** Humoyun Safarov

**Project:** Linux Server Security
