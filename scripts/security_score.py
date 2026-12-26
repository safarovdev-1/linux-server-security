
#!/usr/bin/env python3
"""
Security Score Engine
Calculates a security score from audit findings.
"""

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "WARNING": 5,
    "INFO": 0,
    "PASS": 0
}


def calculate_security_score(findings):
    """
    Calculate security score from findings.

    findings format:
    [
        ("HIGH", "Root login enabled"),
        ("PASS", "Firewall active")
    ]
    """

    score = 100

    for severity, message in findings:
        severity = severity.upper()

        penalty = SEVERITY_WEIGHTS.get(severity, 0)
        score -= penalty

    return max(0, min(100, score))


def get_security_rating(score):

    if score >= 90:
        return "EXCELLENT"

    elif score >= 75:
        return "GOOD"

    elif score >= 50:
        return "MODERATE"

    elif score >= 25:
        return "POOR"

    return "CRITICAL"


def display_security_score(findings):

    score = calculate_security_score(findings)
    rating = get_security_rating(score)

    print("\n" + "=" * 45)
    print("       SERVER SECURITY SCORE")
    print("=" * 45)

    print(f"Security Score: {score}/100")
    print(f"Security Rating: {rating}")

    print("=" * 45)

    return score


if __name__ == "__main__":

    sample_findings = [
        ("HIGH", "Root SSH login enabled"),
        ("MEDIUM", "Password authentication enabled"),
        ("PASS", "Public key authentication enabled")
    ]

    display_security_score(sample_findings)
  
