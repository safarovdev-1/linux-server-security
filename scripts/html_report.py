
#!/usr/bin/env python3
"""
Linux Server Security Auditor
HTML Security Dashboard

Version: 1.0.0
"""

import html
from datetime import datetime, timezone
from pathlib import Path


def generate_html_report(
    findings,
    score,
    rating,
    output_path="reports/security_dashboard.html"
):
    """Generate a responsive HTML security dashboard."""

    try:
        score = int(score)

        if not 0 <= score <= 100:
            raise ValueError("Score must be between 0 and 100.")

        if not isinstance(findings, (list, tuple)):
            raise TypeError("Findings must be a list or tuple.")

        valid_severities = {
            "CRITICAL", "HIGH", "MEDIUM",
            "LOW", "WARNING", "INFO", "PASS"
        }

        counts = {severity: 0 for severity in valid_severities}
        rows = []

        for finding in findings:
            if not isinstance(finding, (list, tuple)) or len(finding) != 2:
                raise ValueError("Invalid finding format.")

            severity, message = finding
            severity = str(severity).strip().upper()
            message = str(message).strip()

            if severity not in valid_severities:
                severity = "INFO"

            counts[severity] += 1

            rows.append(
                "<tr>"
                f"<td><span class='badge {severity.lower()}'>"
                f"{html.escape(severity)}</span></td>"
                f"<td>{html.escape(message)}</td>"
                "</tr>"
            )

        rating = html.escape(str(rating).upper())
        generated = datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

        table_rows = "\n".join(rows)

        if not table_rows:
            table_rows = (
                "<tr><td colspan='2'>"
                "No security findings available."
                "</td></tr>"
            )

        cards = ""

        for severity in [
            "CRITICAL", "HIGH", "MEDIUM",
            "LOW", "WARNING", "PASS"
        ]:
            cards += (
                f"<div class='card {severity.lower()}'>"
                f"<span>{severity}</span>"
                f"<strong>{counts[severity]}</strong>"
                "</div>"
            )

        document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="description" content="Linux Server Security Audit Report">
<title>Linux Security Dashboard</title>

<style>
* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    padding: 20px;
    background: #101827;
    color: #e5e7eb;
    font-family: Arial, sans-serif;
}}

.container {{
    max-width: 1000px;
    margin: auto;
}}

header {{
    padding: 25px;
    background: #1e293b;
    border-radius: 14px;
    margin-bottom: 20px;
}}

h1 {{
    margin-top: 0;
    font-size: 25px;
}}

.muted {{
    color: #94a3b8;
}}

.score {{
    background: #1e293b;
    border-radius: 14px;
    padding: 25px;
    margin-bottom: 20px;
}}

.score-number {{
    font-size: 55px;
    font-weight: bold;
}}

.progress {{
    height: 12px;
    background: #334155;
    border-radius: 20px;
    overflow: hidden;
    margin-top: 15px;
}}

.progress-bar {{
    height: 100%;
    width: {score}%;
    background: #22c55e;
}}

.grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
}}

.card {{
    padding: 18px;
    border-radius: 12px;
    background: #1e293b;
    border-left: 4px solid #64748b;
}}

.card strong {{
    display: block;
    font-size: 28px;
    margin-top: 10px;
}}

.critical {{ border-color: #ef4444; }}
.high {{ border-color: #f97316; }}
.medium {{ border-color: #eab308; }}
.low {{ border-color: #3b82f6; }}
.warning {{ border-color: #a855f7; }}
.pass {{ border-color: #22c55e; }}

.badge {{
    padding: 5px 9px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: bold;
    background: #334155;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background: #1e293b;
    border-radius: 12px;
    overflow: hidden;
}}

th, td {{
    text-align: left;
    padding: 14px;
    border-bottom: 1px solid #334155;
    overflow-wrap: anywhere;
}}

th {{
    background: #263449;
}}

footer {{
    margin-top: 25px;
    text-align: center;
    color: #94a3b8;
    font-size: 13px;
}}

@media (max-width: 600px) {{
    body {{ padding: 10px; }}
    h1 {{ font-size: 20px; }}
    .score-number {{ font-size: 42px; }}
    th, td {{ padding: 10px; font-size: 13px; }}
}}
</style>
</head>

<body>
<div class="container">

<header>
    <h1>Linux Server Security Auditor</h1>
    <p class="muted">Security Assessment Dashboard</p>
    <p class="muted">Generated: {generated}</p>
</header>

<section class="score">
    <h2>Security Score</h2>
    <div class="score-number">{score}/100</div>
    <h3>{rating}</h3>
    <div class="progress">
        <div class="progress-bar"></div>
    </div>
</section>

<h2>Security Overview</h2>

<section class="grid">
    {cards}
</section>

<h2>Security Findings</h2>

<table>
<thead>
<tr>
    <th>Severity</th>
    <th>Description</th>
</tr>
</thead>
<tbody>
{table_rows}
</tbody>
</table>

<footer>
    Linux Server Security Auditor | Version 1.0.0
</footer>

</div>
</body>
</html>
"""

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(document, encoding="utf-8")

        print(f"[SUCCESS] HTML dashboard saved: {path}")
        return True

    except (OSError, TypeError, ValueError) as error:
        print(f"[ERROR] HTML report failed: {error}")
        return False


if __name__ == "__main__":
    sample_findings = [
        ("HIGH", "Root SSH login is enabled."),
        ("MEDIUM", "Password authentication is enabled."),
        ("PASS", "Public key authentication is enabled."),
        ("LOW", "X11 forwarding is enabled.")
    ]

    generate_html_report(
        findings=sample_findings,
        score=77,
        rating="GOOD"
    )
    
