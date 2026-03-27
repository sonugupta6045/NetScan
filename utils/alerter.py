import smtplib
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from dotenv import load_dotenv

load_dotenv()

SMTP_HOST  = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT  = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER  = os.getenv("SMTP_USER", "")
SMTP_PASS  = os.getenv("SMTP_PASS", "")
ALERT_EMAIL = os.getenv("ALERT_EMAIL", "")


def extract_vuln_stats(results: list) -> tuple:
    """Extract all vulnerabilities and return stats + critical/high list."""
    stats = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Total": 0}
    critical_high = []

    for host in results:
        for port in host.get("ports", []):
            for cve in port.get("cves", []):
                try:
                    score = float(cve.get("score", 0))
                except (ValueError, TypeError):
                    continue
                
                stats["Total"] += 1
                if score >= 9.0:
                    stats["Critical"] += 1
                    is_severe = True
                elif score >= 7.0:
                    stats["High"] += 1
                    is_severe = True
                elif score >= 4.0:
                    stats["Medium"] += 1
                    is_severe = False
                elif score >= 0.1:
                    stats["Low"] += 1
                    is_severe = False
                else:
                    is_severe = False

                if is_severe:
                    critical_high.append({
                        "host_ip":   host.get("ip", "N/A"),
                        "hostname":  host.get("hostname", "Unknown"),
                        "port":      port.get("port", "N/A"),
                        "service":   port.get("service", "N/A"),
                        "cve_id":    cve.get("id", "N/A"),
                        "score":     score,
                        "severity":  cve.get("severity", "UNKNOWN"),
                        "description": cve.get("description", "")
                    })
    return stats, critical_high


def build_alert_html(stats: dict, critical_high: list) -> str:
    """Build an HTML email body for the alert featuring severity breakdown."""
    rows = ""
    for v in critical_high:
        color = "#dc3545" if v["score"] >= 9.0 else "#fd7e14"
        rows += f"""
        <tr>
            <td>{v['host_ip']}</td>
            <td>{v['port']}</td>
            <td>{v['service']}</td>
            <td>{v['cve_id']}</td>
            <td style="color:{color};font-weight:bold;">{v['score']}</td>
            <td>{v['severity']}</td>
            <td style="font-size:12px;">{v['description'][:150]}...</td>
        </tr>"""

    table_html = ""
    if critical_high:
        table_html = f"""
        <h3 style="color:#0f172a; margin-top:20px;">Critical & High Vulnerability Details</h3>
        <table border="1" cellpadding="8" cellspacing="0"
               style="border-collapse:collapse;width:100%;font-size:13px; text-align:left;">
            <thead style="background:#343a40;color:#fff;">
                <tr>
                    <th>Host IP</th><th>Port</th><th>Service</th>
                    <th>CVE ID</th><th>CVSS</th><th>Severity</th>
                    <th>Description</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
        """

    return f"""
    <html>
    <body style="font-family:Arial,sans-serif;padding:20px; background:#f8fafc; color:#0f172a;">
        <div style="background:#fff; padding:30px; border-radius:8px; border:1px solid #e2e8f0; max-width:800px; margin:0 auto;">
            <h2 style="color:#dc3545; border-bottom:2px solid #e2e8f0; padding-bottom:10px;">⚠️ Network Security Scan Alert</h2>
            <p>A network vulnerability scan has completed. Below is the severity breakdown of discovered vulnerabilities:</p>
            
            <div style="display:flex; justify-content:space-between; margin:20px 0; text-align:center; gap:10px;">
                <div style="flex:1; background:#15803d; color:#fff; padding:15px; border-radius:6px;">
                    <div style="font-size:24px; font-weight:bold;">{stats['Low']}</div>
                    <div style="font-size:11px; text-transform:uppercase;">Low (0.1-3.9)</div>
                </div>
                <div style="flex:1; background:#b45309; color:#fff; padding:15px; border-radius:6px;">
                    <div style="font-size:24px; font-weight:bold;">{stats['Medium']}</div>
                    <div style="font-size:11px; text-transform:uppercase;">Medium (4.0-6.9)</div>
                </div>
                <div style="flex:1; background:#b91c1c; color:#fff; padding:15px; border-radius:6px;">
                    <div style="font-size:24px; font-weight:bold;">{stats['High']}</div>
                    <div style="font-size:11px; text-transform:uppercase;">High (7.0-8.9)</div>
                </div>
                <div style="flex:1; background:#7f1d1d; color:#fca5a5; padding:15px; border-radius:6px; border:1px solid #450a0a;">
                    <div style="font-size:24px; font-weight:bold;">{stats['Critical']}</div>
                    <div style="font-size:11px; text-transform:uppercase; color:#f87171;">Critical (9.0-10.0)</div>
                </div>
            </div>

            {table_html}

            <p style="margin-top:20px;color:#64748b;font-size:12px; border-top:1px solid #e2e8f0; padding-top:10px;">
                This is an automated alert from Home Network Vulnerability Scanner. Log into the dashboard for full details.
            </p>
        </div>
    </body>
    </html>"""


def send_alert(results: list, recipient_email: str = None) -> bool:
    """Check for vulns and send email alert with severity breakdown to the specific user.
    Returns True if alert was sent, False otherwise."""
    stats, critical_high = extract_vuln_stats(results)
    
    # Send alert if ANY vulnerabilities exist, as user requested the breakdown
    if stats["Total"] == 0:
        return False

    # Fallback to the global ALERT_EMAIL if recipient_email is missing
    target_email = recipient_email if recipient_email else ALERT_EMAIL

    if not all([SMTP_USER, SMTP_PASS, target_email]):
        print("[!] SMTP not configured or no recipient — skipping email alert.")
        return False

    msg = MIMEMultipart("alternative")
    
    if stats["Critical"] > 0 or stats["High"] > 0:
        msg["Subject"] = f"🚨 Critical Security Alert: {stats['Critical'] + stats['High']} Severe Vulnerabilities"
    else:
        msg["Subject"] = f"ℹ️ Scan Complete: {stats['Total']} Vulnerabilities Found (No Critical)"
        
    msg["From"]    = SMTP_USER
    msg["To"]      = target_email

    html_body = build_alert_html(stats, critical_high)
    msg.attach(MIMEText(html_body, "html"))

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(SMTP_USER, target_email, msg.as_string())
        print(f"[✓] Email alert sent to {target_email} ({stats['Total']} total vulnerabilities)")
        return True
    except Exception as e:
        print(f"[!] Failed to send email alert: {e}")
        return False
