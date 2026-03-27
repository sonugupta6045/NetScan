import sys
import os
import json
import threading
from datetime import datetime
from functools import wraps

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from flask import (Flask, render_template, request, redirect,
                   url_for, flash, jsonify, send_from_directory, abort)
from flask_login import (LoginManager, UserMixin, login_user,
                         logout_user, login_required, current_user)
from db.database import (
    init_db, create_user, verify_user, get_user_by_email, get_user_by_id,
    get_all_scans, get_scan_by_id, get_scan_count,
    save_scan, get_alert_rules, update_alert_rule,
    get_alert_logs, save_alert_log,
    get_settings, save_setting, get_setting,
    get_all_users, get_user_count, get_user_stats,
    delete_user, toggle_admin,
    get_total_scans_all, get_total_vulns_all, get_recent_scans_all,
    _seed_alert_rules
)

# ═══════════════════════════════════════════════════
#  App Factory
# ═══════════════════════════════════════════════════

app = Flask(__name__,
            template_folder=os.path.join(os.path.dirname(__file__), "templates"),
            static_folder=os.path.join(os.path.dirname(__file__), "static"))
app.secret_key = os.getenv("SECRET_KEY", "netscan-secret-key-change-in-production")

# ── Flask-Login ──
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message_category = "info"


class User(UserMixin):
    def __init__(self, id, username, email, is_admin=False):
        self.id = id
        self.username = username
        self.email = email
        self.is_admin = is_admin


@login_manager.user_loader
def load_user(user_id):
    user = get_user_by_id(int(user_id))
    if user:
        return User(user["id"], user["username"], user["email"], bool(user["is_admin"]))
    return None


def admin_required(f):
    """Decorator: route requires admin role."""
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            flash("Admin access required.", "error")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decorated


# ═══════════════════════════════════════════════════
#  Per-user scan state
# ═══════════════════════════════════════════════════
scan_states = {}  # keyed by user_id

def _get_scan_state(user_id):
    """Get or create scan state for a user."""
    if user_id not in scan_states:
        scan_states[user_id] = {
            "running": False, "progress": "", "hosts_found": 0,
            "ports_found": 0, "cves_found": 0,
            "log": [], "results": [], "network": "", "error": None
        }
    return scan_states[user_id]


def run_background_scan(network, user_id, user_email):
    """Execute the scan pipeline in a background thread for a specific user."""
    state = _get_scan_state(user_id)
    state.update({
        "running": True, "progress": "Starting host discovery...",
        "hosts_found": 0, "ports_found": 0, "cves_found": 0,
        "log": [], "results": [], "network": network, "error": None
    })

    try:
        from scanner.host_discovery import discover_hosts, get_local_network
        from scanner.port_scanner import scan_ports
        from scanner.os_fingerprint import detect_os
        from scanner.vuln_checker import check_cve
        from report.generator import generate_report
        from utils.alerter import send_alert

        # Step 0: Auto-detect network if needed
        if network == "auto" or not network:
            detected = get_local_network()
            state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] Auto-detected network: {detected}")
            network = detected
            state["network"] = network

        # Step 1: Host discovery
        state["progress"] = f"Scanning {network} for hosts..."
        state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] Scanning {network}")
        state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] Trying ARP scan first (requires admin)...")
        hosts = discover_hosts(network)
        state["hosts_found"] = len(hosts)

        if len(hosts) > 0:
            state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] ✅ Found {len(hosts)} host(s)")
            for h in hosts:
                state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}]   🖥 {h['ip']} - {h.get('hostname', 'Unknown')}")
        else:
            state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠ No hosts found. Firewall may be blocking discovery.")
            state["progress"] = "Complete (0 hosts)"
            init_db()
            save_scan(network, [], user_id)
            state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] ✅ Scan complete (no hosts discovered)")
            return

        results = []
        for i, host in enumerate(hosts):
            state["progress"] = f"Scanning {host['ip']} ({i+1}/{len(hosts)})..."
            state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] → {host['ip']} ({host.get('hostname', 'Unknown')})")

            # Port scan
            port_data = scan_ports(host["ip"])
            state["ports_found"] += len(port_data["ports"])
            state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}]   {len(port_data['ports'])} open port(s)")

            # OS fingerprint
            os_info = detect_os(host["ip"])

            # CVE lookup
            for port in port_data["ports"]:
                port["cves"] = check_cve(port["service"], port["version"])
                state["cves_found"] += len(port["cves"])
                for cve in port["cves"]:
                    state["log"].append(
                        f"[{datetime.now().strftime('%H:%M:%S')}]   ⚠ {cve['id']} (CVSS {cve['score']})"
                    )

            results.append({**host, "os": os_info, "ports": port_data["ports"]})
            state["results"] = results

        # Save to DB (user-scoped)
        state["progress"] = "Saving results..."
        init_db()
        save_scan(network, results, user_id)

        # Send alerts
        state["progress"] = "Checking alert rules..."
        send_alert(results, user_email)

        # Generate reports
        state["progress"] = "Generating reports..."
        generate_report(results)

        state["progress"] = "Complete"
        state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] ✅ Scan complete!")

    except Exception as e:
        state["error"] = str(e)
        state["log"].append(f"[{datetime.now().strftime('%H:%M:%S')}] ❌ Error: {e}")
    finally:
        state["running"] = False


# ═══════════════════════════════════════════════════
#  Auth Routes
# ═══════════════════════════════════════════════════

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        user = verify_user(email, password)
        if user:
            login_user(User(user["id"], user["username"], user["email"], bool(user["is_admin"])))
            
            # Auto-redirect admins to admin dashboard if they use regular login, optional
            if user["is_admin"]:
                flask.flash("Welcome back, Administrator.", "success")
                return redirect(url_for("admin_dashboard"))
                
            flash("Welcome back!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "error")
    return render_template("login.html")


@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    if current_user.is_authenticated:
        if current_user.is_admin:
            return redirect(url_for("admin_dashboard"))
        else:
            return redirect(url_for("dashboard"))
            
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        user = verify_user(email, password)
        if user:
            if bool(user["is_admin"]):
                login_user(User(user["id"], user["username"], user["email"], True))
                flash("Admin Authentication Successful.", "success")
                return redirect(url_for("admin_dashboard"))
            else:
                flash("Access Denied: You do not have administrative privileges.", "error")
        else:
            flash("Invalid administrator credentials.", "error")
    return render_template("admin_login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if password != confirm:
            flash("Passwords do not match.", "error")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
        elif create_user(username, email, password):
            flash("Account created! Please sign in.", "success")
            return redirect(url_for("login"))
        else:
            flash("Email already registered.", "error")
    return render_template("signup.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out.", "info")
    return redirect(url_for("login"))


# ═══════════════════════════════════════════════════
#  Dashboard (user-scoped)
# ═══════════════════════════════════════════════════

@app.route("/")
@login_required
def dashboard():
    uid = current_user.id
    scans = get_all_scans(uid)
    parsed = []
    total_hosts = 0
    total_ports = 0
    total_vulns = 0
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for s in scans:
        results = json.loads(s["results"])
        hosts_found = s["hosts_found"]
        total_hosts += hosts_found

        scan_vulns = 0
        scan_ports = 0
        for h in results:
            ports = h.get("ports", [])
            scan_ports += len(ports)
            for p in ports:
                cves = p.get("cves", [])
                scan_vulns += len(cves)
                for c in cves:
                    sev = c.get("severity", "UNKNOWN").upper()
                    if sev in severity_counts:
                        severity_counts[sev] += 1

        total_ports += scan_ports
        total_vulns += scan_vulns

        parsed.append({
            "id": s["id"], "timestamp": s["timestamp"],
            "network": s["network"], "hosts_found": hosts_found,
            "results": results, "ports": scan_ports, "vulns": scan_vulns
        })

    return render_template("index.html",
                           scans=parsed[:10],
                           total_scans=len(parsed),
                           total_hosts=total_hosts,
                           total_ports=total_ports,
                           total_vulns=total_vulns,
                           severity_counts=severity_counts)


# ═══════════════════════════════════════════════════
#  Live Scan (user-scoped)
# ═══════════════════════════════════════════════════

@app.route("/scan")
@login_required
def scan_page():
    state = _get_scan_state(current_user.id)
    return render_template("scan.html", scan_state=state)


@app.route("/scan/start", methods=["POST"])
@login_required
def scan_start():
    uid = current_user.id
    state = _get_scan_state(uid)
    if state["running"]:
        return jsonify({"error": "Scan already running"}), 400
    network = request.form.get("network", os.getenv("NETWORK_RANGE", "192.168.1.0/24"))
    thread = threading.Thread(target=run_background_scan, args=(network, uid, current_user.email), daemon=True)
    thread.start()
    return jsonify({"status": "started", "network": network})


@app.route("/scan/status")
@login_required
def scan_status():
    state = _get_scan_state(current_user.id)
    return jsonify({
        "running": state["running"],
        "progress": state["progress"],
        "hosts_found": state["hosts_found"],
        "ports_found": state["ports_found"],
        "cves_found": state["cves_found"],
        "log": state["log"][-50:],
        "error": state["error"]
    })


# ═══════════════════════════════════════════════════
#  Vulnerability Assessment (user-scoped)
# ═══════════════════════════════════════════════════

@app.route("/vulnerabilities")
@login_required
def vulnerabilities():
    scans = get_all_scans(current_user.id)
    all_vulns = []
    for s in scans:
        results = json.loads(s["results"])
        for h in results:
            for p in h.get("ports", []):
                for cve in p.get("cves", []):
                    try:
                        score = float(cve.get("score", 0))
                    except (ValueError, TypeError):
                        score = 0.0
                    all_vulns.append({
                        "host_ip": h.get("ip", "N/A"), "port": p.get("port", ""),
                        "service": p.get("service", ""), "version": p.get("version", ""),
                        "cve_id": cve.get("id", ""), "score": score,
                        "severity": cve.get("severity", "UNKNOWN"),
                        "description": cve.get("description", "")
                    })

    if all_vulns:
        scores = [v["score"] for v in all_vulns if v["score"] > 0]
        risk_score = round(max(scores), 1) if scores else 0
    else:
        risk_score = 0

    critical_count = sum(1 for v in all_vulns if v["score"] >= 9.0)
    high_count = sum(1 for v in all_vulns if 7.0 <= v["score"] < 9.0)

    return render_template("vulnerabilities.html",
                           vulns=all_vulns, risk_score=risk_score,
                           total_cves=len(all_vulns),
                           critical_count=critical_count, high_count=high_count)


# ═══════════════════════════════════════════════════
#  Scan Detail (user-scoped)
# ═══════════════════════════════════════════════════

@app.route("/scan/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    scan = get_scan_by_id(scan_id, current_user.id)
    if not scan:
        flash("Scan not found.", "error")
        return redirect(url_for("dashboard"))
    results = json.loads(scan["results"])
    return render_template("scan_detail.html", scan=scan, results=results)


# ═══════════════════════════════════════════════════
#  Reports
# ═══════════════════════════════════════════════════

@app.route("/reports")
@login_required
def reports():
    reports_dir = os.path.join(PROJECT_ROOT, "reports")
    report_files = []
    if os.path.isdir(reports_dir):
        for f in sorted(os.listdir(reports_dir), reverse=True):
            filepath = os.path.join(reports_dir, f)
            if os.path.isfile(filepath):
                stat = os.stat(filepath)
                report_files.append({
                    "name": f,
                    "size": round(stat.st_size / 1024, 1),
                    "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
                    "type": "PDF" if f.endswith(".pdf") else "HTML"
                })
    return render_template("reports.html", reports=report_files)


@app.route("/reports/<filename>")
@login_required
def serve_report(filename):
    reports_dir = os.path.join(PROJECT_ROOT, "reports")
    return send_from_directory(reports_dir, filename)


# ═══════════════════════════════════════════════════
#  Email Alerts (user-scoped)
# ═══════════════════════════════════════════════════

@app.route("/alerts", methods=["GET", "POST"])
@login_required
def alerts():
    uid = current_user.id
    if request.method == "POST":
        action = request.form.get("action")
        if action == "toggle_rule":
            rule_id = int(request.form.get("rule_id", 0))
            enabled = request.form.get("enabled") == "1"
            update_alert_rule(rule_id, enabled, uid)
            flash("Alert rule updated.", "success")
        elif action == "save_smtp":
            save_setting("smtp_host", request.form.get("smtp_host", ""), uid)
            save_setting("smtp_port", request.form.get("smtp_port", ""), uid)
            save_setting("smtp_user", request.form.get("smtp_user", ""), uid)
            save_setting("smtp_pass", request.form.get("smtp_pass", ""), uid)
            save_setting("alert_email", request.form.get("alert_email", ""), uid)
            flash("SMTP settings saved.", "success")
        return redirect(url_for("alerts"))

    rules = get_alert_rules(uid)
    logs = get_alert_logs(uid)
    settings = get_settings(uid)

    smtp_config = {
        "host": settings.get("smtp_host", os.getenv("SMTP_HOST", "smtp.gmail.com")),
        "port": settings.get("smtp_port", os.getenv("SMTP_PORT", "587")),
        "user": settings.get("smtp_user", os.getenv("SMTP_USER", "")),
        "pass": settings.get("smtp_pass", os.getenv("SMTP_PASS", "")),
        "alert_email": settings.get("alert_email", os.getenv("ALERT_EMAIL", "")),
    }

    return render_template("alerts.html", rules=rules, logs=logs, smtp=smtp_config)


# ═══════════════════════════════════════════════════
#  User Settings
# ═══════════════════════════════════════════════════

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    uid = current_user.id
    if request.method == "POST":
        action = request.form.get("action")
        if action == "change_password":
            from werkzeug.security import generate_password_hash, check_password_hash
            from db.database import _conn
            curr_pass = request.form.get("current_password", "")
            new_pass = request.form.get("new_password", "")
            
            conn = _conn()
            user = conn.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()
            if user and check_password_hash(user["password_hash"], curr_pass):
                if len(new_pass) >= 6:
                    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", 
                                 (generate_password_hash(new_pass), uid))
                    flash("Password updated successfully.", "success")
                else:
                    flash("New password must be at least 6 characters.", "error")
            else:
                flash("Incorrect current password.", "error")
            conn.commit()
            conn.close()
            
        elif action == "clear_history":
            from db.database import _conn
            conn = _conn()
            conn.execute("DELETE FROM scans WHERE user_id = ?", (uid,))
            conn.commit()
            conn.close()
            flash("Your scan history cleared.", "success")
        return redirect(url_for("settings_page"))

    return render_template("settings.html")


# ═══════════════════════════════════════════════════
#  Admin Panel
# ═══════════════════════════════════════════════════

@app.route("/admin")
@admin_required
def admin_dashboard():
    user_stats = get_user_stats()
    total_users = get_user_count()
    total_scans = get_total_scans_all()
    total_vulns = get_total_vulns_all()
    recent_scans = get_recent_scans_all(20)

    # Parse recent scans for display
    parsed_recent = []
    for s in recent_scans:
        results = json.loads(s["results"])
        vulns = sum(len(p.get("cves", [])) for h in results for p in h.get("ports", []))
        parsed_recent.append({
            "id": s["id"], "timestamp": s["timestamp"],
            "network": s["network"], "hosts_found": s["hosts_found"],
            "username": s["username"] or "Unknown", "vulns": vulns
        })

    return render_template("admin.html",
                           user_stats=user_stats,
                           total_users=total_users,
                           total_scans=total_scans,
                           total_vulns=total_vulns,
                           recent_scans=parsed_recent)


@app.route("/admin/users", methods=["POST"])
@admin_required
def admin_users():
    action = request.form.get("action")
    user_id = int(request.form.get("user_id", 0))

    if user_id == current_user.id:
        flash("You cannot modify your own admin account.", "error")
        return redirect(url_for("admin_dashboard"))

    if action == "delete":
        delete_user(user_id)
        flash("User deleted.", "success")
    elif action == "promote":
        toggle_admin(user_id, True)
        flash("User promoted to admin.", "success")
    elif action == "demote":
        toggle_admin(user_id, False)
        flash("User demoted from admin.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    import dotenv
    env_path = os.path.join(PROJECT_ROOT, ".env")
    
    if request.method == "POST":
        action = request.form.get("action")
        
        def _set_env(k, v):
            dotenv.set_key(env_path, k, v)
            os.environ[k] = v

        if action == "save_network":
            _set_env("NETWORK_RANGE", request.form.get("network_range", ""))
            _set_env("SCAN_TIMEOUT", request.form.get("scan_timeout", "300"))
            flash("Network global settings saved.", "success")
        elif action == "save_nvd":
            _set_env("NVD_API_KEY", request.form.get("nvd_api_key", ""))
            _set_env("NVD_RATE_LIMIT", request.form.get("nvd_rate_limit", "5"))
            _set_env("NVD_CACHE_DURATION", request.form.get("nvd_cache_duration", "3600"))
            flash("NVD API global settings saved.", "success")
        elif action == "save_smtp":
            _set_env("SMTP_HOST", request.form.get("smtp_host", ""))
            _set_env("SMTP_PORT", request.form.get("smtp_port", "587"))
            _set_env("SMTP_USER", request.form.get("smtp_user", ""))
            _set_env("SMTP_PASS", request.form.get("smtp_pass", ""))
            _set_env("ALERT_EMAIL", request.form.get("alert_email", ""))
            flash("System SMTP settings saved.", "success")
            
        return redirect(url_for("admin_settings"))

    cfg = {
        "network_range": os.getenv("NETWORK_RANGE", "auto"),
        "scan_timeout": os.getenv("SCAN_TIMEOUT", "300"),
        "nvd_api_key": os.getenv("NVD_API_KEY", ""),
        "nvd_rate_limit": os.getenv("NVD_RATE_LIMIT", "5"),
        "nvd_cache_duration": os.getenv("NVD_CACHE_DURATION", "3600"),
        "smtp_host": os.getenv("SMTP_HOST", "smtp.gmail.com"),
        "smtp_port": os.getenv("SMTP_PORT", "587"),
        "smtp_user": os.getenv("SMTP_USER", ""),
        "smtp_pass": os.getenv("SMTP_PASS", ""),
        "alert_email": os.getenv("ALERT_EMAIL", "")
    }
    return render_template("admin_settings.html", cfg=cfg)


# ═══════════════════════════════════════════════════
#  Init & Run
# ═══════════════════════════════════════════════════

if __name__ == "__main__":
    from dotenv import load_dotenv
    load_dotenv(os.path.join(PROJECT_ROOT, ".env"))
    init_db()
    app.run(debug=True, port=5000)