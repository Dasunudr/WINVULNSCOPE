# ui/web/app.py

import os
import sys
import json
import time
from flask import Flask, render_template, jsonify, request, send_file
from datetime import datetime

# Add root folder to python path to import modules
if getattr(sys, 'frozen', False):
    PROJECT_ROOT = sys._MEIPASS
    BASE_DIR = os.path.dirname(sys.executable)
    TEMPLATE_DIR = os.path.join(sys._MEIPASS, "ui", "web", "templates")
    STATIC_DIR = os.path.join(sys._MEIPASS, "ui", "web", "static")
else:
    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    BASE_DIR = PROJECT_ROOT
    TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
    STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

sys.path.append(PROJECT_ROOT)

from core.database import initialize_db, get_connection
from core.enumerator import run_system_enumeration
from core.correlator import correlate_system_profile
from core.analyzer import analyze_vulnerabilities
from core.mitigation import enrich_vulns_with_mitigations
from core.reporter import generate_json_report, generate_html_report, generate_pdf_report
from core.updater import sync_cves_for_software, sync_cisa_kev_database
from core.notifier import send_desktop_notification, send_email_alert, send_webhook_alert
from core.scheduler import load_config, save_config, BackgroundScheduler
from core.security_auditor import run_security_baseline_audit, audit_listening_ports
from core.domain_auditor import audit_active_directory
from core.remediator import execute_remediation, REMEDIATION_WHITELIST
from core.mitre_mapper import map_findings_to_mitre
from core.ai_advisor import generate_security_advice, generate_chat_response
from core.history_tracker import record_scan_snapshot, get_scan_history, compute_posture_diff
from core.fleet_scanner import scan_fleet_subnet

DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "winvulnscope.db")

app = Flask(__name__, 
            template_folder=TEMPLATE_DIR,
            static_folder=STATIC_DIR)

# Global scheduler thread holder
scheduler = None

def get_db_path():
    return app.config.get("DB_PATH", DEFAULT_DB_PATH)

def init_scheduler():
    global scheduler
    db_path = get_db_path()
    config = load_config()
    
    if scheduler is None:
        scheduler = BackgroundScheduler(db_path)
        
    if config.get("background_scan", {}).get("enabled"):
        if not scheduler.is_alive():
            scheduler = BackgroundScheduler(db_path)
            scheduler.start()
            print("[+] Webapp: Background scheduler thread started.")
    else:
        if scheduler.is_alive():
            scheduler.stop()
            scheduler.join()
            print("[+] Webapp: Background scheduler thread stopped.")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/profile', methods=['GET'])
def get_profile():
    config = load_config()
    config_copy = config.copy()
    if config_copy.get("notifications", {}).get("sender_password"):
        config_copy["notifications"]["sender_password"] = "********"
    return jsonify(config_copy)

@app.route('/api/settings', methods=['POST'])
def update_settings():
    new_data = request.json
    config = load_config()
    
    if new_data.get("notifications", {}).get("sender_password") == "********":
        new_data["notifications"]["sender_password"] = config.get("notifications", {}).get("sender_password", "")
        
    for key in ["simulation_mode", "mock_file_path", "export_dir", "nvd_api_key"]:
        if key in new_data:
            config[key] = new_data[key]
            
    for subkey in ["desktop_enabled", "email_enabled", "smtp_server", "smtp_port", "sender_email", "sender_password", "receiver_email", "webhook_enabled", "webhook_url"]:
        if subkey in new_data.get("notifications", {}):
            if "notifications" not in config:
                config["notifications"] = {}
            config["notifications"][subkey] = new_data["notifications"][subkey]
            
    for subkey in ["enabled", "interval_minutes", "daily_report_enabled", "daily_report_time"]:
        if subkey in new_data.get("background_scan", {}):
            if "background_scan" not in config:
                config["background_scan"] = {}
            config["background_scan"][subkey] = new_data["background_scan"][subkey]
            
    save_config(config)
    init_scheduler()
    return jsonify({"status": "success", "message": "Settings updated successfully."})

@app.route('/api/scan', methods=['POST'])
def trigger_scan():
    start_time = time.time()
    config = load_config()
    db_path = get_db_path()
    
    # Check scan mode (live vs simulated)
    if config.get("simulation_mode"):
        mock_path = config.get("mock_file_path", "tests/mock_system.json")
        if not os.path.isabs(mock_path):
            mock_path = os.path.join(PROJECT_ROOT, mock_path)
            
        if not os.path.exists(mock_path):
            return jsonify({"status": "error", "message": f"Simulated mock profile file not found: {mock_path}"}), 404
            
        with open(mock_path, "r", encoding="utf-8") as f:
            profile = json.load(f)
        mode_str = "Simulated"
    else:
        profile = run_system_enumeration()
        mode_str = "Live"
        
    # Correlate & analyze
    vulnerabilities = correlate_system_profile(db_path, profile)
    analysis = analyze_vulnerabilities(db_path, vulnerabilities)
    enriched_vulns = enrich_vulns_with_mitigations(db_path, analysis["items"])
    
    # Baseline security audit
    security_audit = run_security_baseline_audit()
    scan_duration = round(time.time() - start_time, 2)
    
    result = {
        "os": profile.get("os", {}),
        "software": profile.get("software", []),
        "patches": profile.get("patches", []),
        "services": profile.get("services", []),
        "vulnerabilities": enriched_vulns,
        "summary": analysis["summary"],
        "security_audit": security_audit,
        "scan_duration": scan_duration
    }
    
    # Record to historical SQLite archive
    try:
        record_scan_snapshot(db_path, result, scan_mode=mode_str)
    except Exception as e:
        print(f"[-] Scan archive note: {e}")
    
    # Notifications trigger
    counts = analysis["summary"]["counts"]
    if counts.get("Active", 0) > 0 or security_audit.get("summary", {}).get("failed", 0) > 0:
        notif_cfg = config.get("notifications", {})
        
        # Desktop Toast
        if notif_cfg.get("desktop_enabled"):
            active_components = [v["component"] for v in enriched_vulns if v.get("status") == "Active"]
            comp_text = active_components[0] if active_components else "Security Baseline Discrepancy"
            msg = f"Exposure: {comp_text}\nScan Duration: {scan_duration}s\nActive Risks: {counts['Active']}"
            send_desktop_notification("Security Alert", msg, severity="High")
            
        # Webhook (Discord / Slack / Teams)
        if notif_cfg.get("webhook_enabled") and notif_cfg.get("webhook_url"):
            fields = [
                {"name": "Scan Mode", "value": mode_str, "inline": True},
                {"name": "Scan Duration", "value": f"{scan_duration}s", "inline": True},
                {"name": "Active Vulnerabilities", "value": str(counts.get("Active", 0)), "inline": True},
                {"name": "Security Posture Score", "value": f"{security_audit.get('posture_score', 100)}/100", "inline": True}
            ]
            send_webhook_alert(
                notif_cfg.get("webhook_url"),
                "WinVulnScope Assessment Alert",
                f"Vulnerability assessment completed. Identified {counts['Active']} active security risks on target host.",
                fields=fields,
                color_hex="EF4444"
            )
            
    return jsonify(result)


@app.route('/api/latest-scan', methods=['GET'])
def api_latest_scan():
    try:
        db_path = get_db_path()
        conn = get_connection(db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT raw_json FROM scan_history ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        conn.close()
        if row and row["raw_json"]:
            return jsonify({"status": "success", "data": json.loads(row["raw_json"])})
        return jsonify({"status": "empty", "message": "No previous scans found."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/remediate', methods=['POST'])
def api_remediate():
    req_data = request.json or {}
    rule_id = req_data.get("rule_id")
    config = load_config()
    simulate = config.get("simulation_mode", False)
    
    if not rule_id:
        return jsonify({"status": "error", "message": "Missing 'rule_id' parameter."}), 400
        
    result = execute_remediation(rule_id, simulate=simulate)
    return jsonify(result)

@app.route('/api/network-audit', methods=['GET'])
def api_network_audit():
    try:
        ports = audit_listening_ports()
        return jsonify({"status": "success", "open_ports": ports, "total_open": len(ports)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/mitre-matrix', methods=['POST'])
def api_mitre_matrix():
    try:
        req_data = request.json or {}
        vulns = req_data.get("vulnerabilities", [])
        sec_checks = req_data.get("security_checks", [])
        
        # If empty payload, run baseline audit to get checks
        if not sec_checks:
            sec_audit = run_security_baseline_audit()
            sec_checks = sec_audit.get("checks", [])
            
        mitre_data = map_findings_to_mitre(vulns, sec_checks)
        return jsonify({"status": "success", "data": mitre_data})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/ai-chat', methods=['POST'])
def api_ai_chat():
    try:
        req_data = request.json or {}
        messages = req_data.get("messages", [])
        scan_data = req_data.get("scan_data")
        provider = req_data.get("provider")
        api_key = req_data.get("api_key")
        model = req_data.get("model")
        custom_endpoint = req_data.get("custom_endpoint")
        
        reply = generate_chat_response(
            messages,
            scan_data=scan_data,
            provider=provider,
            api_key=api_key,
            model=model,
            custom_endpoint=custom_endpoint
        )
        return jsonify({"status": "success", "message": reply})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/ai-advisor', methods=['POST'])
def api_ai_advisor():
    try:
        req_data = request.json or {}
        query = req_data.get("query", "")
        scan_data = req_data.get("scan_data")
        provider = req_data.get("provider")
        api_key = req_data.get("api_key")
        model = req_data.get("model")
        custom_endpoint = req_data.get("custom_endpoint")
        
        advice = generate_security_advice(
            query,
            scan_data=scan_data,
            provider=provider,
            api_key=api_key,
            model=model,
            custom_endpoint=custom_endpoint
        )
        return jsonify({"status": "success", "data": advice})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/history', methods=['GET'])
def api_history():
    try:
        db_path = get_db_path()
        history = get_scan_history(db_path)
        diff = compute_posture_diff(db_path)
        return jsonify({"status": "success", "history": history, "diff": diff})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/test-webhook', methods=['POST'])
def api_test_webhook():
    req_data = request.json or {}
    webhook_url = req_data.get("webhook_url")
    if not webhook_url:
        config = load_config()
        webhook_url = config.get("notifications", {}).get("webhook_url")
        
    if not webhook_url:
        return jsonify({"status": "error", "message": "No Webhook URL provided."}), 400
        
    fields = [
        {"name": "Status", "value": "Verified", "inline": True},
        {"name": "Integration", "value": "Discord / Slack / Teams", "inline": True}
    ]
    success = send_webhook_alert(webhook_url, "Webhook Integration Verified", "WinVulnScope real-time alert pipeline is working properly.", fields=fields, color_hex="10B981")
    if success:
        return jsonify({"status": "success", "message": "Webhook test alert dispatched successfully."})
    else:
        return jsonify({"status": "error", "message": "Failed to dispatch webhook. Verify the URL endpoint."}), 500

@app.route('/api/fleet-scan', methods=['POST'])
def api_fleet_scan():
    try:
        req_data = request.json or {}
        subnet_cidr = req_data.get("subnet", "127.0.0.1/32")
        result = scan_fleet_subnet(subnet_cidr)
        return jsonify({"status": "success", "data": result})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/sync', methods=['POST'])
def trigger_sync():
    config = load_config()
    db_path = get_db_path()
    
    if config.get("simulation_mode"):
        mock_path = config.get("mock_file_path", "tests/mock_system.json")
        if not os.path.isabs(mock_path):
            mock_path = os.path.join(PROJECT_ROOT, mock_path)
            
        with open(mock_path, "r", encoding="utf-8") as f:
            profile = json.load(f)
    else:
        profile = run_system_enumeration()
        
    software_list = profile.get("software", [])
    if not software_list:
        return jsonify({"status": "error", "message": "No software found to synchronize."}), 400
        
    api_key = config.get("nvd_api_key")
    
    try:
        added = sync_cves_for_software(db_path, software_list, api_key=api_key, verbose=False)
        return jsonify({"status": "success", "message": f"Sync finished successfully. Added/updated {added} CVE records."})
    except Exception as e:
        return jsonify({"status": "error", "message": f"Sync failed: {str(e)}"}), 500

@app.route('/api/sync-cisa-kev', methods=['POST'])
def trigger_cisa_kev_sync():
    db_path = get_db_path()
    try:
        count, err = sync_cisa_kev_database(db_path, verbose=False)
        if err:
            return jsonify({"status": "error", "message": f"CISA KEV Sync failed: {err}"}), 500
        return jsonify({"status": "success", "message": f"Successfully ingested {count} active CVEs and mitigations from official CISA KEV catalog!"})
    except Exception as e:
        return jsonify({"status": "error", "message": f"Sync failed: {str(e)}"}), 500

@app.route('/api/test-email', methods=['POST'])
def test_email():
    config = load_config()
    smtp_settings = config.get("notifications", {}).copy()
    
    req_data = request.json or {}
    req_password = req_data.get("sender_password")
    if req_password and req_password != "********":
        smtp_settings["sender_password"] = req_password
        
    smtp_settings["enabled"] = True
    
    subject = "WinVulnScope Test Connection Alert"
    html_body = f"""
    <h2>WinVulnScope Alert System Verified</h2>
    <p>This is a test notification confirming that SMTP email alerts are successfully configured.</p>
    <p>Time Sent: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    """
    
    success = send_email_alert(smtp_settings, subject, html_body)
    if success:
        return jsonify({"status": "success", "message": "Test email successfully sent. Please check your inbox."})
    else:
        return jsonify({"status": "error", "message": "Failed to send email. Verify your SMTP settings and credentials."}), 500

@app.route('/api/export', methods=['POST'])
def export_report_file():
    req_data = request.json or {}
    fmt = req_data.get("format", "html")
    report_data = req_data.get("data")
    
    if not report_data:
        return jsonify({"status": "error", "message": "Missing report dataset to export."}), 400
        
    config = load_config()
    export_dir = config.get("export_dir", "reports")
    if not os.path.isabs(export_dir):
        export_dir = os.path.join(PROJECT_ROOT, export_dir)
        
    os.makedirs(export_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    try:
        if fmt == "json":
            file_path = os.path.join(export_dir, f"report_{timestamp}.json")
            generate_json_report(report_data, file_path)
        elif fmt == "html":
            file_path = os.path.join(export_dir, f"report_{timestamp}.html")
            generate_html_report(report_data, file_path)
        elif fmt == "pdf":
            file_path = os.path.join(export_dir, f"report_{timestamp}.pdf")
            generate_pdf_report(report_data, file_path)
        else:
            return jsonify({"status": "error", "message": f"Unsupported export format: {fmt}"}), 400
            
        return jsonify({"status": "success", "file_path": file_path, "file_name": os.path.basename(file_path)})
    except Exception as e:
        return jsonify({"status": "error", "message": f"Export failed: {str(e)}"}), 500

@app.route('/api/security-audit', methods=['GET', 'POST'])
def api_security_audit():
    try:
        audit_results = run_security_baseline_audit()
        return jsonify({"status": "success", "data": audit_results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/domain-audit', methods=['GET', 'POST'])
def api_domain_audit():
    try:
        config = load_config()
        simulate = config.get("simulation_mode", False)
        domain_results = audit_active_directory(simulate=simulate)
        return jsonify({"status": "success", "data": domain_results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/download', methods=['GET'])
def download_file():
    file_path = request.args.get("path")
    if not file_path or not os.path.exists(file_path):
        return "File not found", 404
    return send_file(file_path, as_attachment=True)
