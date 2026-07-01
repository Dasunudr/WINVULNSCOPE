# ui/web/app.py

import os
import sys
import json
from flask import Flask, render_template, jsonify, request, send_file
from datetime import datetime

# Add root folder to python path to import modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.database import initialize_db
from core.enumerator import run_system_enumeration
from core.correlator import correlate_system_profile
from core.analyzer import analyze_vulnerabilities
from core.mitigation import enrich_vulns_with_mitigations
from core.reporter import generate_json_report, generate_html_report, generate_pdf_report
from core.updater import sync_cves_for_software
from core.notifier import send_desktop_notification, send_email_alert
from core.scheduler import load_config, save_config, BackgroundScheduler

# Flask configuration
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_DB_PATH = os.path.join(PROJECT_ROOT, "data", "winvulnscope.db")

app = Flask(__name__, 
            template_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates"),
            static_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "static"))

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
    # Mask password for security
    config_copy = config.copy()
    if config_copy["notifications"]["sender_password"]:
        config_copy["notifications"]["sender_password"] = "********"
    return jsonify(config_copy)

@app.route('/api/settings', methods=['POST'])
def update_settings():
    new_data = request.json
    config = load_config()
    
    # Handle password masking (if sent as ********, don't overwrite the actual password)
    if new_data.get("notifications", {}).get("sender_password") == "********":
        new_data["notifications"]["sender_password"] = config["notifications"]["sender_password"]
        
    # Update config keys
    for key in ["simulation_mode", "mock_file_path", "export_dir", "nvd_api_key"]:
        if key in new_data:
            config[key] = new_data[key]
            
    for subkey in ["desktop_enabled", "email_enabled", "smtp_server", "smtp_port", "sender_email", "sender_password", "receiver_email"]:
        if subkey in new_data.get("notifications", {}):
            config["notifications"][subkey] = new_data["notifications"][subkey]
            
    for subkey in ["enabled", "interval_minutes", "daily_report_enabled", "daily_report_time"]:
        if subkey in new_data.get("background_scan", {}):
            config["background_scan"][subkey] = new_data["background_scan"][subkey]
            
    save_config(config)
    
    # Restart or stop scheduler based on new settings
    init_scheduler()
    
    return jsonify({"status": "success", "message": "Settings updated successfully."})

@app.route('/api/scan', methods=['POST'])
def trigger_scan():
    import time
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
    else:
        profile = run_system_enumeration()
        
    # Correlate
    vulnerabilities = correlate_system_profile(db_path, profile)
    
    # Analyze
    analysis = analyze_vulnerabilities(db_path, vulnerabilities)
    enriched_vulns = enrich_vulns_with_mitigations(db_path, analysis["items"])
    scan_duration = time.time() - start_time
    
    # Bundle result
    result = {
        "os": profile.get("os", {}),
        "software": profile.get("software", []),
        "patches": profile.get("patches", []),
        "services": profile.get("services", []),
        "vulnerabilities": enriched_vulns,
        "summary": analysis["summary"]
    }
    
    # Trigger active warnings in background if found on live scan
    counts = analysis["summary"]["counts"]
    if not config.get("simulation_mode") and counts["Active"] > 0:
        if config.get("notifications", {}).get("desktop_enabled"):
            # Get active vulnerability component list
            active_components = [v["component"] for v in enriched_vulns if v.get("status") == "Active"]
            comp_text = active_components[0] if active_components else "Unknown Component"
            if len(active_components) > 1:
                comp_text += f" and {len(active_components) - 1} other(s)"
                
            msg = f"Affected: {comp_text}\nScan Duration: {scan_duration:.2f} seconds\nActive Risks Detected: {counts['Active']}"
            
            # Find highest active severity
            highest_sev = "Low"
            for v in enriched_vulns:
                if v.get("status") == "Active":
                    sev = v.get("cvss_severity", "Low")
                    if sev == "Critical":
                        highest_sev = "Critical"
                        break
                    elif sev == "High":
                        highest_sev = "High"
                    elif sev == "Medium" and highest_sev not in ["Critical", "High"]:
                        highest_sev = "Medium"
                        
            send_desktop_notification("Security Threat Alert", msg, severity=highest_sev)
            
    return jsonify(result)

@app.route('/api/sync', methods=['POST'])
def trigger_sync():
    config = load_config()
    db_path = get_db_path()
    
    # Gather software inventory to sync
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
    
    # Trigger NVD sync
    try:
        added = sync_cves_for_software(db_path, software_list, api_key=api_key, verbose=False)
        return jsonify({"status": "success", "message": f"Sync finished successfully. Added/updated {added} CVE records."})
    except Exception as e:
        return jsonify({"status": "error", "message": f"Sync failed: {str(e)}"}), 500

@app.route('/api/test-email', methods=['POST'])
def test_email():
    config = load_config()
    smtp_settings = config.get("notifications", {}).copy()
    
    # Overwrite password from stored config if placeholder was sent
    req_data = request.json
    req_password = req_data.get("sender_password")
    if req_password and req_password != "********":
        smtp_settings["sender_password"] = req_password
        
    smtp_settings["enabled"] = True # Force enable for test
    
    subject = "WinVulnScope Test Connection Alert"
    html_body = """
    <h2>WinVulnScope Alert System Verified</h2>
    <p>This is a test notification confirming that SMTP email alerts are successfully configured on your target machine.</p>
    <p>Time Sent: """ + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + """</p>
    """
    
    success = send_email_alert(smtp_settings, subject, html_body)
    if success:
        return jsonify({"status": "success", "message": "Test email successfully sent. Please check your inbox."})
    else:
        return jsonify({"status": "error", "message": "Failed to send email. Verify your SMTP settings and credentials."}), 500

@app.route('/api/export', methods=['POST'])
def export_report_file():
    req_data = request.json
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

@app.route('/api/download', methods=['GET'])
def download_file():
    file_path = request.args.get("path")
    if not file_path or not os.path.exists(file_path):
        return "File not found", 404
    return send_file(file_path, as_attachment=True)
