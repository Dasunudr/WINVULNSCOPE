# core/scheduler.py

import os
import json
import time
import threading
from datetime import datetime

from core.database import initialize_db
from core.enumerator import run_system_enumeration
from core.correlator import correlate_system_profile
from core.analyzer import analyze_vulnerabilities
from core.mitigation import enrich_vulns_with_mitigations
from core.reporter import generate_pdf_report
import sys

if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEFAULT_CONFIG_PATH = os.path.join(BASE_DIR, "data", "config.json")
DEFAULT_HISTORY_PATH = os.path.join(BASE_DIR, "data", "alert_history.json")

DEFAULT_CONFIG = {
    "simulation_mode": False,
    "mock_file_path": "tests/mock_system.json",
    "export_dir": "reports",
    "nvd_api_key": "",
    "notifications": {
        "desktop_enabled": True,
        "email_enabled": False,
        "smtp_server": "smtp.gmail.com",
        "smtp_port": 587,
        "sender_email": "",
        "sender_password": "",
        "receiver_email": ""
    },
    "background_scan": {
        "enabled": False,
        "interval_minutes": 2,
        "daily_report_enabled": False,
        "daily_report_time": "18:00"
    },
    "ai_advisor": {
        "provider": "auto",
        "api_key": "",
        "model": "gemini-1.5-flash",
        "custom_endpoint": ""
    }
}

def load_config(config_path=DEFAULT_CONFIG_PATH):
    """Loads the settings configuration, initializing defaults if missing."""
    if not os.path.exists(config_path):
        os.makedirs(os.path.dirname(config_path), exist_ok=True)
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_CONFIG, f, indent=4)
        return DEFAULT_CONFIG
        
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            config = json.load(f)
            # Ensure nested keys are present
            for key, val in DEFAULT_CONFIG.items():
                if key not in config:
                    config[key] = val
                elif isinstance(val, dict):
                    for subkey, subval in val.items():
                        if subkey not in config[key]:
                            config[key][subkey] = subval
            return config
    except Exception:
        return DEFAULT_CONFIG

def save_config(config_data, config_path=DEFAULT_CONFIG_PATH):
    """Saves settings configuration to the local JSON file."""
    os.makedirs(os.path.dirname(config_path), exist_ok=True)
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config_data, f, indent=4)

def load_alert_history(history_path=DEFAULT_HISTORY_PATH):
    """Loads the alert history and rate-limiting states."""
    if not os.path.exists(history_path):
        history = {
            "last_alert_time": {"Critical": 0.0, "High": 0.0, "Medium": 0.0, "Low": 0.0},
            "last_threshold_alert_time": 0.0,
            "alert_counts_today": {"date": "", "Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            "last_seen_cves": []
        }
        os.makedirs(os.path.dirname(history_path), exist_ok=True)
        with open(history_path, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=4)
        return history

    try:
        with open(history_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {
            "last_alert_time": {"Critical": 0.0, "High": 0.0, "Medium": 0.0, "Low": 0.0},
            "last_threshold_alert_time": 0.0,
            "alert_counts_today": {"date": "", "Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            "last_seen_cves": []
        }

def save_alert_history(history_data, history_path=DEFAULT_HISTORY_PATH):
    """Saves the alert history state file."""
    os.makedirs(os.path.dirname(history_path), exist_ok=True)
    with open(history_path, "w", encoding="utf-8") as f:
        json.dump(history_data, f, indent=4)

class BackgroundScheduler(threading.Thread):
    def __init__(self, db_path, config_path=DEFAULT_CONFIG_PATH):
        super().__init__()
        self.db_path = db_path
        self.config_path = config_path
        self.stop_event = threading.Event()
        self.daemon = True
        
        self.last_scan_time = 0
        self.last_daily_report_date = None

    def stop(self):
        """Signals the thread to terminate."""
        self.stop_event.set()

    def run(self):
        print("[*] WinVulnScope Background Scheduler thread started.")
        
        while not self.stop_event.is_set():
            config = load_config(self.config_path)
            bg_settings = config.get("background_scan", {})
            
            if bg_settings.get("enabled"):
                now = datetime.now()
                current_date = now.strftime("%Y-%m-%d")
                current_time_str = now.strftime("%H:%M")
                
                # 1. Check if Daily Report is scheduled and due
                if bg_settings.get("daily_report_enabled"):
                    target_time = bg_settings.get("daily_report_time", "18:00")
                    if current_time_str == target_time and self.last_daily_report_date != current_date:
                        print(f"[*] Scheduler: Daily report is due ({target_time}). Starting scan...")
                        self.execute_daily_report_scan(config)
                        self.last_daily_report_date = current_date
                
                # 2. Check if periodic background scan interval has elapsed
                interval_seconds = bg_settings.get("interval_minutes", 2) * 60
                time_elapsed = time.time() - self.last_scan_time
                if self.last_scan_time == 0 or time_elapsed >= interval_seconds:
                    print(f"[*] Scheduler: Periodic scan is due (interval: {bg_settings.get('interval_minutes')}m). Starting scan...")
                    self.execute_periodic_scan(config)
                    self.last_scan_time = time.time()
            
            # Poll every 15 seconds
            self.stop_event.wait(15)
            
        print("[*] WinVulnScope Background Scheduler thread stopped.")

    def execute_periodic_scan(self, config):
        """Performs a background scan, calculating risk scores and rate-limiting alerts by severity."""
        try:
            import time
            start_time = time.time()
            profile = self.get_profile(config)
            raw_vulns = correlate_system_profile(self.db_path, profile)
            analysis = analyze_vulnerabilities(self.db_path, raw_vulns)
            scan_duration = time.time() - start_time
            
            summary = analysis["summary"]
            counts = summary["counts"]
            active_vulns = [v for v in analysis.get("items", []) if v.get("status") == "Active"]
            
            # 1. Calculate Weighted Risk Score
            # Weights: Critical = 5, High = 3, Medium = 2.5, Low = 2
            critical_count = counts.get("Critical", 0)
            high_count = counts.get("High", 0)
            medium_count = counts.get("Medium", 0)
            low_count = counts.get("Low", 0)
            
            total_risk_score = (critical_count * 5) + (high_count * 3) + (medium_count * 2.5) + (low_count * 2)
            
            if counts["Active"] > 0:
                active_cve_ids = sorted([v.get("cve_id") for v in active_vulns if v.get("cve_id")])
                comp_names = [v.get("component") for v in active_vulns]
                comp_text = comp_names[0] if comp_names else "System Components"
                if len(comp_names) > 1:
                    comp_text += f" and {len(comp_names) - 1} other(s)"
                
                # Load alert history state
                history = load_alert_history()
                now_ts = time.time()
                current_date = datetime.now().strftime("%Y-%m-%d")
                
                # Check for daily count resets
                if history["alert_counts_today"].get("date") != current_date:
                    history["alert_counts_today"] = {
                        "date": current_date,
                        "Critical": 0,
                        "High": 0,
                        "Medium": 0,
                        "Low": 0
                    }
                
                # Check if the active vulnerabilities have changed
                cves_changed = set(active_cve_ids) != set(history.get("last_seen_cves", []))
                if cves_changed:
                    # Reset spacing locks & counters to notify immediately on new threats
                    history["last_alert_time"] = {"Critical": 0.0, "High": 0.0, "Medium": 0.0, "Low": 0.0}
                    history["alert_counts_today"]["Critical"] = 0
                    history["alert_counts_today"]["High"] = 0
                    history["alert_counts_today"]["Medium"] = 0
                    history["alert_counts_today"]["Low"] = 0
                    history["last_seen_cves"] = active_cve_ids
                
                # 2. Risk Score Threshold Alarms
                threshold_triggered = False
                if total_risk_score >= 10:
                    # Notify immediately / every 10 minutes if max risk score threshold reached
                    if now_ts - history.get("last_threshold_alert_time", 0.0) >= 600:
                        msg = f"🚨 MAXIMUM RISK SCORE REACHED: {total_risk_score} (Max Limit: 10)\nAffected: {comp_text}\nScan manually immediately!"
                        send_desktop_notification("CRITICAL DANGER", msg, severity="Critical")
                        history["last_threshold_alert_time"] = now_ts
                        threshold_triggered = True
                elif total_risk_score > 8:
                    # Notify immediately / every 10 minutes if risk exceeds 8
                    if now_ts - history.get("last_threshold_alert_time", 0.0) >= 600:
                        msg = f"⚠️ HIGH RISK THRESHOLD: Risk Score is {total_risk_score} (Exceeds Limit: 8)\nAffected: {comp_text}\nScan your PC manually."
                        send_desktop_notification("RISK WARNING", msg, severity="High")
                        history["last_threshold_alert_time"] = now_ts
                        threshold_triggered = True
                
                # 3. Standard Severity Rate-Limiting Alerts (if threshold alarm didn't trigger)
                if not threshold_triggered:
                    # Find highest active severity
                    highest_sev = "Low"
                    for v in active_vulns:
                        sev = v.get("cvss_severity", "Low")
                        if sev == "Critical":
                            highest_sev = "Critical"
                            break
                        elif sev == "High":
                            highest_sev = "High"
                        elif sev == "Medium" and highest_sev not in ["Critical", "High"]:
                            highest_sev = "Medium"
                    
                    # Define spacing limits and daily caps per severity
                    # Critical: 5 times / day, 10 min spacing
                    # High: 4 times / day, 15 min spacing
                    # Medium: 3 times / day, 30 min spacing
                    # Low: 2 times / day, 60 min spacing
                    rules = {
                        "Critical": {"spacing": 600, "cap": 5},
                        "High": {"spacing": 900, "cap": 4},
                        "Medium": {"spacing": 1800, "cap": 3},
                        "Low": {"spacing": 3600, "cap": 2}
                    }
                    
                    rule = rules.get(highest_sev, {"spacing": 3600, "cap": 2})
                    last_alert = history["last_alert_time"].get(highest_sev, 0.0)
                    today_count = history["alert_counts_today"].get(highest_sev, 0)
                    
                    # Check spacing and cap constraints
                    if (now_ts - last_alert >= rule["spacing"]) and (today_count < rule["cap"]):
                        msg = f"Affected: {comp_text}\nScan Duration: {scan_duration:.2f}s\nActive Risks: {counts['Active']} (Total Risk Score: {total_risk_score})"
                        
                        if config.get("notifications", {}).get("desktop_enabled"):
                            send_desktop_notification("Security Alert", msg, severity=highest_sev)
                        
                        # Update history
                        history["last_alert_time"][highest_sev] = now_ts
                        history["alert_counts_today"][highest_sev] = today_count + 1
                
                # Save updated alert history states
                save_alert_history(history)
                
                # Trigger Email Alert (Unchanged background logic, handles separately if enabled)
                if config.get("notifications", {}).get("email_enabled") and not threshold_triggered:
                    email_body = f"""
                    <h2>WinVulnScope Background Alert</h2>
                    <p>An automated background check has identified active security risks on your target PC.</p>
                    <ul>
                        <li><b>Total Active Risks:</b> {counts['Active']}</li>
                        <li><b>Total Risk Score:</b> {total_risk_score}</li>
                        <li><b>Critical Severity:</b> {counts['Critical']}</li>
                        <li><b>High Severity:</b> {counts['High']}</li>
                    </ul>
                    <p>Please open your WinVulnScope web dashboard at http://localhost:5000/ to view detailed CWE root causes and mitigation advisories.</p>
                    """
                    send_email_alert(
                        config.get("notifications"),
                        f"WinVulnScope Warning: {counts['Active']} Security Vulnerabilities Detected",
                        email_body
                    )
        except Exception as e:
            print(f"[-] Background scheduler periodic scan failed: {e}")

    def execute_daily_report_scan(self, config):
        """Runs daily audit scan, generates PDF, and emails report to recipient."""
        try:
            profile = self.get_profile(config)
            raw_vulns = correlate_system_profile(self.db_path, profile)
            analysis = analyze_vulnerabilities(self.db_path, raw_vulns)
            enriched_vulns = enrich_vulns_with_mitigations(self.db_path, analysis["items"])
            
            # Generate PDF Report
            export_dir = config.get("export_dir", "reports")
            if not os.path.isabs(export_dir):
                proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                export_dir = os.path.join(proj_root, export_dir)
                
            os.makedirs(export_dir, exist_ok=True)
            pdf_path = os.path.join(export_dir, f"daily_report_{datetime.now().strftime('%Y%m%d')}.pdf")
            
            report_data = {
                "os": profile.get("os", {}),
                "software": profile.get("software", []),
                "vulnerabilities": enriched_vulns,
                "summary": analysis["summary"]
            }
            generate_pdf_report(report_data, pdf_path)
            
            # Email Report Attachment
            if config.get("notifications", {}).get("email_enabled"):
                email_body = f"""
                <h2>WinVulnScope Daily Audit Summary</h2>
                <p>Please find attached the daily vulnerability assessment PDF report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}.</p>
                <p>This automated check analyzed OS build specifications, registry listings, hotfixes, and active service configurations.</p>
                """
                send_email_alert(
                    config.get("notifications"),
                    f"WinVulnScope Daily PDF Security Report - {datetime.now().strftime('%Y-%m-%d')}",
                    email_body,
                    attachment_path=pdf_path
                )
        except Exception as e:
            print(f"[-] Background scheduler daily report failed: {e}")

    def get_profile(self, config):
        """Retrieves system inventory (live or simulated based on configuration)."""
        if config.get("simulation_mode"):
            mock_path = config.get("mock_file_path", "tests/mock_system.json")
            if not os.path.isabs(mock_path):
                proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                mock_path = os.path.join(proj_root, mock_path)
                
            with open(mock_path, "r", encoding="utf-8") as f:
                return json.load(f)
        else:
            return run_system_enumeration()
