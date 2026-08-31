# core/history_tracker.py

import json
import sqlite3
from datetime import datetime
from core.database import get_connection

def record_scan_snapshot(db_path, scan_result, scan_mode="Live"):
    """Records a complete scan snapshot into the SQLite scan_history table."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    
    summary = scan_result.get("summary", {})
    counts = summary.get("counts", {})
    sec_audit = scan_result.get("security_audit", {})
    posture_score = sec_audit.get("posture_score", 100.0)
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    cursor.execute("""
    INSERT INTO scan_history (
        timestamp, scan_mode, total_vulns, active_vulns, mitigated_vulns,
        critical_count, high_count, medium_count, low_count, posture_score, raw_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        timestamp,
        scan_mode,
        counts.get("Total", 0),
        counts.get("Active", 0),
        counts.get("Mitigated", 0),
        counts.get("Critical", 0),
        counts.get("High", 0),
        counts.get("Medium", 0),
        counts.get("Low", 0),
        posture_score,
        json.dumps(scan_result)
    ))
    
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    return scan_id

def get_scan_history(db_path, limit=20):
    """Retrieves recent scan history summaries with trend metrics."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    
    cursor.execute("""
    SELECT id, timestamp, scan_mode, total_vulns, active_vulns, mitigated_vulns,
           critical_count, high_count, medium_count, low_count, posture_score
    FROM scan_history
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))
    
    rows = cursor.fetchall()
    conn.close()
    
    history = [dict(row) for row in rows]
    return history

def compute_posture_diff(db_path):
    """Computes differences between the most recent scan and the preceding scan."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    
    cursor.execute("SELECT id, timestamp, posture_score, raw_json FROM scan_history ORDER BY id DESC LIMIT 2")
    rows = cursor.fetchall()
    conn.close()
    
    if len(rows) < 2:
        return {
            "has_diff": False,
            "message": "At least 2 historical scans are required to compute posture drift."
        }
        
    latest_row = dict(rows[0])
    previous_row = dict(rows[1])
    
    latest_data = json.loads(latest_row["raw_json"])
    previous_data = json.loads(previous_row["raw_json"])
    
    latest_vulns = set(v["cve_id"] for v in latest_data.get("vulnerabilities", []) if v.get("status") == "Active")
    previous_vulns = set(v["cve_id"] for v in previous_data.get("vulnerabilities", []) if v.get("status") == "Active")
    
    resolved_cves = list(previous_vulns - latest_vulns)
    new_cves = list(latest_vulns - previous_vulns)
    
    score_delta = round(latest_row["posture_score"] - previous_row["posture_score"], 1)
    
    return {
        "has_diff": True,
        "latest_scan_time": latest_row["timestamp"],
        "previous_scan_time": previous_row["timestamp"],
        "latest_posture_score": latest_row["posture_score"],
        "previous_posture_score": previous_row["posture_score"],
        "score_delta": score_delta,
        "score_drift_label": f"{'+' if score_delta >= 0 else ''}{score_delta}%",
        "resolved_cves": resolved_cves,
        "new_cves": new_cves
    }
