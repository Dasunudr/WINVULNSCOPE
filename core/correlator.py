# core/correlator.py

import re
import os
from core.database import get_connection, query_vulnerabilities_by_product

def parse_version(version_str):
    """Converts a version string into a list of integers for comparison.
    e.g., '116.0.5845.187' -> [116, 0, 5845, 187]
    Non-digit segments are treated as digits if possible, or ignored.
    """
    if not version_str or str(version_str).lower() == 'any':
        return []
    digits = re.findall(r'\d+', str(version_str))
    return [int(x) for x in digits]

def compare_versions(v1, op, v2):
    """Compares two lists of version integers based on the operator.
    Operators: '<', '<=', '>', '>=', '=='
    """
    max_len = max(len(v1), len(v2))
    v1_padded = v1 + [0] * (max_len - len(v1))
    v2_padded = v2 + [0] * (max_len - len(v2))
    
    if op == '==':
        return v1_padded == v2_padded
    elif op == '<':
        return v1_padded < v2_padded
    elif op == '<=':
        return v1_padded <= v2_padded
    elif op == '>':
        return v1_padded > v2_padded
    elif op == '>=':
        return v1_padded >= v2_padded
    return False

def matches_version_constraint(installed_version_str, constraint_str):
    """Checks if an installed version satisfies the NVD-style constraint string.
    e.g., '<6.23' or '>=2.0-beta9,<=2.15.0' or '<=10.0.14393' or 'any'
    """
    if not constraint_str or str(constraint_str).lower() == 'any':
        return True
        
    installed_v = parse_version(installed_version_str)
    if not installed_v:
        return False
        
    parts = constraint_str.split(',')
    
    for part in parts:
        part = part.strip()
        match = re.match(r'^(<=|>=|<|>|==)?\s*(.*)$', part)
        if not match:
            continue
        op, constraint_v_str = match.groups()
        if not op:
            op = '=='
            
        constraint_v = parse_version(constraint_v_str)
        if not compare_versions(installed_v, op, constraint_v):
            return False
            
    return True

def normalize_product_name(name):
    """Normalizes software/product names for canonical database matching."""
    if not name:
        return ""
    name_lower = name.lower()

    # Canonical aliases for common ecosystem packages
    if "7-zip" in name_lower or "7zip" in name_lower:
        return "7zip"
    if "winrar" in name_lower:
        return "winrar"
    if "chrome" in name_lower:
        return "google_chrome"
    if "log4j" in name_lower:
        return "apache_log4j"
    if "microsoft 365" in name_lower or "office 365" in name_lower or "microsoft office" in name_lower:
        return "microsoft_365"
    if "onedrive" in name_lower:
        return "microsoft_onedrive"

    name_clean = name_lower.replace("rarlab ", "")
    name_clean = name_clean.replace("corporation", "").replace("inc.", "").replace("ltd.", "")
    name_clean = re.sub(r'[\s\-]+', '_', name_clean)
    name_clean = re.sub(r'[^a-z0-9_]', '', name_clean)
    return name_clean.strip('_')

def check_patch_mitigation(cve_id, installed_patches, mitigations):
    """Checks if any installed patch (hotfix KB) mitigates the vulnerability."""
    kb_pattern = re.compile(r'KB\d+', re.IGNORECASE)
    required_kbs = []
    
    for mit in mitigations:
        if mit.get("cve_id") == cve_id:
            found_kbs = kb_pattern.findall(mit.get("guidance", ""))
            required_kbs.extend([kb.upper() for kb in found_kbs])
            
    if not required_kbs:
        return False, None
        
    installed_kb_ids = {patch["id"].upper() for patch in installed_patches if patch.get("id")}
    for kb in required_kbs:
        if kb in installed_kb_ids:
            return True, kb
            
    return False, None

def correlate_system_profile(db_path, profile):
    """Correlates the system profile (OS, software, patches, services) with SQLite DB.
    Returns a list of detected vulnerabilities.
    """
    vulnerabilities = []
    
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM mitigations")
    all_mitigations = [dict(row) for row in cursor.fetchall()]
    conn.close()

    # 1. Correlate Operating System
    os_info = profile.get("os", {})
    os_version = os_info.get("version", "")
    os_build = os_info.get("build", "")
    
    os_cves = query_vulnerabilities_by_product(db_path, "windows_os")
    for cve in os_cves:
        if matches_version_constraint(os_version, cve["affected_version"]) or \
           (os_build and matches_version_constraint(os_build, cve["affected_version"])):
            
            is_mitigated, active_kb = check_patch_mitigation(cve["id"], profile.get("patches", []), all_mitigations)
            
            vulnerabilities.append({
                "cve_id": cve["id"],
                "description": cve["description"],
                "cvss_score": cve["cvss_score"],
                "cvss_severity": cve["cvss_severity"],
                "cwe_id": cve["cwe_id"],
                "component": "Operating System",
                "installed_version": f"{os_info.get('os_name', 'Windows')} (Build {os_build})",
                "status": "Mitigated" if is_mitigated else "Active",
                "mitigated_by": active_kb
            })

    # 2. Correlate Installed Software
    for app in profile.get("software", []):
        normalized_name = normalize_product_name(app["name"])
        if not normalized_name:
            continue

        matched_cves = query_vulnerabilities_by_product(db_path, normalized_name)
        
        if not matched_cves and app.get("publisher"):
            normalized_publisher = normalize_product_name(app["publisher"])
            matched_cves = query_vulnerabilities_by_product(db_path, f"{normalized_publisher}_{normalized_name}")
            
        for cve in matched_cves:
            if matches_version_constraint(app["version"], cve["affected_version"]):
                is_mitigated, active_kb = check_patch_mitigation(cve["id"], profile.get("patches", []), all_mitigations)
                
                vulnerabilities.append({
                    "cve_id": cve["id"],
                    "description": cve["description"],
                    "cvss_score": cve["cvss_score"],
                    "cvss_severity": cve["cvss_severity"],
                    "cwe_id": cve["cwe_id"],
                    "component": app["name"],
                    "installed_version": app["version"],
                    "status": "Mitigated" if is_mitigated else "Active",
                    "mitigated_by": active_kb
                })

    # 3. Correlate Running Services
    running_services_names = {svc["name"].lower() for svc in profile.get("services", []) if svc.get("name")}
    
    # Print Spooler check (CVE-2021-34527)
    if "spooler" in running_services_names:
        spooler_cves = query_vulnerabilities_by_product(db_path, "windows_spooler_service")
        for cve in spooler_cves:
            is_mitigated, active_kb = check_patch_mitigation(cve["id"], profile.get("patches", []), all_mitigations)
            vulnerabilities.append({
                "cve_id": cve["id"],
                "description": cve["description"],
                "cvss_score": cve["cvss_score"],
                "cvss_severity": cve["cvss_severity"],
                "cwe_id": cve["cwe_id"],
                "component": "Print Spooler Service",
                "installed_version": "Running",
                "status": "Mitigated" if is_mitigated else "Active",
                "mitigated_by": active_kb
            })
            
    # Message Queuing MSMQ check (CVE-2023-21554)
    if "msmq" in running_services_names:
        msmq_cves = query_vulnerabilities_by_product(db_path, "msmq_service")
        for cve in msmq_cves:
            is_mitigated, active_kb = check_patch_mitigation(cve["id"], profile.get("patches", []), all_mitigations)
            vulnerabilities.append({
                "cve_id": cve["id"],
                "description": cve["description"],
                "cvss_score": cve["cvss_score"],
                "cvss_severity": cve["cvss_severity"],
                "cwe_id": cve["cwe_id"],
                "component": "MSMQ Service",
                "installed_version": "Running",
                "status": "Mitigated" if is_mitigated else "Active",
                "mitigated_by": active_kb
            })

    # Deduplicate records
    seen_vulns = set()
    unique_vulnerabilities = []
    for v in vulnerabilities:
        key = (v["cve_id"], v["component"], v["installed_version"])
        if key not in seen_vulns:
            seen_vulns.add(key)
            unique_vulnerabilities.append(v)
            
    return unique_vulnerabilities
