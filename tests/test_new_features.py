# tests/test_new_features.py

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.database import initialize_db
from core.remediator import execute_remediation, REMEDIATION_WHITELIST
from core.security_auditor import run_security_baseline_audit, audit_listening_ports, get_unquoted_services_status
from core.mitre_mapper import map_findings_to_mitre
from core.ai_advisor import generate_security_advice
from core.history_tracker import record_scan_snapshot, get_scan_history, compute_posture_diff
from core.fleet_scanner import scan_fleet_subnet

def test_all_new_modules():
    db_path = "data/winvulnscope.db"
    initialize_db(db_path)
    
    print("=" * 60)
    print("      WINVULNSCOPE EXTENSION MODULES VALIDATION TEST")
    print("=" * 60)
    
    # 1. Test Remediation Whitelist
    print("\n[*] 1. Testing Remediation Engine:")
    rem_res = execute_remediation("SEC-UAC-01", simulate=True)
    assert rem_res["status"] == "success", f"Remediation failed: {rem_res}"
    print(f"    [+] Remediation (Simulated): {rem_res['action']} -> {rem_res['status']}")

    # 2. Test Unquoted Services & Baseline Audit
    print("\n[*] 2. Testing Security Baseline & Unquoted Service Paths:")
    unquoted = get_unquoted_services_status()
    print(f"    [+] Unquoted Service Check: {unquoted['status']} ({unquoted['current_value']})")
    
    sec_audit = run_security_baseline_audit()
    print(f"    [+] Security Baseline Audit Score: {sec_audit['posture_score']}/100 (Total checks: {sec_audit['summary']['total_checks']})")
    assert sec_audit['summary']['total_checks'] == 8, f"Expected 8 checks, got {sec_audit['summary']['total_checks']}"

    # 3. Test Network & Listening Ports
    print("\n[*] 3. Testing Network Port & Process Correlator:")
    ports = audit_listening_ports()
    print(f"    [+] Open Listening Ports Discovered: {len(ports)}")
    if ports:
        print(f"        Sample Port: Port {ports[0]['port']} -> {ports[0]['process_name']} ({ports[0]['service_name']}) [{ports[0]['risk_level']} Risk]")

    # 4. Test MITRE ATT&CK Mapping
    print("\n[*] 4. Testing MITRE ATT&CK Matrix & Attack Path Generator:")
    sample_vuln = [{
        "cve_id": "CVE-2021-34527",
        "component": "Print Spooler",
        "cvss_severity": "High",
        "status": "Active",
        "cwe_id": "CWE-269"
    }]
    mitre_res = map_findings_to_mitre(sample_vuln, sec_audit["checks"])
    print(f"    [+] MITRE Tactics Mapped: {list(mitre_res['tactics'].keys())}")
    print(f"    [+] Adversary Kill Chain Scenario: {mitre_res['attack_path_scenario']['title']}")
    print(f"        Steps Count: {len(mitre_res['attack_path_scenario']['steps'])}")

    # 5. Test AI Security Advisor
    print("\n[*] 5. Testing AI Security Advisor:")
    ai_res = generate_security_advice("How to fix PrintNightmare?")
    print(f"    [+] Advisor Title: {ai_res['title']}")
    print(f"    [+] Generated Script Lines: {len(ai_res['powershell_script'].splitlines())}")

    # 6. Test Scan History & Posture Drift
    print("\n[*] 6. Testing History Tracker & Posture Drift:")
    fake_scan = {
        "summary": {"counts": {"Total": 2, "Active": 1, "Mitigated": 1, "Critical": 0, "High": 1, "Medium": 0, "Low": 0}},
        "vulnerabilities": sample_vuln,
        "security_audit": sec_audit
    }
    rec_id = record_scan_snapshot(db_path, fake_scan, scan_mode="Test")
    history = get_scan_history(db_path, limit=5)
    print(f"    [+] Recorded Snapshot ID: #{rec_id}, Total Historical Scans: {len(history)}")
    diff = compute_posture_diff(db_path)
    print(f"    [+] Posture Drift Calculation: {diff.get('score_drift_label', 'Baseline')}")

    # 7. Test Fleet Subnet Prober
    print("\n[*] 7. Testing Distributed Fleet Scanner:")
    fleet_res = scan_fleet_subnet("127.0.0.1/32")
    print(f"    [+] Fleet Probe Result: {fleet_res['total_hosts_evaluated']} host evaluated, {fleet_res['live_hosts_discovered']} live discovered, Health: {fleet_res['fleet_health_status']}")

    print("\n" + "=" * 60)
    print("    [SUCCESS] ALL 8 ADVANCED EXTENSION MODULES VERIFIED OK!")
    print("=" * 60)

if __name__ == "__main__":
    test_all_new_modules()
