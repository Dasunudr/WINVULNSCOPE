# ui/cli.py

import os
import sys
import json
from datetime import datetime

from core.database import initialize_db
from core.enumerator import run_system_enumeration
from core.correlator import correlate_system_profile
from core.analyzer import analyze_vulnerabilities
from core.mitigation import enrich_vulns_with_mitigations
from core.reporter import generate_json_report, generate_html_report, generate_pdf_report
from core.updater import sync_cves_for_software

# ANSI Colors
CLR_RESET = "\033[0m"
CLR_BOLD = "\033[1m"
CLR_RED = "\033[91m"
CLR_ORANGE = "\033[38;5;208m"
CLR_YELLOW = "\033[93m"
CLR_BLUE = "\033[94m"
CLR_GREEN = "\033[92m"
CLR_CYAN = "\033[96m"
CLR_MUTED = "\033[90m"

def get_severity_color(severity, status="Active"):
    if status == "Mitigated":
        return CLR_GREEN
    if severity == "Critical":
        return CLR_RED
    if severity == "High":
        return CLR_ORANGE
    if severity == "Medium":
        return CLR_YELLOW
    if severity == "Low":
        return CLR_BLUE
    return CLR_RESET

def print_banner():
    banner = f"""
{CLR_CYAN}================================================================================
  __      __.__       ____   ____      .__         _________                             
 /  \    /  \__| ____ \   \ /   /_ __  |  |   ____/   _____/ ____  ____ ______   ____    
 \   \/\/   /  |/    \ \   Y   /  |  \ |  |  /  _ \_____  \_/ ____/  _ \\\\____ \_/ __ \\   
  \        /|  |   |  \ \     /|  |  / |  |_*(  <_> )        \  \__(  <_> )  |_> >  ___/   
   \__/\  / |__|___|  /  \___/ |____/  |____/\____/_______  /\___  >____/|   __/ \___  >  
        \/          \/                                    \/     \/      |__|        \/   
                      Explainable Vulnerability Assessment
================================================================================{CLR_RESET}
"""
    print(banner)

def run_cli_scan(db_path, simulate_path=None, output_dir=None, api_sync=False, api_key=None):
    print_banner()
    
    # 1. Initialize local DB
    if not os.path.exists(db_path):
        print(f"[*] Initializing SQLite database at {db_path}...")
    initialize_db(db_path)
    
    # 2. Get Profile
    profile = {}
    if simulate_path:
        print(f"[*] Simulation Mode: Loading mock system profile from '{simulate_path}'...")
        if not os.path.exists(simulate_path):
            print(f"{CLR_RED}[-] ERROR: Simulation file '{simulate_path}' not found.{CLR_RESET}")
            return
        with open(simulate_path, "r", encoding="utf-8") as f:
            profile = json.load(f)
    else:
        print("[*] Enumerating local system components (Registry, WMI, OS build)...")
        profile = run_system_enumeration()
        
    # Display System Profile Summary
    os_info = profile.get("os", {})
    print(f"\n{CLR_BOLD}--- Target System Profile ---{CLR_RESET}")
    print(f"OS:           {os_info.get('os_name')} ({os_info.get('architecture')})")
    print(f"OS Version:   {os_info.get('version')} (Build {os_info.get('build')})")
    print(f"Software:     {len(profile.get('software', []))} installed packages detected")
    print(f"Patches:      {len(profile.get('patches', []))} hotfixes applied")
    print(f"Services:     {len(profile.get('services', []))} active running services")
    print("-----------------------------\n")
    
    # 3. Synchronize with NVD API if requested
    if api_sync:
        print("[*] User-initiated NVD API sync triggered...")
        software_to_sync = profile.get("software", [])
        sync_cves_for_software(db_path, software_to_sync, api_key=api_key)
        print("[+] Sync complete. Continuing scan with updated cache.")
    
    # 4. Correlation
    print("[*] Running vulnerability correlation engine...")
    vulnerabilities = correlate_system_profile(db_path, profile)
    
    # 5. Analysis
    analysis = analyze_vulnerabilities(db_path, vulnerabilities)
    enriched_vulns = enrich_vulns_with_mitigations(db_path, analysis["items"])
    
    # 6. Report summary
    summary = analysis["summary"]
    counts = summary["counts"]
    
    print(f"{CLR_BOLD}--- Scan Summary ---{CLR_RESET}")
    print(f"Total Vulnerabilities Identified: {counts['Total']}")
    print(f"  - Active:                       {counts['Active']}")
    print(f"  - Mitigated:                    {counts['Mitigated']}")
    print(f"Active Severity Distribution:")
    print(f"  - {CLR_RED}Critical:                     {counts['Critical']}{CLR_RESET}")
    print(f"  - {CLR_ORANGE}High:                         {counts['High']}{CLR_RESET}")
    print(f"  - {CLR_YELLOW}Medium:                       {counts['Medium']}{CLR_RESET}")
    print(f"  - {CLR_BLUE}Low:                          {counts['Low']}{CLR_RESET}")
    print("--------------------\n")
    
    # 7. Detailed Vulns with CWE Root Causes
    if enriched_vulns:
        print(f"{CLR_BOLD}--- Detailed Findings ---{CLR_RESET}")
        for idx, vuln in enumerate(enriched_vulns):
            cve_id = vuln["cve_id"]
            sev = vuln["cvss_severity"]
            score = vuln["cvss_score"]
            status = vuln["status"]
            component = vuln["component"]
            version = vuln["installed_version"]
            
            color = get_severity_color(sev, status)
            status_lbl = f" [{status}]" if status == "Active" else f" [{status} via KB {vuln['mitigated_by']}]"
            
            print(f"\n{CLR_BOLD}{idx+1}. {color}{cve_id}{CLR_RESET} ({color}{sev} - Score {score}{CLR_RESET}){color}{status_lbl}{CLR_RESET}")
            print(f"   {CLR_MUTED}Affected Component: {component} (Version: {version}){CLR_RESET}")
            print(f"   Description: {vuln['description']}")
            
            # Explainable CWE details
            print(f"   {CLR_CYAN}Root Cause Weakness:{CLR_RESET} {vuln.get('cwe_id')} - {vuln.get('cwe_name')}")
            print(f"   Category Description: {vuln.get('cwe_description')}")
            if vuln.get('cwe_educational_notes'):
                print(f"   {CLR_MUTED}Educational Note: {vuln['cwe_educational_notes']}{CLR_RESET}")
                
            # Actionable Mitigations
            print(f"   {CLR_GREEN}Mitigation Steps:{CLR_RESET}")
            for m in vuln.get("mitigations", []):
                print(f"     [+] {m['guidance']} (Source: {m['source']})")
                if m.get("reference_url"):
                    print(f"         Advisory: {m['reference_url']}")
        print("-------------------------\n")
    else:
        print(f"{CLR_GREEN}[+] Congratulations! No vulnerabilities detected.{CLR_RESET}\n")

    # 8. Report Generation
    if not output_dir:
        output_dir = os.getcwd()
        
    os.makedirs(output_dir, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join(output_dir, f"report_{timestamp}.json")
    html_path = os.path.join(output_dir, f"report_{timestamp}.html")
    pdf_path = os.path.join(output_dir, f"report_{timestamp}.pdf")
    
    # Bundle data for report
    report_data = {
        "os": os_info,
        "software": profile.get("software", []),
        "vulnerabilities": enriched_vulns,
        "summary": summary
    }
    
    print(f"[*] Exporting reports to '{output_dir}'...")
    generate_json_report(report_data, json_path)
    print(f"  - JSON Report: {json_path}")
    
    generate_html_report(report_data, html_path)
    print(f"  - HTML Dashboard: {html_path}")
    
    try:
        generate_pdf_report(report_data, pdf_path)
        print(f"  - PDF Report: {pdf_path}")
    except Exception as e:
        print(f"  - [!] Failed to generate PDF: {e}")
        
    print(f"\n{CLR_GREEN}[+] Assessment complete.{CLR_RESET}")
