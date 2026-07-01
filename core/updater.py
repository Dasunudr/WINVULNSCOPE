# core/updater.py

import requests
import time
import urllib.parse
from core.database import add_or_update_cve, get_connection

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def sync_cves_for_software(db_path, software_list, api_key=None, verbose=True):
    """Queries the NVD API for each software in the list and updates the local SQLite DB.
    Uses rate limiting (6 seconds sleep without API key, 1 second with API key).
    """
    headers = {}
    if api_key:
        headers["apiKey"] = api_key
        delay = 1.0
    else:
        delay = 6.0 # NVD rate limit is strict (5 requests per 30 seconds without key)

    if verbose:
        print(f"[*] Starting NVD synchronization for {len(software_list)} products...")
        if not api_key:
            print("[!] No NVD API key provided. Using a 6-second rate limit delay between queries.")
            
    success_count = 0
    cve_added_count = 0
    
    # We clean and take unique names to query NVD
    query_names = set()
    for sw in software_list:
        # Simple name filters to avoid broad keywords like 'Microsoft' or 'Adobe' alone
        name = sw["name"]
        # Skip generic names
        if len(name.strip()) < 3 or name.lower() in ["windows", "system", "intel", "amd", "nvidia"]:
            continue
        # Extract first 2 words for NVD search to get relevant matches
        words = name.split()
        search_term = " ".join(words[:2])
        query_names.add(search_term)
        
    for idx, term in enumerate(query_names):
        if verbose:
            print(f"[*] [{idx+1}/{len(query_names)}] Querying NVD for: '{term}'...")
            
        try:
            # Query NVD API v2 using keywordSearch
            encoded_term = urllib.parse.quote(term)
            url = f"{NVD_API_URL}?keywordSearch={encoded_term}&resultsPerPage=5"
            
            response = requests.get(url, headers=headers, timeout=15)
            
            if response.status_code == 200:
                data = response.json()
                vulns = data.get("vulnerabilities", [])
                
                if verbose:
                    print(f"    [+] Found {len(vulns)} vulnerability records on NVD.")
                    
                for item in vulns:
                    cve_obj = item.get("cve", {})
                    cve_id = cve_obj.get("id")
                    
                    # Extract English description
                    desc = ""
                    for d in cve_obj.get("descriptions", []):
                        if d.get("lang") == "en":
                            desc = d.get("value", "")
                            break
                            
                    # Extract CVSS v3.1 details
                    cvss_score = 5.0 # Default
                    cvss_severity = "Medium"
                    
                    metrics = cve_obj.get("metrics", {})
                    cvss_v31 = metrics.get("cvssMetricV31", [])
                    if cvss_v31:
                        metric_data = cvss_v31[0].get("cvssData", {})
                        cvss_score = metric_data.get("baseScore", cvss_score)
                        cvss_severity = metric_data.get("baseSeverity", cvss_severity).capitalize()
                    else:
                        # Fallback to CVSS v3.0
                        cvss_v30 = metrics.get("cvssMetricV30", [])
                        if cvss_v30:
                            metric_data = cvss_v30[0].get("cvssData", {})
                            cvss_score = metric_data.get("baseScore", cvss_score)
                            cvss_severity = metric_data.get("baseSeverity", cvss_severity).capitalize()
                            
                    # Extract CWE mapping
                    cwe_id = None
                    weaknesses = cve_obj.get("weaknesses", [])
                    if weaknesses:
                        for w in weaknesses:
                            for desc_item in w.get("description", []):
                                if desc_item.get("lang") == "en" and desc_item.get("value", "").startswith("CWE-"):
                                    cwe_id = desc_item.get("value")
                                    break
                            if cwe_id:
                                break
                                
                    # Prepare CVE details for local database insert
                    cve_record = {
                        "id": cve_id,
                        "description": desc,
                        "cvss_score": cvss_score,
                        "cvss_severity": cvss_severity,
                        "cwe_id": cwe_id,
                        "affected_product": term.lower().replace(" ", "_"),
                        "affected_version": "any", # Since keyword matches, treat version checking loosely or adapt
                        "mitigation": {
                            "source": "NVD Synchronized Advisory",
                            "guidance": "Upgrade this software to the latest version immediately or consult the vendor advisory page for updates.",
                            "reference_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                        }
                    }
                    
                    add_or_update_cve(db_path, cve_record)
                    cve_added_count += 1
                    
                success_count += 1
            elif response.status_code == 403:
                if verbose:
                    print("    [-] ERROR: Rate limited by NVD (403 Forbidden). Try again later or use an API key.")
                # Increment delay temporarily on rate limits
                time.sleep(delay * 2)
            else:
                if verbose:
                    print(f"    [-] ERROR: NVD API returned HTTP {response.status_code}")
                    
        except Exception as e:
            if verbose:
                print(f"    [-] ERROR: Request failed: {e}")
                
        # Enforce rate limit delay
        time.sleep(delay)
        
    if verbose:
        print(f"[+] Sync finished. Successfully queried NVD for {success_count} terms. Added/updated {cve_added_count} CVEs locally.")
        
    return cve_added_count
