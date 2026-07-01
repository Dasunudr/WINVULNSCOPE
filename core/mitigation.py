# core/mitigation.py

from core.database import get_mitigations

def get_remediation_guidance(db_path, cve_id, cwe_id):
    """Retrieves mitigation instructions matching a CVE, with fallback to CWE-level guidance."""
    # Try fetching mitigations linked to either the CVE or the CWE
    mitigations = get_mitigations(db_path, cve_id=cve_id, cwe_id=cwe_id)
    
    # Separate CVE-specific mitigations and CWE-specific/generic ones
    cve_specific = [m for m in mitigations if m.get("cve_id") == cve_id]
    cwe_generic = [m for m in mitigations if m.get("cwe_id") == cwe_id and not m.get("cve_id")]
    
    results = []
    
    if cve_specific:
        for mit in cve_specific:
            results.append({
                "source": mit["source"],
                "guidance": mit["guidance"],
                "reference_url": mit["reference_url"],
                "type": "CVE-specific patch/fix"
            })
            
    if cwe_generic:
        for mit in cwe_generic:
            results.append({
                "source": mit["source"],
                "guidance": mit["guidance"],
                "reference_url": mit["reference_url"],
                "type": "CWE weakness mitigation"
            })
            
    # Default fallback if nothing was found in the database
    if not results:
        results.append({
            "source": "WinVulnScope Hardening Engine",
            "guidance": f"Update the affected component to the latest stable version immediately. Review application configurations to ensure strict privilege boundaries. For system-level components, check Microsoft Update Catalog for KB hotfixes matching {cve_id if cve_id else cwe_id}.",
            "reference_url": "https://catalog.update.microsoft.com/",
            "type": "General Hardening Guidance"
        })
        
    return results

def enrich_vulns_with_mitigations(db_path, analyzed_vulns_list):
    """Iterates through analyzed vulnerabilities and appends mitigation strategies directly to each item."""
    enriched = []
    for item in analyzed_vulns_list:
        cve_id = item.get("cve_id")
        cwe_id = item.get("cwe_id")
        
        item_copy = item.copy()
        item_copy["mitigations"] = get_remediation_guidance(db_path, cve_id, cwe_id)
        enriched.append(item_copy)
    return enriched
