# core/analyzer.py

from core.database import get_cwe

def analyze_vulnerabilities(db_path, vulnerabilities):
    """Enriches detected vulnerabilities with CWE details and computes statistics.
    Returns a dictionary with 'items' (enriched list) and 'summary' statistics.
    """
    enriched_vulns = []
    
    # Severity counters
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Total": len(vulnerabilities),
        "Active": 0,
        "Mitigated": 0
    }
    
    cwe_distribution = {}
    
    for vuln in vulnerabilities:
        cwe_id = vuln.get("cwe_id")
        cwe_info = None
        if cwe_id:
            cwe_info = get_cwe(db_path, cwe_id)
            
        enriched_item = vuln.copy()
        if cwe_info:
            enriched_item["cwe_name"] = cwe_info["name"]
            enriched_item["cwe_description"] = cwe_info["description"]
            enriched_item["cwe_educational_notes"] = cwe_info["educational_notes"]
            
            # Count CWE occurrences
            cwe_key = f"{cwe_id}: {cwe_info['name']}"
            cwe_distribution[cwe_key] = cwe_distribution.get(cwe_key, 0) + 1
        else:
            enriched_item["cwe_name"] = "Unknown Weakness Category"
            enriched_item["cwe_description"] = "No CWE description available in local database."
            enriched_item["cwe_educational_notes"] = "Understand general secure coding concepts to prevent generic vulnerabilities."
            
            cwe_distribution["Unknown CWE"] = cwe_distribution.get("Unknown CWE", 0) + 1

        enriched_vulns.append(enriched_item)
        
        # Update statistics based on status and severity
        status = vuln.get("status", "Active")
        if status == "Active":
            counts["Active"] += 1
            severity = vuln.get("cvss_severity", "Medium")
            if severity in counts:
                counts[severity] += 1
        else:
            counts["Mitigated"] += 1

    # Sort items so that Active vulnerabilities are displayed first, ordered by CVSS score descending
    enriched_vulns.sort(key=lambda x: (x["status"] == "Mitigated", -x["cvss_score"]))

    return {
        "items": enriched_vulns,
        "summary": {
            "counts": counts,
            "cwe_distribution": cwe_distribution
        }
    }
