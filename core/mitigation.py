# core/mitigation.py

import re
from core.database import get_mitigations

def generate_non_tech_info(cve_id, cwe_id, cwe_name, description, component, cvss_severity):
    """Generates non-technical plain-English summaries, real-world analogies, actionable steps, and verified external learning links."""
    comp_lower = (component or "").lower()
    desc_lower = (description or "").lower()
    cve_clean = cve_id or "CVE-UNKNOWN"
    cwe_clean = cwe_id or "CWE-General"
    
    # Extract CWE number for MITRE link
    cwe_num_match = re.search(r'CWE-(\d+)', cwe_clean)
    cwe_num = cwe_num_match.group(1) if cwe_num_match else "119"
    
    # 1. Plain English Summary & Real-World Analogy
    if "teams" in comp_lower or "word" in comp_lower or "office" in comp_lower or "rtf" in desc_lower:
        plain_english = (
            "A critical flaw in Microsoft Office / Teams. If you open or preview a maliciously crafted document "
            "(such as a fake invoice or meeting attachment), an attacker can secretly take full control of your computer "
            "without needing your password.\n\n"
            "💡 Analogy: Think of it like a letter arriving in your physical mailbox that, when opened, secretly unlocks your front door."
        )
        impact = "High risk of document theft, malware infection, and unauthorized account access."
        steps = [
            "1. Open Microsoft Word or Outlook, click 'File' > 'Account' > 'Update Options' > 'Update Now'.",
            "2. Ensure your Microsoft Teams client is updated to the latest available version.",
            "3. Avoid opening unexpected .rtf, .doc, or .docx files received from unfamiliar email senders.",
            "4. Keep Windows Defender or your antivirus active and up to date."
        ]
    elif "spooler" in comp_lower or "print" in comp_lower:
        plain_english = (
            "A high-risk security flaw in the Windows Print Spooler (the background service that manages printer jobs). "
            "It allows a rogue program or an attacker on the same Wi-Fi network to trick Windows into granting them full Administrator powers.\n\n"
            "💡 Analogy: Imagine giving a guest a temporary visitor badge to use your printer, but a loophole lets them turn that badge into a master key for the entire building."
        )
        impact = "Local privilege escalation; an attacker can install ransomware, create new admin accounts, or modify system files."
        steps = [
            "1. If this computer does not actively connect to a printer, click the '⚡ Fix Spooler' button to safely disable the service.",
            "2. Open Windows Settings > 'Windows Update' > click 'Check for updates' to install the latest cumulative security patch.",
            "3. If printing is required, ensure 'Point and Print' driver restrictions are enabled in Group Policy."
        ]
    elif "chrome" in comp_lower or "browser" in comp_lower:
        plain_english = (
            "A memory safety vulnerability in your web browser. Visiting a hacked website or clicking an untrusted link could allow "
            "malicious web code to break out of its sandbox and execute commands on your computer.\n\n"
            "💡 Analogy: Like a restaurant kitchen where a customer's order slips through the counter and lets them control the cash register."
        )
        impact = "Data theft, browser session hijacking, and background spyware installation."
        steps = [
            "1. In Google Chrome, click the three dots (⋮) in the top-right corner > 'Help' > 'About Google Chrome'.",
            "2. Chrome will automatically download the latest secure version.",
            "3. Click 'Relaunch' to apply the update.",
            "4. Do not click suspicious pop-ups or download files from unknown websites."
        ]
    elif "7-zip" in comp_lower or "winrar" in comp_lower or "archive" in comp_lower:
        plain_english = (
            "A file decompression flaw in your archive software. Extracting a specially rigged ZIP or RAR file could silently write "
            "malicious files into your Windows startup folders or execute hidden code.\n\n"
            "💡 Analogy: A package delivery box containing a spring-loaded trap that triggers when unpacked."
        )
        impact = "Unintended malware installation when extracting downloaded archives."
        steps = [
            "1. Download and install the latest official release directly from the vendor website (7-zip.org or rarlab.com).",
            "2. Uninstall older, unpatched versions from Windows Settings > Installed Apps.",
            "3. Scan downloaded archives with your antivirus before extracting them."
        ]
    elif "windows" in comp_lower or "kernel" in comp_lower or "tcp/ip" in desc_lower:
        plain_english = (
            "A core vulnerability inside the Windows operating system itself. It could allow unauthorized network traffic or local programs "
            "to corrupt system memory and run privileged commands.\n\n"
            "💡 Analogy: A structural defect in the foundation of a building that lets water leak into the electrical system."
        )
        impact = "System instability, blue screen crashes, or complete remote computer compromise."
        steps = [
            "1. Press the Windows Key + I to open Settings.",
            "2. Click 'Windows Update' and select 'Check for updates'.",
            "3. Install all pending Cumulative and Security updates, then restart your PC."
        ]
    else:
        plain_english = (
            f"A security weakness detected in '{component}'. When software has bugs in how it processes data, attackers can feed it "
            "unexpected input to cause program crashes, access private information, or gain unauthorized control.\n\n"
            "💡 Analogy: A door lock with a mechanical flaw that opens when a specific incorrect key is wiggled inside."
        )
        impact = "Potential loss of confidentiality, system crashes, or unauthorized access."
        steps = [
            f"1. Check if an official update is available for {component} and install it immediately.",
            "2. Remove or uninstall the application if it is no longer required for your daily work.",
            "3. Run a full system antivirus scan."
        ]

    # 2. Verified External Educational & Reference Links
    more_links = [
        {
            "title": f"🏛️ NIST National Vulnerability Database ({cve_clean})",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_clean}",
            "description": "Official US Government security metrics, CVSS scores, and technical details."
        },
        {
            "title": f"📖 MITRE CVE Record ({cve_clean})",
            "url": f"https://cve.org/CVERecord?id={cve_clean}",
            "description": "Global standardized identifier and vendor coordination notes."
        },
        {
            "title": f"🧠 MITRE CWE Weakness Catalog ({cwe_clean}: {cwe_name})",
            "url": f"https://cwe.mitre.org/data/definitions/{cwe_num}.html",
            "description": "Learn the underlying programming flaw, root cause mechanics, and prevention methods."
        }
    ]
    
    # Add vendor-specific advisory links
    if "microsoft" in comp_lower or "windows" in comp_lower or "teams" in comp_lower or "office" in comp_lower or "spooler" in comp_lower:
        more_links.append({
            "title": f"🛡️ Microsoft Security Response Center (MSRC) Advisory",
            "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_clean}",
            "description": "Official Microsoft guidance, KB patch numbers, and workarounds."
        })
    elif "chrome" in comp_lower:
        more_links.append({
            "title": "🌐 Google Chrome Security Releases & Bulletins",
            "url": "https://chromereleases.googleblog.com/",
            "description": "Official Google Chrome release updates and security patch notes."
        })
        
    more_links.append({
        "title": "🇺🇸 CISA Cybersecurity & Infrastructure Security Agency Catalog",
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "description": "Federal catalog of actively exploited vulnerabilities and recommended deadlines."
    })

    return {
        "plain_english": plain_english,
        "impact": impact,
        "steps": steps,
        "more_links": more_links
    }

def get_remediation_guidance(db_path, cve_id, cwe_id):
    """Retrieves mitigation instructions matching a CVE, with fallback to CWE-level guidance."""
    mitigations = get_mitigations(db_path, cve_id=cve_id, cwe_id=cwe_id)
    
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
            
    if not results:
        results.append({
            "source": "WinVulnScope Hardening Engine",
            "guidance": f"Update the affected component to the latest stable version immediately. Review application configurations to ensure strict privilege boundaries. For system-level components, check Microsoft Update Catalog for KB hotfixes matching {cve_id if cve_id else cwe_id}.",
            "reference_url": "https://catalog.update.microsoft.com/",
            "type": "General Hardening Guidance"
        })
        
    return results

def enrich_vulns_with_mitigations(db_path, analyzed_vulns_list):
    """Iterates through analyzed vulnerabilities and appends mitigation strategies, plain-English summaries, and external links."""
    enriched = []
    for item in analyzed_vulns_list:
        cve_id = item.get("cve_id")
        cwe_id = item.get("cwe_id")
        cwe_name = item.get("cwe_name")
        desc = item.get("description")
        comp = item.get("component")
        sev = item.get("cvss_severity")
        
        item_copy = item.copy()
        item_copy["mitigations"] = get_remediation_guidance(db_path, cve_id, cwe_id)
        
        # Add non-technical explainability and learning links
        non_tech = generate_non_tech_info(cve_id, cwe_id, cwe_name, desc, comp, sev)
        item_copy["plain_english"] = non_tech["plain_english"]
        item_copy["business_impact"] = non_tech["impact"]
        item_copy["non_tech_steps"] = non_tech["steps"]
        item_copy["more_links"] = non_tech["more_links"]
        
        enriched.append(item_copy)
    return enriched

