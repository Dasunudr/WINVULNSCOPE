# core/mitre_mapper.py

# MITRE ATT&CK Matrix Mapping Taxonomy
MITRE_TACTIC_TECHNIQUE_MAP = {
    # Privilege Escalation
    "CWE-269": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1068",
        "technique_name": "Exploitation for Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1068/"
    },
    "CWE-428": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1574.009",
        "technique_name": "Hijack Execution Flow: Unquoted Path",
        "url": "https://attack.mitre.org/techniques/T1574/009/"
    },
    "CWE-119": {
        "tactic": "Execution",
        "technique_id": "T1203",
        "technique_name": "Exploitation for Client Execution",
        "url": "https://attack.mitre.org/techniques/T1203/"
    },
    "CWE-843": {
        "tactic": "Execution",
        "technique_id": "T1203",
        "technique_name": "Exploitation for Client Execution",
        "url": "https://attack.mitre.org/techniques/T1203/"
    },
    "CWE-502": {
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "url": "https://attack.mitre.org/techniques/T1059/"
    },
    # Baseline security checks
    "SEC-UAC-01": {
        "tactic": "Defense Evasion",
        "technique_id": "T1548.002",
        "technique_name": "Abuse Elevation Control: Bypass UAC",
        "url": "https://attack.mitre.org/techniques/T1548/002/"
    },
    "SEC-SMB-01": {
        "tactic": "Lateral Movement",
        "technique_id": "T1021.002",
        "technique_name": "Remote Services: SMB/Windows Admin Shares",
        "url": "https://attack.mitre.org/techniques/T1021/002/"
    },
    "SEC-RDP-01": {
        "tactic": "Lateral Movement",
        "technique_id": "T1021.001",
        "technique_name": "Remote Services: Remote Desktop Protocol",
        "url": "https://attack.mitre.org/techniques/T1021/001/"
    },
    "SEC-FW-01": {
        "tactic": "Defense Evasion",
        "technique_id": "T1562.004",
        "technique_name": "Impair Defenses: Disable or Modify System Firewall",
        "url": "https://attack.mitre.org/techniques/T1562/004/"
    },
    "SEC-AV-01": {
        "tactic": "Defense Evasion",
        "technique_id": "T1562.001",
        "technique_name": "Impair Defenses: Disable or Modify Tools",
        "url": "https://attack.mitre.org/techniques/T1562/001/"
    },
    "SEC-PWD-01": {
        "tactic": "Credential Access",
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "url": "https://attack.mitre.org/techniques/T1110/001/"
    },
    "SEC-PS-01": {
        "tactic": "Execution",
        "technique_id": "T1059.001",
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "url": "https://attack.mitre.org/techniques/T1059/001/"
    },
    "SEC-SRV-01": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1574.009",
        "technique_name": "Hijack Execution Flow: Unquoted Path",
        "url": "https://attack.mitre.org/techniques/T1574/009/"
    }
}

def map_findings_to_mitre(vulns, security_checks):
    """Maps discovered CVEs/CWEs and failed security checks to MITRE ATT&CK tactics, techniques, and attack chains."""
    tactic_groups = {
        "Initial Access": [],
        "Execution": [],
        "Privilege Escalation": [],
        "Defense Evasion": [],
        "Credential Access": [],
        "Lateral Movement": []
    }
    
    attack_chain_nodes = []
    
    # 1. Map CVEs
    for v in vulns:
        cwe_id = v.get("cwe_id")
        mapping = MITRE_TACTIC_TECHNIQUE_MAP.get(cwe_id, {
            "tactic": "Execution",
            "technique_id": "T1203",
            "technique_name": "Exploitation for Client Execution",
            "url": "https://attack.mitre.org/techniques/T1203/"
        })
        
        entry = {
            "source_type": "CVE",
            "identifier": v.get("cve_id"),
            "component": v.get("component"),
            "severity": v.get("cvss_severity", "Medium"),
            "status": v.get("status", "Active"),
            "cwe_id": cwe_id,
            "tactic": mapping["tactic"],
            "technique_id": mapping["technique_id"],
            "technique_name": mapping["technique_name"],
            "url": mapping["url"]
        }
        
        tactic = mapping["tactic"]
        if tactic in tactic_groups:
            tactic_groups[tactic].append(entry)
            
        if v.get("status") == "Active":
            attack_chain_nodes.append({
                "id": v.get("cve_id"),
                "label": f"{v.get('cve_id')} ({v.get('component')})",
                "tactic": mapping["tactic"],
                "technique": f"{mapping['technique_id']} - {mapping['technique_name']}",
                "severity": v.get("cvss_severity", "High")
            })

    # 2. Map Security Checks
    for chk in security_checks:
        chk_id = chk.get("id")
        mapping = MITRE_TACTIC_TECHNIQUE_MAP.get(chk_id)
        if mapping:
            entry = {
                "source_type": "Security Baseline",
                "identifier": chk_id,
                "component": chk.get("rule_name"),
                "severity": chk.get("severity", "Medium"),
                "status": chk.get("status"),
                "cwe_id": "CWE-16 (Configuration)",
                "tactic": mapping["tactic"],
                "technique_id": mapping["technique_id"],
                "technique_name": mapping["technique_name"],
                "url": mapping["url"]
            }
            tactic = mapping["tactic"]
            if tactic in tactic_groups:
                tactic_groups[tactic].append(entry)
                
            if chk.get("status") in ["FAIL", "WARNING"]:
                attack_chain_nodes.append({
                    "id": chk_id,
                    "label": chk.get("rule_name"),
                    "tactic": mapping["tactic"],
                    "technique": f"{mapping['technique_id']} - {mapping['technique_name']}",
                    "severity": chk.get("severity", "High")
                })

    # Generate synthetic Attack Path scenario
    attack_path_scenario = generate_attack_path_scenario(attack_chain_nodes)

    return {
        "tactics": tactic_groups,
        "attack_chain_nodes": attack_chain_nodes,
        "attack_path_scenario": attack_path_scenario
    }

def generate_attack_path_scenario(nodes):
    """Synthesizes a realistic multi-stage kill chain scenario based on active vulnerabilities."""
    if not nodes:
        return {
            "title": "Hardened Defensive Posture",
            "risk_summary": "No active high-risk vulnerabilities or baseline failures detected.",
            "steps": ["Endpoint maintains active compensating controls and defensive configurations."]
        }
        
    steps = []
    step_num = 1
    
    # Check for Initial Access / Execution
    exec_nodes = [n for n in nodes if n["tactic"] in ["Initial Access", "Execution"]]
    if exec_nodes:
        steps.append(f"Step {step_num}: Initial Compromise via {exec_nodes[0]['label']} ({exec_nodes[0]['technique']})")
        step_num += 1
    else:
        steps.append(f"Step {step_num}: Attacker gains low-privileged foothold via phishing or compromised credentials")
        step_num += 1
        
    # Check for PrivEsc
    priv_nodes = [n for n in nodes if n["tactic"] == "Privilege Escalation"]
    if priv_nodes:
        steps.append(f"Step {step_num}: Local Privilege Escalation to SYSTEM via {priv_nodes[0]['label']} ({priv_nodes[0]['technique']})")
        step_num += 1
    else:
        steps.append(f"Step {step_num}: Attacker attempts UAC bypass or service abuse")
        step_num += 1

    # Check for Lateral Movement
    lat_nodes = [n for n in nodes if n["tactic"] == "Lateral Movement"]
    if lat_nodes:
        steps.append(f"Step {step_num}: Lateral Movement across network subnet via {lat_nodes[0]['label']} ({lat_nodes[0]['technique']})")
        step_num += 1
        
    steps.append(f"Step {step_num}: Complete Host / Domain Compromise and persistent command-and-control installation")

    return {
        "title": "Potential Adversary Kill Chain Simulation",
        "risk_summary": f"Identified {len(nodes)} interconnected weaknesses that an adversary could chain together.",
        "steps": steps
    }
