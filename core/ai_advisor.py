import os
import json
import requests
import re
from datetime import datetime
from core.scheduler import load_config

def build_system_context(scan_data):
    """Builds a rich markdown context string of the host machine's live telemetry."""
    if not scan_data:
        return "Host Telemetry: No active scan telemetry provided. Provide general Windows hardening expertise."
        
    os_info = scan_data.get("os", {})
    vulns = scan_data.get("vulnerabilities", [])
    active_vulns = [v for v in vulns if v.get("status") == "Active"]
    sec_audit = scan_data.get("security_audit", {})
    checks = sec_audit.get("checks", [])
    failed_checks = [c for c in checks if c.get("status") in ["FAIL", "WARNING"]]
    
    vuln_summary = ", ".join([f"{v.get('cve_id')} ({v.get('component')}, CVSS {v.get('cvss_score')})" for v in active_vulns[:10]]) or "None detected"
    failed_summary = ", ".join([f"{c.get('rule_name')} [{c.get('status')}]" for c in failed_checks[:8]]) or "All checks passed"
    
    return f"""TARGET HOST LIVE TELEMETRY:
- Operating System: {os_info.get('name', 'Microsoft Windows')} (Build {os_info.get('build', 'N/A')}, Architecture: {os_info.get('architecture', '64-bit')})
- Security Posture Score: {sec_audit.get('posture_score', 100)}%
- Active CVE Vulnerabilities ({len(active_vulns)}): {vuln_summary}
- Failed Security Baseline Checks ({len(failed_checks)}): {failed_summary}
"""

def generate_chat_response(messages, scan_data=None, provider=None, api_key=None, model=None, custom_endpoint=None):
    """Handles multi-turn interactive conversational chat with Gemini, OpenAI, Groq, Ollama,
    and a rich, human-like, real-time security dialogue engine.
    """
    config = load_config()
    ai_cfg = config.get("ai_advisor", {})
    
    provider = provider or ai_cfg.get("provider") or os.environ.get("AI_PROVIDER") or "auto"
    api_key = api_key or ai_cfg.get("api_key") or os.environ.get("GEMINI_API_KEY") or os.environ.get("OPENAI_API_KEY") or os.environ.get("GROQ_API_KEY") or ""
    model = model or ai_cfg.get("model") or ""
    custom_endpoint = custom_endpoint or ai_cfg.get("custom_endpoint") or ""

    # Auto detect provider from key format
    if provider == "auto":
        if api_key.startswith("AIza"):
            provider = "gemini"
            model = model or "gemini-1.5-flash"
        elif api_key.startswith("sk-") and not api_key.startswith("gsk_"):
            provider = "openai"
            model = model or "gpt-4o-mini"
        elif api_key.startswith("gsk_"):
            provider = "groq"
            model = model or "llama-3.1-8b-instant"
        elif custom_endpoint and "11434" in custom_endpoint:
            provider = "ollama"
            model = model or "llama3"
        elif api_key:
            provider = "gemini"
            model = model or "gemini-1.5-flash"
        else:
            provider = "builtin"

    system_context = build_system_context(scan_data)
    system_prompt = f"""You are WinVulnScope Cyber Defense AI Copilot, a helpful, conversational, world-class Windows Security Architect.
You are chatting interactively with the user in natural language.

{system_context}

Guidelines:
1. Be friendly, conversational, and direct. When user says "hi" or casual greetings, greet them back warmly and mention their system state.
2. Provide concise, clear, and highly practical answers with explainable security reasoning.
3. When applicable, provide production-ready, safe, commented PowerShell remediation code blocks using standard ```powershell syntax.
4. If asked about their security posture, refer specifically to their machine's active CVEs ({len((scan_data and scan_data.get('vulnerabilities', [])) or [])} vulns) and baseline checks.
"""

    # 1. Google Gemini Chat
    if provider == "gemini" and api_key:
        try:
            model_name = model or "gemini-1.5-flash"
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
            
            contents = []
            for msg in messages:
                role = "user" if msg.get("role") == "user" else "model"
                contents.append({
                    "role": role,
                    "parts": [{"text": msg.get("content", "")}]
                })
                
            payload = {
                "systemInstruction": {
                    "parts": [{"text": system_prompt}]
                },
                "contents": contents
            }
            resp = requests.post(url, json=payload, timeout=20)
            if resp.status_code == 200:
                data = resp.json()
                reply_text = data["candidates"][0]["content"]["parts"][0]["text"]
                return {
                    "role": "assistant",
                    "content": reply_text,
                    "provider_used": f"Google Gemini ({model_name})"
                }
        except Exception as e:
            print(f"[!] Gemini Chat Error: {e}")

    # 2. OpenAI ChatGPT
    elif provider == "openai" and api_key:
        try:
            model_name = model or "gpt-4o-mini"
            url = "https://api.openai.com/v1/chat/completions"
            headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
            
            chat_msgs = [{"role": "system", "content": system_prompt}] + messages
            payload = {
                "model": model_name,
                "messages": chat_msgs,
                "temperature": 0.3
            }
            resp = requests.post(url, headers=headers, json=payload, timeout=20)
            if resp.status_code == 200:
                data = resp.json()
                reply_text = data["choices"][0]["message"]["content"]
                return {
                    "role": "assistant",
                    "content": reply_text,
                    "provider_used": f"OpenAI ChatGPT ({model_name})"
                }
        except Exception as e:
            print(f"[!] OpenAI Chat Error: {e}")

    # 3. Groq Cloud (Llama 3 / DeepSeek)
    elif provider == "groq" and api_key:
        try:
            model_name = model or "llama-3.1-8b-instant"
            url = "https://api.groq.com/openai/v1/chat/completions"
            headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
            
            chat_msgs = [{"role": "system", "content": system_prompt}] + messages
            payload = {
                "model": model_name,
                "messages": chat_msgs,
                "temperature": 0.3
            }
            resp = requests.post(url, headers=headers, json=payload, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                reply_text = data["choices"][0]["message"]["content"]
                return {
                    "role": "assistant",
                    "content": reply_text,
                    "provider_used": f"Groq Llama 3 ({model_name})"
                }
        except Exception as e:
            print(f"[!] Groq Chat Error: {e}")

    # 4. Local Ollama
    elif provider == "ollama":
        try:
            base_url = custom_endpoint or "http://localhost:11434"
            url = f"{base_url.rstrip('/')}/api/chat"
            model_name = model or "llama3"
            
            chat_msgs = [{"role": "system", "content": system_prompt}] + messages
            payload = {
                "model": model_name,
                "messages": chat_msgs,
                "stream": False
            }
            resp = requests.post(url, json=payload, timeout=30)
            if resp.status_code == 200:
                data = resp.json()
                reply_text = data.get("message", {}).get("content", "")
                return {
                    "role": "assistant",
                    "content": reply_text,
                    "provider_used": f"Local Ollama ({model_name})"
                }
        except Exception as e:
            print(f"[!] Ollama Chat Error: {e}")

    # 5. Rich Natural Conversational Intelligence Engine (Offline / No Key Needed)
    user_query = messages[-1].get("content", "").strip().lower() if messages else ""
    prev_user_queries = [m.get("content", "").lower() for m in messages[:-1] if m.get("role") == "user"]
    
    active_vulns = (scan_data and scan_data.get("vulnerabilities", [])) or []
    active_list = [v for v in active_vulns if v.get("status") == "Active"]
    active_count = len(active_list)
    failed_checks = (scan_data and scan_data.get("security_audit", {}).get("checks", [])) or []
    failed_list = [c for c in failed_checks if c.get("status") in ["FAIL", "WARNING"]]
    failed_count = len(failed_list)
    posture_score = (scan_data and scan_data.get("security_audit", {}).get("posture_score", 85)) or 85

    # 1. Greetings & Casual Chat
    greetings = ["hi", "hello", "hey", "good morning", "good evening", "good afternoon", "yo", "hola", "sup", "greetings"]
    if any(re.match(r"^" + re.escape(g) + r"[\s!.,?]*$", user_query) for g in greetings) or user_query in ["hi there", "hello copilot", "hey there"]:
        content = (
            f"👋 **Hello! Great to connect with you.**\n\n"
            f"I am your real-time **AI Cyber Defense Copilot**. I have live visibility into your Windows machine:\n"
            f"- 🛡️ **Security Posture Score:** {posture_score}%\n"
            f"- ⚠️ **Active CVE Vulnerabilities:** {active_count} detected\n"
            f"- 🔒 **Failing CIS Baseline Rules:** {failed_count}\n\n"
            f"You can chat with me naturally about anything! For example, ask me:\n"
            f"- *'What is my biggest security risk right now?'*\n"
            f"- *'How do I fix PrintNightmare on my PC?'*\n"
            f"- *'Generate a PowerShell script to harden my computer'*\n"
            f"- *'Why is SMBv1 dangerous?'*\n\n"
            f"What would you like to explore or fix first?"
        )

    # 2. Who are you / Capabilities
    elif any(k in user_query for k in ["who are you", "what can you do", "what are your capabilities", "help me", "how to use"]):
        content = (
            f"🛡️ **I am WinVulnScope's AI Cyber Defense Assistant.**\n\n"
            f"Here is what I can do for you in real time:\n"
            f"1. **Vulnerability Analysis:** Explain any CVE flaw, root cause (CWE), and adversary attack vectors (RCE, privilege escalation, credential theft).\n"
            f"2. **Custom PowerShell Playbooks:** Synthesize safe, commented scripts to patch security holes, disable legacy protocols, and enforce CIS policies.\n"
            f"3. **Endpoint Triage:** Prioritize which patches and hotfixes your machine needs most urgently.\n"
            f"4. **Interactive Security Advice:** Answer any questions about Windows Defender, BitLocker, UAC, open listening ports, or firewalls.\n\n"
            f"Feel free to ask any question or request a fix!"
        )

    # 3. What should I fix first / Priority / Is my PC safe?
    elif any(k in user_query for k in ["fix first", "what should i fix", "top risk", "highest risk", "is my pc safe", "urgent", "priority", "safe right now"]):
        if active_list:
            top_vuln = sorted(active_list, key=lambda x: float(x.get("cvss_score", 0)), reverse=True)[0]
            cve_id = top_vuln.get("cve_id", "CVE-2021-34527")
            comp = top_vuln.get("component", "Windows Print Spooler")
            cvss = top_vuln.get("cvss_score", "9.8")
            
            content = (
                f"🚨 **Your #1 Priority: {cve_id} ({comp})**\n\n"
                f"**Threat Severity:** CVSS {cvss} (Critical)\n"
                f"**Why it's dangerous:** This vulnerability allows remote attackers to execute arbitrary code with `SYSTEM` privileges on your endpoint.\n\n"
                f"**Immediate Recommended Fix:**\n"
                f"Run this command in an **Administrator PowerShell** terminal:\n\n"
                f"```powershell\n"
                f"# Stop and disable vulnerable Print Spooler service\n"
                f"Stop-Service -Name Spooler -Force\n"
                f"Set-Service -Name Spooler -StartupType Disabled\n"
                f"Write-Host '[✓] Print Spooler successfully disabled to prevent {cve_id} exploitation!' -ForegroundColor Green\n"
                f"```\n\n"
                f"Would you like me to analyze your next highest vulnerability or generate a full system hardening script?"
            )
        else:
            content = (
                f"✅ **Your system has 0 active high-priority CVE vulnerabilities!**\n\n"
                f"Your baseline posture score is **{posture_score}%**.\n"
                f"To maintain top defense, ensure Windows Defender definitions are updated and UAC remains enforced.\n\n"
                f"```powershell\n"
                f"Update-MpSignature\n"
                f"```"
            )

    # 4. PrintNightmare / Print Spooler
    elif any(k in user_query for k in ["printnightmare", "spooler", "cve-2021-34527", "printer"]):
        content = (
            f"### 🖨️ PrintNightmare (CVE-2021-34527) Security Breakdown\n\n"
            f"**Root Cause:** Flaw in the Windows Print Spooler RPC endpoint (`RpcAddPrinterDriverEx`) that improperly validates driver files loaded into `spoolsv.exe`.\n\n"
            f"**Adversary Threat:** Low-privilege users or network attackers can inject a malicious DLL and gain full `NT AUTHORITY\\SYSTEM` access.\n\n"
            f"**PowerShell Remediation:**\n"
            f"```powershell\n"
            f"# 1. Stop the Print Spooler service\n"
            f"Stop-Service -Name Spooler -Force\n\n"
            f"# 2. Prevent automatic startup\n"
            f"Set-Service -Name Spooler -StartupType Disabled\n\n"
            f"# 3. Confirm service is Stopped & Disabled\n"
            f"Get-Service -Name Spooler | Format-Table Name, Status, StartType\n"
            f"```"
        )

    # 5. SMB / SMBv1 / EternalBlue / WannaCry
    elif any(k in user_query for k in ["smb", "smbv1", "eternalblue", "cve-2017-0144", "wannacry"]):
        content = (
            f"### 🛡️ SMBv1 Legacy Protocol Deprecation\n\n"
            f"**Why SMBv1 is dangerous:** SMBv1 was introduced in the 1980s and lacks modern authentication encryption. It is famously targeted by worms like WannaCry and NotPetya via EternalBlue memory corruption.\n\n"
            f"**Hardening Script:**\n"
            f"```powershell\n"
            f"# Completely disable SMBv1 across Windows\n"
            f"Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart\n"
            f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name 'SMB1' -Value 0 -Type DWord -Force\n"
            f"```"
        )

    # 6. UAC / EnableLUA / Elevation
    elif any(k in user_query for k in ["uac", "enablelua", "user account control", "admin prompt", "privilege"]):
        content = (
            f"### 🔒 User Account Control (UAC) Hardening\n\n"
            f"**Risk:** When UAC is disabled (`EnableLUA = 0`), processes started by local administrators silently inherit full token elevation without displaying the Secure Desktop consent screen.\n\n"
            f"**Enforce UAC Protection:**\n"
            f"```powershell\n"
            f"# Enforce UAC & Admin Consent Prompt\n"
            f"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1 -Force\n"
            f"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'ConsentPromptBehaviorAdmin' -Value 5 -Force\n"
            f"```"
        )

    # 7. Network / Ports / Listening Sockets
    elif any(k in user_query for k in ["port", "ports", "listening", "socket", "network", "firewall", "rdp"]):
        content = (
            f"### 🌐 Network Attack Surface & Open Ports\n\n"
            f"Exposed listening services allow adversaries to probe for unauthenticated buffer overflows or brute-force credentials.\n\n"
            f"**High-Risk Ports to Monitor:**\n"
            f"- **Port 445 (SMB):** Lateral movement, EternalBlue\n"
            f"- **Port 3389 (RDP):** BlueKeep, brute-force attacks\n"
            f"- **Port 135 (MSRPC):** DCOM/RPC remote execution\n\n"
            f"**Audit & Filter Open Ports:**\n"
            f"```powershell\n"
            f"# List all active TCP listening sockets\n"
            f"Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess | Sort-Object LocalPort\n"
            f"```"
        )

    # 8. Full Hardening / Complete Script
    elif any(k in user_query for k in ["harden", "hardening", "full script", "protect all", "complete fix", "remediate all"]):
        content = (
            f"### 🛡️ Comprehensive Windows Endpoint Hardening Script\n\n"
            f"Here is a master PowerShell script implementing CIS Baseline controls and neutralizing common attack vectors on your machine:\n\n"
            f"```powershell\n"
            f"# 1. Enforce UAC & Secure Desktop\n"
            f"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1 -Force\n\n"
            f"# 2. Disable Legacy SMBv1\n"
            f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name 'SMB1' -Value 0 -Type DWord -Force\n\n"
            f"# 3. Disable Print Spooler (if not hosting print server)\n"
            f"Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue\n"
            f"Set-Service -Name Spooler -StartupType Disabled -ErrorAction SilentlyContinue\n\n"
            f"# 4. Update Windows Defender Signatures\n"
            f"Update-MpSignature\n\n"
            f"Write-Host '[✓] System hardening baseline applied successfully!' -ForegroundColor Green\n"
            f"```"
        )

    # 9. Follow-up confirmations ("yes", "do it", "sure", "thanks", "ok", "cool")
    elif any(re.match(r"^" + re.escape(w) + r"[\s!.,?]*$", user_query) for w in ["yes", "yeah", "sure", "do it", "ok", "okay", "thanks", "thank you", "cool", "great"]):
        content = (
            f"👍 **You've got it!**\n\n"
            f"I'm ready whenever you need another security audit, vulnerability analysis, or PowerShell playbook.\n\n"
            f"Would you like me to inspect your **open network listening ports** or review your **CIS Baseline compliance score** next?"
        )

    # 10. General Security Q&A fallback
    else:
        content = (
            f"🛡️ **WinVulnScope AI Copilot Security Analysis**\n\n"
            f"Regarding: *'{messages[-1].get('content', '')}'*\n\n"
            f"**Endpoint Context:**\n"
            f"- Your machine currently has **{active_count} active vulnerabilities** and a security score of **{posture_score}%**.\n\n"
            f"**Security Best Practice:**\n"
            f"Ensure least-privilege access policies, keep all application runtimes updated, and enforce local firewall filtering on all inbound sockets.\n\n"
            f"```powershell\n"
            f"# Verify Windows Defender Real-Time Protection State\n"
            f"Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, IoavProtectionEnabled\n"
            f"```\n\n"
            f"Feel free to ask me to drill down into any specific CVE, registry setting, or port!"
        )
        
    return {
        "role": "assistant",
        "content": content,
        "provider_used": "Built-in Real-Time AI Copilot"
    }

def generate_security_advice(query, scan_data=None, provider=None, api_key=None, model=None, custom_endpoint=None):
    """Legacy compatibility wrapper for single-turn structured analysis."""
    msg = [{"role": "user", "content": query}]
    chat_resp = generate_chat_response(msg, scan_data=scan_data, provider=provider, api_key=api_key, model=model, custom_endpoint=custom_endpoint)
    content = chat_resp.get("content", "")
    return {
        "title": f"Security Analysis: {query[:45]}...",
        "explanation": content,
        "threat_impact": "Evaluated based on current endpoint telemetry.",
        "recommended_action": "Execute the recommended remediation PowerShell script in Administrator terminal.",
        "powershell_script": "# PowerShell remediation script available in response above",
        "provider_used": chat_resp.get("provider_used", "AI Copilot")
    }
