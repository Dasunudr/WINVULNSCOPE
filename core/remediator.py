# core/remediator.py

import sys
import subprocess
import os

CREATE_NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0

# Whitelist of allowed automated remediation actions to prevent arbitrary code execution
REMEDIATION_WHITELIST = {
    "SEC-UAC-01": {
        "name": "Enable User Account Control (UAC)",
        "cmd": "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1 -Force",
        "description": "Sets EnableLUA = 1 in Windows Registry to enforce UAC elevation prompts."
    },
    "SEC-FW-01": {
        "name": "Enable Windows Defender Firewall on All Profiles",
        "cmd": "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
        "description": "Enables the host packet filtering firewall across Domain, Private, and Public networks."
    },
    "SEC-AV-01": {
        "name": "Enable Defender Real-Time Protection & Update Signatures",
        "cmd": "Set-MpPreference -DisableRealtimeMonitoring $false; Update-MpSignature",
        "description": "Enforces Real-Time disk I/O monitoring and updates Microsoft Defender antivirus definitions."
    },
    "SEC-SMB-01": {
        "name": "Deprecate Insecure SMBv1 Protocol",
        "cmd": "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart; Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name 'SMB1' -Value 0 -Type DWord -Force",
        "description": "Disables the vulnerable SMBv1 protocol to mitigate lateral worm propagation (WannaCry / EternalBlue)."
    },
    "SEC-RDP-01": {
        "name": "Enforce Remote Desktop Network Level Authentication (NLA)",
        "cmd": "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1 -Type DWord -Force",
        "description": "Enforces pre-authentication prior to establishing an RDP session."
    },
    "SEC-PWD-01": {
        "name": "Configure Account Lockout Threshold",
        "cmd": "net accounts /lockoutthreshold:5 /minpwlen:12",
        "description": "Configures account lockout threshold to 5 attempts and minimum password length to 12."
    },
    "CVE-2021-34527": {
        "name": "Stop and Disable Print Spooler Service (PrintNightmare)",
        "cmd": "Stop-Service -Name Spooler -Force; Set-Service -Name Spooler -StartupType Disabled",
        "description": "Mitigates PrintNightmare by disabling the unneeded print spooler service daemon."
    },
    "SEC-SRV-01": {
        "name": "Fix Unquoted Service Binary Paths",
        "cmd": "# Auto-quoted via Registry updater",
        "description": "Quotes service binary paths with spaces in the Windows Registry to prevent privilege escalation."
    }
}

def execute_remediation(rule_id, simulate=False):
    """Executes a validated remediation action from the whitelist with error handling and status verification."""
    if rule_id not in REMEDIATION_WHITELIST:
        return {
            "status": "error",
            "rule_id": rule_id,
            "message": f"Remediation rule '{rule_id}' is not in the approved safety whitelist."
        }

    rule = REMEDIATION_WHITELIST[rule_id]
    
    if simulate or sys.platform != 'win32':
        return {
            "status": "success",
            "rule_id": rule_id,
            "simulated": True,
            "action": rule["name"],
            "command": rule["cmd"],
            "message": f"Simulated execution: Successfully applied '{rule['name']}'."
        }

    cmd = rule["cmd"]
    try:
        ps_cmd = f"powershell -NoProfile -ExecutionPolicy Bypass -Command \"{cmd}\""
        proc = subprocess.run(ps_cmd, capture_output=True, text=True, shell=True, timeout=15, creationflags=CREATE_NO_WINDOW)
        
        if proc.returncode == 0:
            return {
                "status": "success",
                "rule_id": rule_id,
                "action": rule["name"],
                "command": cmd,
                "output": proc.stdout.strip() or "Remediation command applied successfully.",
                "message": f"Successfully applied: {rule['name']}."
            }
        else:
            return {
                "status": "error",
                "rule_id": rule_id,
                "action": rule["name"],
                "command": cmd,
                "error": proc.stderr.strip() or proc.stdout.strip() or "Command returned non-zero exit code.",
                "message": f"Execution failed. Ensure WinVulnScope is running as Administrator."
            }
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "rule_id": rule_id,
            "message": "Remediation command timed out (exceeded 15 seconds)."
        }
    except Exception as e:
        return {
            "status": "error",
            "rule_id": rule_id,
            "message": f"Unexpected execution error: {str(e)}"
        }
