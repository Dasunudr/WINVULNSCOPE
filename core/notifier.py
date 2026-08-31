# core/notifier.py

import os
import sys
import subprocess
import smtplib
import urllib.request
import json
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

CREATE_NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0

def send_desktop_notification(title, message, severity="High"):
    """Sends a native Windows Toast notification branded with WinVulnScope and customized by severity."""
    if sys.platform != 'win32':
        print(f"[*] Desktop Notification (Simulated on non-Windows): {title} - {message} [{severity}]")
        return False
        
    # Map severity to colorful prefixes & emojis
    sev_map = {
        "critical": "🔴 CRITICAL THREAT",
        "high": "🟠 HIGH RISK",
        "medium": "🟡 MEDIUM RISK",
        "low": "🔵 LOW RISK",
        "mitigated": "🟢 MITIGATED",
        "info": "ℹ️ INFO"
    }
    
    sev_key = str(severity).lower()
    prefix = sev_map.get(sev_key, "⚠️ ALERT")
    
    # Prefix title with severity emoji
    display_title = f"{prefix}: {title}"
    
    # Locate static logo path
    logo_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ui", "web", "static", "img", "logo.png")
    logo_element = ""
    if os.path.exists(logo_path):
        # Convert to file URI style for XML reliability in Windows Shell Runtime
        logo_uri = "file:///" + logo_path.replace("\\", "/")
        logo_element = f'<image placement="appLogoOverride" src="{logo_uri}"/>'
    
    try:
        # PowerShell script using Windows ToastNotification API for custom AppId attribution
        ps_script = f"""
        try {{
            # Register AppId in current user registry so Windows shows "WinVulnScope" instead of "PowerShell"
            $regPath = "HKCU:\\Software\\Classes\\AppUserModelId\\WinVulnScope"
            if (!(Test-Path $regPath)) {{
                New-Item -Path $regPath -Force | Out-Null
            }}
            Set-ItemProperty -Path $regPath -Name "DisplayName" -Value "WinVulnScope" -ErrorAction SilentlyContinue
            
            # Load WinRT assemblies
            [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
            [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
            
            $AppId = "WinVulnScope"
            
            # Construct Toast XML template
            $xmlString = @"
            <toast launch="developer-action" activationType="protocol">
                <visual>
                    <binding template="ToastGeneric">
                        <text id="1">{display_title.replace('"', '`"')}</text>
                        <text id="2">{message.replace('"', '`"')}</text>
                        {logo_element}
                    </binding>
                </visual>
            </toast>
"@
            
            $toastXml = [Windows.Data.Xml.Dom.XmlDocument]::new()
            $toastXml.LoadXml($xmlString)
            
            $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($AppId)
            $notification = [Windows.UI.Notifications.ToastNotification]::new($toastXml)
            $notifier.Show($notification)
        }} catch {{
            # Fallback to NotifyIcon (classic balloon tooltip) if modern WinRT fails
            [void] [System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
            [void] [System.Reflection.Assembly]::LoadWithPartialName('System.Drawing')
            $notification = New-Object System.Windows.Forms.NotifyIcon
            $notification.Icon = [System.Drawing.SystemIcons]::Warning
            $notification.BalloonTipTitle = "{display_title.replace('"', '`"')}"
            $notification.BalloonTipText = "{message.replace('"', '`"')}"
            $notification.Visible = $true
            $notification.ShowBalloonTip(10000)
            Start-Sleep -Seconds 3
            $notification.Dispose()
        }}
        """
        
        # Execute PowerShell hidden without window popup
        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            capture_output=True,
            check=True,
            creationflags=CREATE_NO_WINDOW
        )
        return True
    except Exception as e:
        print(f"[-] Failed to send desktop notification: {e}")
        return False

def send_email_alert(smtp_settings, subject, html_body, attachment_path=None):
    """Establishes an SMTP connection and sends email alerts, optionally attaching PDF reports."""
    if not smtp_settings or not smtp_settings.get("enabled"):
        print("[*] Email Alert ignored: SMTP notifications are disabled.")
        return False
        
    server = smtp_settings.get("smtp_server")
    port = int(smtp_settings.get("smtp_port", 587))
    sender = smtp_settings.get("sender_email")
    password = smtp_settings.get("sender_password")
    receiver = smtp_settings.get("receiver_email")
    
    if not all([server, sender, password, receiver]):
        print("[-] Email Alert error: Missing SMTP credentials (server, sender, password, or receiver).")
        return False
        
    try:
        # Create message container
        msg = MIMEMultipart()
        msg['From'] = sender
        msg['To'] = receiver
        msg['Subject'] = subject
        
        # Attach HTML body
        msg.attach(MIMEText(html_body, 'html'))
        
        # Attach file if provided
        if attachment_path and os.path.exists(attachment_path):
            filename = os.path.basename(attachment_path)
            with open(attachment_path, "rb") as attachment:
                part = MIMEBase("application", "octet-stream")
                part.set_payload(attachment.read())
                
            encoders.encode_base64(part)
            part.add_header(
                "Content-Disposition",
                f"attachment; filename= {filename}",
            )
            msg.attach(part)
            
        # SMTP connection setup
        if port == 465:
            # SSL Connection
            smtp_conn = smtplib.SMTP_SSL(server, port, timeout=15)
        else:
            # TLS Connection (port 587 or 25)
            smtp_conn = smtplib.SMTP(server, port, timeout=15)
            smtp_conn.ehlo()
            try:
                smtp_conn.starttls()
                smtp_conn.ehlo()
            except smtplib.SMTPException:
                # If STARTTLS is not supported, continue without TLS (e.g. localhost test servers)
                pass
                
        smtp_conn.login(sender, password)
        smtp_conn.sendmail(sender, receiver, msg.as_string())
        smtp_conn.quit()
        print(f"[+] Email alert successfully sent to: {receiver}")
        return True
        
    except Exception as e:
        print(f"[-] Email delivery failed: {e}")
        return False

def send_webhook_alert(webhook_url, title, summary_text, fields=None, color_hex="EF4444"):
    """Sends a formatted JSON webhook alert to Discord, Slack, or Microsoft Teams."""
    if not webhook_url:
        return False
        
    import urllib.request
    import json
    
    try:
        # Convert hex color to int for Discord
        color_int = int(color_hex.replace("#", ""), 16) if color_hex else 15681604
        
        # Check if Discord webhook
        if "discord.com" in webhook_url or "discordapp.com" in webhook_url:
            payload = {
                "username": "WinVulnScope Security Sentinel",
                "avatar_url": "https://raw.githubusercontent.com/microsoft/fluentui-system-icons/master/assets/Shield%20Alert/SVG/ic_fluent_shield_alert_24_filled.svg",
                "embeds": [{
                    "title": f"🛡️ {title}",
                    "description": summary_text,
                    "color": color_int,
                    "fields": fields or [],
                    "footer": {
                        "text": "WinVulnScope Explainable Vulnerability Framework"
                    }
                }]
            }
        else:
            # Generic Slack / Teams format
            slack_fields = []
            if fields:
                for f in fields:
                    slack_fields.append({"title": f.get("name", ""), "value": f.get("value", ""), "short": f.get("inline", True)})
            payload = {
                "text": f"*{title}*\n{summary_text}",
                "attachments": [{
                    "color": f"#{color_hex.replace('#', '')}",
                    "fields": slack_fields
                }]
            }
            
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(
            webhook_url,
            data=data,
            headers={
                'Content-Type': 'application/json',
                'User-Agent': 'WinVulnScope-Alert-Bot/1.0'
            }
        )
        
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status in [200, 204]
    except Exception as e:
        print(f"[-] Webhook delivery failed: {e}")
        return False

