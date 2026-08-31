# core/enumerator.py

import sys
import subprocess
import json
import re

# Conditional import of winreg for non-Windows platforms (e.g., if someone runs tests elsewhere)
try:
    import winreg
except ImportError:
    winreg = None

CREATE_NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0

def get_os_info():
    """Retrieves OS Version, Build Number, and Architecture via PowerShell."""
    info = {
        "os_name": "Microsoft Windows",
        "version": "10.0",
        "build": "0",
        "architecture": "64-bit"
    }
    
    if sys.platform != 'win32':
        return info

    try:
        # Query Windows OS details via PowerShell
        cmd = "powershell -Command \"[Environment]::OSVersion.Version.ToString(); [Environment]::Is64BitOperatingSystem\""
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True, check=True, creationflags=CREATE_NO_WINDOW)
        lines = result.stdout.strip().split("\n")
        if lines:
            info["version"] = lines[0].strip()
            # Extract build from version (e.g., 10.0.22631 -> 22631)
            parts = info["version"].split(".")
            if len(parts) >= 3:
                info["build"] = parts[2]
            
            if len(lines) > 1:
                info["architecture"] = "64-bit" if "True" in lines[1] else "32-bit"
    except Exception as e:
        # Fallback to standard registry lookup if subprocess fails
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
                product_name, _ = winreg.QueryValueEx(key, "ProductName")
                current_build, _ = winreg.QueryValueEx(key, "CurrentBuild")
                info["os_name"] = product_name
                info["build"] = current_build
                # Parse version from product_name or build
                if "11" in product_name:
                    info["version"] = "11.0"
                else:
                    info["version"] = "10.0"
        except Exception:
            pass
            
    return info

def get_installed_software():
    """Queries 32-bit, 64-bit, and User Registry paths for installed software."""
    software_list = []
    
    if not winreg or sys.platform != 'win32':
        return software_list

    # Registry locations to scan
    paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ)
    ]
    
    seen = set() # Avoid duplicates
    
    for hive, path, access in paths:
        try:
            with winreg.OpenKey(hive, path, 0, access) as key:
                num_subkeys, _, _ = winreg.QueryInfoKey(key)
                for i in range(num_subkeys):
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, subkey_name) as subkey:
                            try:
                                name, _ = winreg.QueryValueEx(subkey, "DisplayName")
                                version, _ = winreg.QueryValueEx(subkey, "DisplayVersion")
                                publisher = ""
                                try:
                                    publisher, _ = winreg.QueryValueEx(subkey, "Publisher")
                                except FileNotFoundError:
                                    pass
                                
                                # Normalize and deduplicate
                                name = name.strip()
                                version = version.strip()
                                publisher = publisher.strip() if publisher else ""
                                
                                if name and version:
                                    identifier = f"{name}@{version}"
                                    if identifier not in seen:
                                        seen.add(identifier)
                                        software_list.append({
                                            "name": name,
                                            "version": version,
                                            "publisher": publisher
                                        })
                            except FileNotFoundError:
                                pass # Skip keys without DisplayName or DisplayVersion
                    except OSError:
                        pass # Skip subkeys that cannot be opened
        except OSError:
            pass # Skip registry paths that do not exist
            
    # Sort alphabetically by name
    software_list.sort(key=lambda x: x["name"].lower())
    return software_list

def get_installed_patches():
    """Retrieves applied Windows hotfixes/patches via WMI with multi-tier fallbacks."""
    patches = []
    
    if sys.platform != 'win32':
        return patches
        
    # Tier 1: Modern PowerShell (Get-CimInstance and JSON serialization)
    try:
        cmd = "powershell -NoProfile -Command \"Get-CimInstance -ClassName Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn | ConvertTo-Json\""
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout.strip())
            if isinstance(data, dict):
                data = [data]
            for item in data:
                if item.get("HotFixID"):
                    patches.append({
                        "id": item["HotFixID"],
                        "description": item.get("Description", ""),
                        "installed_on": item.get("InstalledOn", "")
                    })
            if patches:
                return patches
    except Exception:
        pass

    # Tier 2: PowerShell 2.0 Fallback (Get-WmiObject with custom string formatting)
    try:
        cmd = "powershell -NoProfile -Command \"Get-WmiObject -Class Win32_QuickFixEngineering | ForEach-Object { '{0}:::{1}:::{2}' -f $_.HotFixID, $_.Description, $_.InstalledOn }\""
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        if result.returncode == 0 and result.stdout.strip():
            for line in result.stdout.strip().split("\n"):
                parts = line.strip().split(":::")
                if len(parts) >= 1 and parts[0].strip().upper().startswith("KB"):
                    patches.append({
                        "id": parts[0].strip(),
                        "description": parts[1].strip() if len(parts) > 1 else "",
                        "installed_on": parts[2].strip() if len(parts) > 2 else ""
                    })
            if patches:
                return patches
    except Exception:
        pass

    # Tier 3: WMIC CSV Fallback (Legacy CMD utility for Windows XP/7/Server 2003/2008)
    try:
        cmd = "wmic qfe get HotFixID,Description,InstalledOn /format:csv"
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        if result.returncode == 0:
            for line in result.stdout.strip().split("\n")[1:]:
                parts = line.split(",")
                if len(parts) >= 4 and parts[2].strip().upper().startswith("KB"):
                    patches.append({
                        "id": parts[2].strip(),
                        "description": parts[1].strip(),
                        "installed_on": parts[3].strip()
                    })
    except Exception:
        pass
            
    return patches

def get_running_services():
    """Queries running services via WMI or SC command for backwards compatibility."""
    services = []
    
    if sys.platform != 'win32':
        return services
        
    # Tier 1: Modern PowerShell (Get-Service and JSON)
    try:
        cmd = "powershell -NoProfile -Command \"Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name, DisplayName, Status, StartType | ConvertTo-Json\""
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout.strip())
            if isinstance(data, dict):
                data = [data]
            for item in data:
                services.append({
                    "name": item["Name"],
                    "display_name": item["DisplayName"],
                    "status": item["Status"],
                    "start_type": item.get("StartType", "Unknown")
                })
            if services:
                return services
    except Exception:
        pass
        
    # Tier 2: PowerShell 2.0 Fallback (Get-Service and custom separator formatting)
    try:
        cmd = "powershell -NoProfile -Command \"Get-Service | Where-Object {$_.Status -eq 'Running'} | ForEach-Object { '{0}:::{1}:::{2}' -f $_.Name, $_.DisplayName, $_.Status }\""
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        if result.returncode == 0 and result.stdout.strip():
            for line in result.stdout.strip().split("\n"):
                parts = line.strip().split(":::")
                if len(parts) >= 3:
                    services.append({
                        "name": parts[0].strip(),
                        "display_name": parts[1].strip(),
                        "status": parts[2].strip(),
                        "start_type": "Unknown"
                    })
            if services:
                return services
    except Exception:
        pass

    # Tier 3: sc query command line fallback (Legacy CMD query - 100% compatible on Windows NT)
    try:
        cmd = "sc query type= service state= active bufsize= 262144"
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        if result.returncode == 0:
            current_service = {}
            for line in result.stdout.split("\n"):
                line = line.strip()
                if line.upper().startswith("SERVICE_NAME:"):
                    current_service = {"name": line.split(":", 1)[1].strip()}
                elif line.upper().startswith("DISPLAY_NAME:"):
                    current_service["display_name"] = line.split(":", 1)[1].strip()
                    current_service["status"] = "Running"
                    current_service["start_type"] = "Unknown"
                    if "name" in current_service:
                        services.append(current_service.copy())
            if services:
                return services
    except Exception:
        pass
        
    return services

def run_system_enumeration():
    """Runs all enumeration tasks and returns a combined system profile."""
    return {
        "os": get_os_info(),
        "software": get_installed_software(),
        "patches": get_installed_patches(),
        "services": get_running_services()
    }
