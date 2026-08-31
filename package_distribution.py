# package_distribution.py
"""
Builds the complete standalone deployment package for WinVulnScope.
Outputs a self-contained folder 'dist/WinVulnScope_Portable/' and 'dist/WinVulnScope_Deployment_Package.zip'.
"""

import os
import sys
import shutil
import zipfile
import subprocess

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(PROJECT_ROOT, "dist")
PORTABLE_DIR = os.path.join(DIST_DIR, "WinVulnScope_Portable")
ZIP_OUTPUT = os.path.join(DIST_DIR, "WinVulnScope_Deployment_Package.zip")

def build_executable():
    print("=" * 65)
    print("   STEP 1: Compiling Standalone Binary with PyInstaller")
    print("=" * 65)
    
    python_exe = sys.executable
    spec_file = os.path.join(PROJECT_ROOT, "WinVulnScope_Build.spec")
    
    cmd = [python_exe, "-m", "PyInstaller", "--noconfirm", spec_file]
    result = subprocess.run(cmd, cwd=PROJECT_ROOT)
    if result.returncode != 0:
        print("[-] PyInstaller compilation failed!")
        sys.exit(1)
    print("[+] PyInstaller compilation successful.")

def assemble_portable_package():
    print("\n" + "=" * 65)
    print("   STEP 2: Assembling Portable Distribution Package")
    print("=" * 65)
    
    if os.path.exists(PORTABLE_DIR):
        shutil.rmtree(PORTABLE_DIR)
    os.makedirs(PORTABLE_DIR, exist_ok=True)
    
    # 1. Copy Compiled Executable
    src_exe = os.path.join(DIST_DIR, "WinVulnScope_Engine.exe")
    dst_exe = os.path.join(PORTABLE_DIR, "WinVulnScope.exe")
    shutil.copy2(src_exe, dst_exe)
    try:
        shutil.copy2(src_exe, os.path.join(DIST_DIR, "WinVulnScope.exe"))
    except Exception:
        pass
    print(f" [+] Copied: WinVulnScope.exe ({round(os.path.getsize(dst_exe)/(1024*1024), 2)} MB)")
    
    # 2. Copy Data Folder (Pre-seeded DB & Config)
    dst_data = os.path.join(PORTABLE_DIR, "data")
    os.makedirs(dst_data, exist_ok=True)
    
    src_db = os.path.join(PROJECT_ROOT, "data", "winvulnscope.db")
    if os.path.exists(src_db):
        shutil.copy2(src_db, os.path.join(dst_data, "winvulnscope.db"))
        
    src_cfg = os.path.join(PROJECT_ROOT, "data", "config.json")
    if os.path.exists(src_cfg):
        shutil.copy2(src_cfg, os.path.join(dst_data, "config.json"))
    print(" [+] Pre-seeded database and configuration catalog.")

    # 3. Create Reports directory
    dst_reports = os.path.join(PORTABLE_DIR, "reports")
    os.makedirs(dst_reports, exist_ok=True)
    
    # 4. Create 1-Click Batch Launchers
    launchers = {
        "Start_Web_Dashboard.bat": (
            "@echo off\n"
            "title WinVulnScope - Interactive Web Dashboard\n"
            "cd /d \"%~dp0\"\n"
            "echo ============================================================\n"
            "echo      WinVulnScope - Web Dashboard Server\n"
            "echo ============================================================\n"
            "echo [*] Starting Web Server on http://127.0.0.1:5000/\n"
            "echo [*] Launching Web Browser...\n"
            "start /wait WinVulnScope.exe --web\n"
            "pause\n"
        ),
        "Start_Desktop_GUI.bat": (
            "@echo off\n"
            "title WinVulnScope - Desktop Application\n"
            "cd /d \"%~dp0\"\n"
            "echo [*] Launching WinVulnScope Desktop GUI Window...\n"
            "start \"\" WinVulnScope.exe\n"
        ),
        "Run_Instant_Scan.bat": (
            "@echo off\n"
            "title WinVulnScope - Live Host Vulnerability Assessment\n"
            "cd /d \"%~dp0\"\n"
            "echo ============================================================\n"
            "echo      WinVulnScope - Live Host Security Assessment (CLI)\n"
            "echo ============================================================\n"
            "echo [*] Scanning live system components, Registry, and Hotfixes...\n"
            "start /wait WinVulnScope.exe --cli\n"
            "echo.\n"
            "echo [OK] Assessment complete! Reports saved in 'reports/' folder.\n"
            "echo ============================================================\n"
            "pause\n"
        ),
        "Run_Security_Audit.bat": (
            "@echo off\n"
            "title WinVulnScope - CIS / NIST Baseline Audit\n"
            "cd /d \"%~dp0\"\n"
            "echo ============================================================\n"
            "echo      WinVulnScope - Security Baseline & Domain Policy Audit\n"
            "echo ============================================================\n"
            "echo [*] Auditing UAC, Firewall, Defender, BitLocker & Unquoted Paths...\n"
            "start /wait WinVulnScope.exe --audit-security\n"
            "echo.\n"
            "echo [OK] Audit completed.\n"
            "echo ============================================================\n"
            "pause\n"
        ),
        "Run_Benchmark.bat": (
            "@echo off\n"
            "title WinVulnScope - System Benchmark Suite\n"
            "cd /d \"%~dp0\"\n"
            "echo ============================================================\n"
            "echo      WinVulnScope - Performance Benchmark & Telemetry\n"
            "echo ============================================================\n"
            "echo [*] Running empirical benchmark suite...\n"
            "start /wait WinVulnScope.exe --benchmark\n"
            "echo.\n"
            "echo [OK] Benchmark completed.\n"
            "echo ============================================================\n"
            "pause\n"
        )
    }
    
    for filename, content in launchers.items():
        filepath = os.path.join(PORTABLE_DIR, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)
        print(f" [+] Created Launcher: {filename}")
        
    # 5. Create README.txt Instructions
    readme_text = (
        "================================================================================\n"
        "                  WinVulnScope - Standalone Deployment Package                  \n"
        "                Explainable Windows Vulnerability Scanner                       \n"
        "================================================================================\n\n"
        "HOW TO RUN ON ANY TARGET WINDOWS MACHINE (No Python or Installation Required):\n\n"
        "1. INTERACTIVE WEB DASHBOARD (Recommended):\n"
        "   Double-click 'Start_Web_Dashboard.bat' or 'WinVulnScope.exe'.\n"
        "   Your default browser will open automatically to: http://127.0.0.1:5000/\n\n"
        "2. DESKTOP GUI APPLICATION:\n"
        "   Double-click 'Start_Desktop_GUI.bat'.\n\n"
        "3. LIVE TERMINAL SCAN:\n"
        "   Double-click 'Run_Instant_Scan.bat'.\n"
        "   Outputs will be saved automatically as JSON, HTML, and PDF in the 'reports/' folder.\n\n"
        "4. CIS / NIST SECURITY BASELINE AUDIT:\n"
        "   Double-click 'Run_Security_Audit.bat'.\n\n"
        "REQUIREMENTS:\n"
        " • Windows 10, Windows 11, Windows Server 2016/2019/2022 (64-bit)\n"
        " • Administrator privileges recommended for complete Registry/WMI interrogation\n"
        "================================================================================\n"
    )
    with open(os.path.join(PORTABLE_DIR, "README.txt"), "w", encoding="utf-8") as f:
        f.write(readme_text)
    print(" [+] Created README.txt target environment guide.")

def create_zip_archive():
    print("\n" + "=" * 65)
    print("   STEP 3: Creating Single Deployment Zip Archive")
    print("=" * 65)
    
    if os.path.exists(ZIP_OUTPUT):
        os.remove(ZIP_OUTPUT)
        
    with zipfile.ZipFile(ZIP_OUTPUT, "w", zipfile.ZIP_DEFLATED) as zipf:
        for root, dirs, files in os.walk(PORTABLE_DIR):
            for file in files:
                file_path = os.path.join(root, file)
                arcname = os.path.relpath(file_path, os.path.dirname(PORTABLE_DIR))
                zipf.write(file_path, arcname)
                
    zip_size_mb = round(os.path.getsize(ZIP_OUTPUT) / (1024 * 1024), 2)
    print(f"[+] Successfully generated Deployment Archive:")
    print(f"    Location: {ZIP_OUTPUT}")
    print(f"    Size:     {zip_size_mb} MB")
    print("=" * 65 + "\n")

if __name__ == "__main__":
    build_executable()
    assemble_portable_package()
    create_zip_archive()
