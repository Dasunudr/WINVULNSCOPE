import os
import argparse
import sys
import io

# When running in PyInstaller without a console (console=False), attach to parent console if run from CMD/PowerShell
if sys.platform == 'win32':
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        if kernel32.AttachConsole(-1): # Attach to parent console if available
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", buffering=1)
            sys.stderr = open("CONOUT$", "w", encoding="utf-8", buffering=1)
    except Exception:
        pass

# Fallback for standalone windowed execution without console
if sys.stdout is None:
    sys.stdout = io.StringIO()
if sys.stderr is None:
    sys.stderr = io.StringIO()

# Configure terminal encoding to UTF-8 on Windows
try:
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    if hasattr(sys.stderr, 'reconfigure'):
        sys.stderr.reconfigure(encoding='utf-8')
except Exception:
    pass

from core.database import initialize_db
from ui.cli import run_cli_scan

# Paths configuration (Supports both source script & PyInstaller compiled .exe)
if getattr(sys, 'frozen', False):
    PROJECT_ROOT = sys._MEIPASS
    BASE_DIR = os.path.dirname(sys.executable)
else:
    PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
    BASE_DIR = PROJECT_ROOT

DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "winvulnscope.db")
DEFAULT_MOCK_PATH = os.path.join(PROJECT_ROOT, "tests", "mock_system.json")

def main():
    parser = argparse.ArgumentParser(description="WinVulnScope - Explainable Windows Vulnerability Scanner")
    
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--cli", action="store_true", help="Launch in Command Line Interface (CLI) mode")
    group.add_argument("--gui", action="store_true", help="Launch in Graphical User Interface (GUI) mode (Default)")
    group.add_argument("--web", action="store_true", help="Launch local Flask Web Server dashboard")
    
    parser.add_argument("--benchmark", action="store_true", help="Execute empirical performance & accuracy benchmark suite.")
    parser.add_argument("--audit-security", action="store_true", help="Run standalone Windows Security Baseline & Domain policy audit.")
    parser.add_argument("--simulate", "-s", type=str, nargs="?", const=DEFAULT_MOCK_PATH,
                        help="Run assessment in simulation mode using a mock profile JSON. Defaults to tests/mock_system.json if flag is set.")
    parser.add_argument("--output", "-o", type=str, default=os.path.join(BASE_DIR, "reports"),
                        help="Output directory to save reports (JSON, HTML, PDF). Defaults to 'reports/' next to executable.")
    parser.add_argument("--sync", action="store_true", help="Run NVD API synchronization for local software cache, then exit.")
    parser.add_argument("--sync-cisa", action="store_true", help="Download and ingest entire CISA Known Exploited Vulnerabilities catalog (all actively exploited CVEs).")
    parser.add_argument("--api-key", type=str, help="NVD REST API Key (optional, for higher rate limits during sync).")
    parser.add_argument("--db", type=str, default=DEFAULT_DB_PATH, help="Path to the SQLite database.")
    
    args = parser.parse_args()

    # Create directories if they do not exist
    os.makedirs(os.path.dirname(args.db), exist_ok=True)
    os.makedirs(args.output, exist_ok=True)

    # Initialize DB (creates tables & populates seed data)
    initialize_db(args.db)

    # If --benchmark is requested, run empirical benchmark suite
    if args.benchmark:
        from tests.benchmark_suite import run_performance_benchmarking
        run_performance_benchmarking(db_path=args.db, output_dir=os.path.join(args.output, "benchmarks"))
        sys.exit(0)

    # If --audit-security is requested, run security baseline check
    if args.audit_security:
        from core.security_auditor import run_security_baseline_audit
        from core.domain_auditor import audit_active_directory
        print("\n" + "="*60)
        print("     WINVULNSCOPE WINDOWS SECURITY BASELINE & DOMAIN AUDIT")
        print("="*60)
        sec = run_security_baseline_audit()
        print(f"[*] Security Baseline Posture Score: {sec['posture_score']}/100")
        print(f"[*] Total Checks: {sec['summary']['total_checks']} (Passed: {sec['summary']['passed']}, Failed: {sec['summary']['failed']}, Warnings: {sec['summary']['warnings']})\n")
        for c in sec["checks"]:
            status_tag = f"[{c['status']}]"
            print(f" • {status_tag:<10} {c['rule_name']}")
            print(f"   Current:      {c['current_value']}")
            print(f"   Recommended:  {c['recommended_value']}")
            if c['status'] == 'FAIL':
                print(f"   Remediation:  {c['remediation_cmd']}")
            print()
        
        dom = audit_active_directory()
        print(f"[*] Domain / Fleet Status: {dom['message']}")
        print("="*60 + "\n")
        sys.exit(0)

    # If --sync-cisa is requested from CLI, ingest all CISA KEV CVEs
    if args.sync_cisa:
        from core.updater import sync_cisa_kev_database
        print("[*] Launching CISA Known Exploited Vulnerabilities (KEV) synchronization...")
        count, err = sync_cisa_kev_database(args.db, verbose=True)
        if err:
            print(f"[-] CISA KEV Sync failed: {err}")
            sys.exit(1)
        print(f"[+] Done! Successfully synchronized {count} actively exploited CVEs into local SQLite database.")
        sys.exit(0)

    # If --sync is requested from CLI, run it and exit
    if args.sync:
        from core.enumerator import run_system_enumeration
        from core.updater import sync_cves_for_software
        
        print("[*] Gathering local software for synchronization...")
        profile = run_system_enumeration()
        sync_cves_for_software(args.db, profile.get("software", []), api_key=args.api_key)
        sys.exit(0)

    # Mode Dispatch:
    # 1. CLI scan mode
    if args.cli:
        run_cli_scan(args.db, simulate_path=args.simulate, output_dir=args.output)
        sys.exit(0)

    # 2. Web Dashboard mode (if --web passed)
    if args.web:
        import webbrowser
        import threading
        import time
        from ui.web.app import app, init_scheduler

        app.config["DB_PATH"] = args.db
        init_scheduler()

        def _open_browser():
            time.sleep(1.0)
            webbrowser.open("http://127.0.0.1:5000/")

        threading.Thread(target=_open_browser, daemon=True).start()

        try:
            app.run(host="127.0.0.1", port=5000, debug=False)
        finally:
            from ui.web.app import scheduler
            if scheduler and scheduler.is_alive():
                scheduler.stop()
                scheduler.join()
        sys.exit(0)

    # 3. Default: Launch Tkinter Desktop Application (or fallback to Web Dashboard)
    try:
        import tkinter as tk
        from ui.gui import WinVulnScopeGUI
        root = tk.Tk()
        gui_app = WinVulnScopeGUI(root, args.db)
        if args.simulate:
            gui_app.simulation_mode.set(True)
            gui_app.mock_file_path.set(args.simulate)
        else:
            gui_app.simulation_mode.set(False)
        gui_app.export_dir.set(args.output)
        if args.api_key:
            gui_app.nvd_api_key.set(args.api_key)
        root.mainloop()
        sys.exit(0)
    except Exception:
        # Fallback to Web Dashboard
        import webbrowser
        import threading
        import time
        from ui.web.app import app, init_scheduler

        app.config["DB_PATH"] = args.db
        init_scheduler()

        def _open_browser():
            time.sleep(1.0)
            webbrowser.open("http://127.0.0.1:5000/")

        threading.Thread(target=_open_browser, daemon=True).start()

        try:
            app.run(host="127.0.0.1", port=5000, debug=False)
        finally:
            from ui.web.app import scheduler
            if scheduler and scheduler.is_alive():
                scheduler.stop()
                scheduler.join()
        sys.exit(0)

def show_error_dialog(title, message):
    """Displays a native Windows MessageBox on unhandled runtime errors."""
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, str(message), str(title), 0x10)
    except Exception:
        pass

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        err_msg = traceback.format_exc()
        try:
            log_path = os.path.join(BASE_DIR, "WinVulnScope_Crash_Log.txt")
            with open(log_path, "w", encoding="utf-8") as f:
                f.write(err_msg)
        except Exception:
            pass
        show_error_dialog("WinVulnScope - Error", f"WinVulnScope encountered an unexpected error:\n\n{e}\n\nLog saved to: WinVulnScope_Crash_Log.txt")
        sys.exit(1)
