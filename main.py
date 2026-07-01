# main.py

import os
import argparse
import sys

# Configure terminal encoding to UTF-8 on Windows to prevent UnicodeEncodeErrors
try:
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
except AttributeError:
    pass

from core.database import initialize_db
from ui.cli import run_cli_scan

# Paths configuration
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(PROJECT_ROOT, "data", "winvulnscope.db")
DEFAULT_MOCK_PATH = os.path.join(PROJECT_ROOT, "tests", "mock_system.json")

def main():
    parser = argparse.ArgumentParser(description="WinVulnScope - Explainable Windows Vulnerability Scanner")
    
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--cli", action="store_true", help="Launch in Command Line Interface (CLI) mode")
    group.add_argument("--gui", action="store_true", help="Launch in Graphical User Interface (GUI) mode (Default)")
    group.add_argument("--web", action="store_true", help="Launch local Flask Web Server dashboard")
    
    parser.add_argument("--simulate", "-s", type=str, nargs="?", const=DEFAULT_MOCK_PATH,
                        help="Run assessment in simulation mode using a mock profile JSON. Defaults to tests/mock_system.json if flag is set.")
    parser.add_argument("--output", "-o", type=str, default=os.path.join(PROJECT_ROOT, "reports"),
                        help="Output directory to save reports (JSON, HTML, PDF). Defaults to 'reports/' in the project directory.")
    parser.add_argument("--sync", action="store_true", help="Run NVD API synchronization for local software cache, then exit.")
    parser.add_argument("--api-key", type=str, help="NVD REST API Key (optional, for higher rate limits during sync).")
    parser.add_argument("--db", type=str, default=DEFAULT_DB_PATH, help="Path to the SQLite database.")
    
    args = parser.parse_args()

    # Create directories if they do not exist
    os.makedirs(os.path.dirname(args.db), exist_ok=True)
    os.makedirs(args.output, exist_ok=True)

    # Initialize DB (creates tables & populates seed data)
    initialize_db(args.db)

    # If --sync is requested from CLI, run it and exit
    if args.sync:
        from core.enumerator import run_system_enumeration
        from core.updater import sync_cves_for_software
        
        print("[*] Gathering local software for synchronization...")
        profile = run_system_enumeration()
        sync_cves_for_software(args.db, profile.get("software", []), api_key=args.api_key)
        sys.exit(0)

    # If --web is triggered, boot Flask web app
    if args.web:
        from ui.web.app import app, init_scheduler
        app.config["DB_PATH"] = args.db
        init_scheduler()
        
        print("\n[*] Starting local web server...")
        print("[*] Dashboard available at: http://127.0.0.1:5000/")
        print("[!] Press Ctrl+C to stop the server.\n")
        
        try:
            app.run(host="127.0.0.1", port=5000, debug=False)
        finally:
            from ui.web.app import scheduler
            if scheduler and scheduler.is_alive():
                print("[*] Stopping background scheduler thread...")
                scheduler.stop()
                scheduler.join()
        sys.exit(0)

    # Check for mode (force CLI if requested, or if Tkinter/X11 isn't available)
    if args.cli:
        run_cli_scan(args.db, simulate_path=args.simulate, output_dir=args.output)
    else:
        try:
            import tkinter as tk
            from ui.gui import WinVulnScopeGUI
            
            # Start Tkinter application
            root = tk.Tk()
            
            # If a simulation path is specified, set it in the GUI
            app = WinVulnScopeGUI(root, args.db)
            if args.simulate:
                app.simulation_mode.set(True)
                app.mock_file_path.set(args.simulate)
            else:
                app.simulation_mode.set(False)
                
            app.export_dir.set(args.output)
            if args.api_key:
                app.nvd_api_key.set(args.api_key)
                
            # Run scan initially to refresh UI
            app.run_assessment()
            
            root.mainloop()
        except ImportError:
            print("[!] Tkinter/GUI components not available. Falling back to CLI mode...")
            run_cli_scan(args.db, simulate_path=args.simulate, output_dir=args.output)
        except Exception as e:
            print(f"[!] Failed to launch GUI: {e}. Falling back to CLI mode...")
            run_cli_scan(args.db, simulate_path=args.simulate, output_dir=args.output)

if __name__ == "__main__":
    main()
