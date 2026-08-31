# web_main.py
"""Standalone Web Launcher entrypoint for WinVulnScope."""

import os
import sys
import time
import webbrowser
import threading

# Handle PyInstaller temporary bundle directory
if getattr(sys, 'frozen', False):
    PROJECT_ROOT = sys._MEIPASS
    BASE_DIR = os.path.dirname(sys.executable)
else:
    PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
    BASE_DIR = PROJECT_ROOT

sys.path.insert(0, PROJECT_ROOT)

from core.database import initialize_db
from ui.web.app import app, init_scheduler

def open_browser():
    """Wait for Flask server to boot, then open default web browser."""
    time.sleep(1.2)
    webbrowser.open("http://127.0.0.1:5000/")

def main():
    print("=" * 65)
    print("        WinVulnScope - Web Dashboard Server")
    print("=" * 65)
    print("[*] Initializing local database and vulnerability knowledge base...")
    
    db_path = os.path.join(BASE_DIR, "data", "winvulnscope.db")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    initialize_db(db_path)
    
    app.config["DB_PATH"] = db_path
    init_scheduler()
    
    print("[*] Starting Web Server at: http://127.0.0.1:5000/")
    print("[*] Launching web browser automatically...")
    print("[!] Press Ctrl+C in this window to stop the server.")
    print("=" * 65 + "\n")
    
    # Launch browser in a background thread
    threading.Thread(target=open_browser, daemon=True).start()
    
    try:
        app.run(host="127.0.0.1", port=5000, debug=False)
    except KeyboardInterrupt:
        print("\n[*] Stopping WinVulnScope Web Server...")

if __name__ == "__main__":
    main()
