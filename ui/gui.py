# ui/gui.py

import os
import sys
import json
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime

from core.database import initialize_db
from core.enumerator import run_system_enumeration
from core.correlator import correlate_system_profile
from core.analyzer import analyze_vulnerabilities
from core.mitigation import enrich_vulns_with_mitigations
from core.reporter import generate_json_report, generate_html_report, generate_pdf_report
from core.updater import sync_cves_for_software

# Modern Color Palette
COLOR_BG = "#0f172a"          # Slate 900
COLOR_CARD = "#1e293b"        # Slate 800
COLOR_CARD_ALT = "#1e1b4b"    # Indigo 950 (accent card)
COLOR_TEXT = "#f8fafc"        # Slate 50
COLOR_TEXT_MUTED = "#94a3b8"  # Slate 400
COLOR_PRIMARY = "#6366f1"     # Indigo 500
COLOR_BORDER = "#334155"      # Slate 700

# Severity Colors
COLOR_CRITICAL = "#ef4444"
COLOR_HIGH = "#f97316"
COLOR_MEDIUM = "#eab308"
COLOR_LOW = "#3b82f6"
COLOR_MITIGATED = "#10b981"

class WinVulnScopeGUI:
    def __init__(self, root, db_path):
        self.root = root
        self.db_path = db_path
        self.profile = {}
        self.vulnerabilities = []
        self.summary = {}
        
        # Default settings (100% Real Live Scan by default)
        self.simulation_mode = tk.BooleanVar(value=False)
        self.mock_file_path = tk.StringVar(value="tests/mock_system.json")
        self.export_dir = tk.StringVar(value=os.getcwd())
        self.nvd_api_key = tk.StringVar(value="")
        
        self.setup_window()
        self.setup_styles()
        self.create_widgets()
        
        # Initial scan on load
        self.run_assessment()

    def open_web_dashboard(self):
        """Starts background Flask server thread and opens browser to Web UI."""
        import webbrowser
        import threading
        def _run_server():
            try:
                from ui.web.app import app, init_scheduler
                app.config["DB_PATH"] = self.db_path
                init_scheduler()
                app.run(host="127.0.0.1", port=5000, debug=False)
            except Exception:
                pass
        threading.Thread(target=_run_server, daemon=True).start()
        webbrowser.open("http://127.0.0.1:5000/")

    def setup_window(self):
        self.root.title("WinVulnScope - Explainable Vulnerability Scanning Framework")
        self.root.geometry("1100x700")
        self.root.minsize(900, 600)
        self.root.configure(bg=COLOR_BG)

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        
        # Configure overall style parameters
        style.configure(".", background=COLOR_BG, foreground=COLOR_TEXT, fieldbackground=COLOR_CARD)
        style.configure("TFrame", background=COLOR_BG)
        
        # Notebook style (Tabs)
        style.configure("TNotebook", background=COLOR_BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=COLOR_CARD, foreground=COLOR_TEXT_MUTED,
                        padding=[12, 6], font=("Helvetica", 10, "bold"), borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", COLOR_PRIMARY)],
                  foreground=[("selected", COLOR_TEXT)])
                  
        # Treeview (Table lists)
        style.configure("Treeview", background=COLOR_CARD, foreground=COLOR_TEXT, 
                        fieldbackground=COLOR_CARD, borderwidth=0, font=("Helvetica", 9), rowheight=24)
        style.configure("Treeview.Heading", background=COLOR_BORDER, foreground=COLOR_TEXT,
                        font=("Helvetica", 9, "bold"), borderwidth=0)
        style.map("Treeview", background=[("selected", COLOR_PRIMARY)])

        # Buttons
        style.configure("TButton", background=COLOR_PRIMARY, foreground=COLOR_TEXT,
                        borderwidth=0, font=("Helvetica", 9, "bold"), padding=[10, 6])
        style.map("TButton", background=[("active", "#4f46e5"), ("disabled", COLOR_BORDER)])
        
        # Entry
        style.configure("TEntry", background=COLOR_CARD, foreground=COLOR_TEXT, fieldbackground=COLOR_CARD)

    def create_widgets(self):
        # Header banner
        header_frame = tk.Frame(self.root, bg=COLOR_CARD, height=60)
        header_frame.pack(fill="x", side="top")
        
        title_label = tk.Label(header_frame, text="WinVulnScope", font=("Helvetica", 16, "bold"),
                               bg=COLOR_CARD, fg="#818cf8")
        title_label.pack(side="left", padx=20, pady=10)
        
        subtitle_label = tk.Label(header_frame, text="Explainable Windows Vulnerability Scanner",
                                  font=("Helvetica", 9, "italic"), bg=COLOR_CARD, fg=COLOR_TEXT_MUTED)
        subtitle_label.pack(side="left", padx=10, pady=15)
        
        # Web UI Launcher button
        web_btn = tk.Button(header_frame, text="🌐 Open Web Dashboard", font=("Helvetica", 9, "bold"),
                            bg="#4f46e5", fg="#ffffff", activebackground="#4338ca", activeforeground="#ffffff",
                            relief="flat", padx=12, pady=4, cursor="hand2", command=self.open_web_dashboard)
        web_btn.pack(side="right", padx=15, pady=12)

        self.status_label = tk.Label(header_frame, text="Idle", font=("Helvetica", 9),
                                     bg=COLOR_CARD, fg="#10b981")
        self.status_label.pack(side="right", padx=10, pady=15)

        # Tabbed interface container
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Create Tab Frames
        self.tab_dash = ttk.Frame(notebook)
        self.tab_vulns = ttk.Frame(notebook)
        self.tab_sys = ttk.Frame(notebook)
        self.tab_settings = ttk.Frame(notebook)
        
        notebook.add(self.tab_dash, text=" DASHBOARD ")
        notebook.add(self.tab_vulns, text=" VULNERABILITIES ")
        notebook.add(self.tab_sys, text=" SYSTEM INVENTORY ")
        notebook.add(self.tab_settings, text=" HARDENING & SYNC ")
        
        self.build_dashboard_tab()
        self.build_vulns_tab()
        self.build_system_tab()
        self.build_settings_tab()

    # --- TAB 1: DASHBOARD ---
    def build_dashboard_tab(self):
        self.tab_dash.columnconfigure(0, weight=1)
        self.tab_dash.rowconfigure(1, weight=1)
        
        # 1. Quick Stats Row
        stats_frame = tk.Frame(self.tab_dash, bg=COLOR_BG)
        stats_frame.pack(fill="x", padx=10, pady=10)
        stats_frame.columnconfigure((0, 1, 2, 3, 4), weight=1)
        
        self.stat_widgets = {}
        sevs = [
            ("Critical", COLOR_CRITICAL),
            ("High", COLOR_HIGH),
            ("Medium", COLOR_MEDIUM),
            ("Low", COLOR_LOW),
            ("Mitigated", COLOR_MITIGATED)
        ]
        
        for idx, (lbl, color) in enumerate(sevs):
            card = tk.Frame(stats_frame, bg=COLOR_CARD, bd=1, highlightbackground=COLOR_BORDER, highlightthickness=1)
            card.grid(row=0, column=idx, padx=5, pady=5, sticky="nsew")
            
            val_lbl = tk.Label(card, text="0", font=("Helvetica", 24, "bold"), fg=color, bg=COLOR_CARD)
            val_lbl.pack(pady=(10, 2))
            
            title_lbl = tk.Label(card, text=lbl.upper(), font=("Helvetica", 8, "bold"), fg=COLOR_TEXT_MUTED, bg=COLOR_CARD)
            title_lbl.pack(pady=(0, 10))
            
            self.stat_widgets[lbl] = val_lbl

        # 2. Main Scan Trigger Frame
        control_frame = tk.Frame(self.tab_dash, bg=COLOR_CARD, bd=1, highlightbackground=COLOR_BORDER, highlightthickness=1)
        control_frame.pack(fill="x", padx=15, pady=10)
        
        # Scan Type (Live vs Simulation)
        chk_sim = tk.Checkbutton(control_frame, text="Simulation Mode (Mock System Data)",
                                 variable=self.simulation_mode, bg=COLOR_CARD, fg=COLOR_TEXT,
                                 activebackground=COLOR_CARD, activeforeground=COLOR_TEXT,
                                 selectcolor=COLOR_BG)
        chk_sim.pack(side="left", padx=15, pady=15)
        
        btn_run = ttk.Button(control_frame, text="RUN VULNERABILITY SCAN", command=self.run_assessment)
        btn_run.pack(side="right", padx=15, pady=10)
        
        # 3. Overview Grid (OS info + Recent Findings table)
        grid_frame = tk.Frame(self.tab_dash, bg=COLOR_BG)
        grid_frame.pack(fill="both", expand=True, padx=10, pady=5)
        grid_frame.columnconfigure(0, weight=1)
        grid_frame.columnconfigure(1, weight=2)
        grid_frame.rowconfigure(0, weight=1)
        
        # Left Side: System Info Snapshot
        sys_snap = tk.Frame(grid_frame, bg=COLOR_CARD, bd=1, highlightbackground=COLOR_BORDER, highlightthickness=1)
        sys_snap.grid(row=0, column=0, padx=5, pady=5, sticky="nsew")
        
        tk.Label(sys_snap, text="TARGET ENVIRONMENT PROFILE", font=("Helvetica", 10, "bold"),
                 fg=COLOR_TEXT, bg=COLOR_CARD).pack(anchor="w", padx=15, pady=(15, 10))
                 
        self.os_snap_lbl = tk.Label(sys_snap, text="OS: -\nBuild: -\nArch: -\nInstalled Apps: -",
                                    font=("Helvetica", 9), fg=COLOR_TEXT_MUTED, bg=COLOR_CARD, justify="left")
        self.os_snap_lbl.pack(anchor="w", padx=15, pady=5)
        
        # Right Side: Recent Critical/High Vulns list
        vuln_snap = tk.Frame(grid_frame, bg=COLOR_CARD, bd=1, highlightbackground=COLOR_BORDER, highlightthickness=1)
        vuln_snap.grid(row=0, column=1, padx=5, pady=5, sticky="nsew")
        
        tk.Label(vuln_snap, text="VULNERABILITY ASSESSMENT SUMMARY", font=("Helvetica", 10, "bold"),
                 fg=COLOR_TEXT, bg=COLOR_CARD).pack(anchor="w", padx=15, pady=(15, 10))
                 
        self.tree_dash = ttk.Treeview(vuln_snap, columns=("cve", "comp", "severity", "status"), show="headings")
        self.tree_dash.heading("cve", text="CVE ID")
        self.tree_dash.heading("comp", text="COMPONENT")
        self.tree_dash.heading("severity", text="SEVERITY")
        self.tree_dash.heading("status", text="STATUS")
        
        self.tree_dash.column("cve", width=100, anchor="center")
        self.tree_dash.column("comp", width=180, anchor="w")
        self.tree_dash.column("severity", width=80, anchor="center")
        self.tree_dash.column("status", width=80, anchor="center")
        
        self.tree_dash.pack(fill="both", expand=True, padx=15, pady=10)

    # --- TAB 2: VULNERABILITIES DETAILED VIEWER ---
    def build_vulns_tab(self):
        # Paned Window for split screen: Left is list, Right is rich explanation
        paned = tk.PanedWindow(self.tab_vulns, orient="horizontal", bg=COLOR_BORDER, bd=1)
        paned.pack(fill="both", expand=True, padx=5, pady=5)
        
        # Left Panel (Listbox list)
        left_frame = tk.Frame(paned, bg=COLOR_BG)
        paned.add(left_frame, minsize=300)
        
        tk.Label(left_frame, text="Identified Weaknesses", font=("Helvetica", 10, "bold"), bg=COLOR_BG).pack(anchor="w", padx=10, pady=5)
        
        self.list_vulns = tk.Listbox(left_frame, bg=COLOR_CARD, fg=COLOR_TEXT, selectbackground=COLOR_PRIMARY,
                                     borderwidth=0, highlightthickness=1, highlightbackground=COLOR_BORDER,
                                     font=("Courier", 9))
        self.list_vulns.pack(fill="both", expand=True, padx=10, pady=5)
        self.list_vulns.bind("<<ListboxSelect>>", self.on_vuln_selected)
        
        # Right Panel (Details text with scrollbar)
        right_frame = tk.Frame(paned, bg=COLOR_CARD)
        paned.add(right_frame, minsize=500)
        
        tk.Label(right_frame, text="Explainable Cause & Mitigation Analysis", font=("Helvetica", 10, "bold"),
                 fg=COLOR_PRIMARY, bg=COLOR_CARD).pack(anchor="w", padx=15, pady=10)
                 
        scroll = tk.Scrollbar(right_frame)
        scroll.pack(side="right", fill="y")
        
        self.text_details = tk.Text(right_frame, bg=COLOR_CARD, fg=COLOR_TEXT, borderwidth=0, wrap="word",
                                    yscrollcommand=scroll.set, font=("Helvetica", 10), padx=15, pady=10)
        self.text_details.pack(fill="both", expand=True)
        scroll.config(command=self.text_details.yview)
        
        # Define Text Tags for colorized output
        self.text_details.tag_config("heading", font=("Helvetica", 13, "bold"), foreground=COLOR_TEXT)
        self.text_details.tag_config("cve_title", font=("Helvetica", 14, "bold"), foreground=COLOR_PRIMARY)
        self.text_details.tag_config("meta", font=("Helvetica", 9, "italic"), foreground=COLOR_TEXT_MUTED)
        self.text_details.tag_config("cwe_section", font=("Helvetica", 10, "bold"), foreground="#818cf8")
        self.text_details.tag_config("cwe_box", background="#1e1b4b", lmargin1=10, rmargin=10, lmargin2=15)
        self.text_details.tag_config("mit_section", font=("Helvetica", 10, "bold"), foreground=COLOR_MITIGATED)
        self.text_details.tag_config("mit_box", background="#022c22", lmargin1=10, rmargin=10, lmargin2=15)
        self.text_details.tag_config("spacing", font=("Helvetica", 5))

    # --- TAB 3: SYSTEM PROFILE ---
    def build_system_tab(self):
        # Left: Search Software, Right: Applied patches/Running services tabs
        paned = tk.PanedWindow(self.tab_sys, orient="horizontal", bg=COLOR_BORDER, bd=1)
        paned.pack(fill="both", expand=True, padx=5, pady=5)
        
        # Left Panel (Software Inventory)
        soft_frame = tk.Frame(paned, bg=COLOR_BG)
        paned.add(soft_frame, minsize=400)
        
        tk.Label(soft_frame, text="Software Inventory", font=("Helvetica", 10, "bold"), bg=COLOR_BG).pack(anchor="w", padx=10, pady=5)
        
        # Search Box
        search_frame = tk.Frame(soft_frame, bg=COLOR_BG)
        search_frame.pack(fill="x", padx=10, pady=5)
        
        tk.Label(search_frame, text="Search: ", bg=COLOR_BG, fg=COLOR_TEXT_MUTED).pack(side="left")
        self.entry_search = ttk.Entry(search_frame)
        self.entry_search.pack(fill="x", expand=True, side="left", padx=5)
        self.entry_search.bind("<KeyRelease>", self.filter_software_list)
        
        # Software Treeview
        self.tree_soft = ttk.Treeview(soft_frame, columns=("name", "version", "publisher"), show="headings")
        self.tree_soft.heading("name", text="DISPLAY NAME")
        self.tree_soft.heading("version", text="VERSION")
        self.tree_soft.heading("publisher", text="PUBLISHER")
        self.tree_soft.column("name", width=180, anchor="w")
        self.tree_soft.column("version", width=100, anchor="center")
        self.tree_soft.column("publisher", width=120, anchor="w")
        self.tree_soft.pack(fill="both", expand=True, padx=10, pady=5)
        
        # Right Panel (Sub tabs for Patches & Services)
        right_tab_container = ttk.Notebook(paned)
        paned.add(right_tab_container, minsize=400)
        
        # Patches Tab
        self.tab_patches = ttk.Frame(right_tab_container)
        self.tree_patches = ttk.Treeview(self.tab_patches, columns=("id", "desc", "date"), show="headings")
        self.tree_patches.heading("id", text="HOTFIX ID")
        self.tree_patches.heading("desc", text="DESCRIPTION")
        self.tree_patches.heading("date", text="INSTALLED ON")
        self.tree_patches.column("id", width=100, anchor="center")
        self.tree_patches.column("desc", width=180, anchor="w")
        self.tree_patches.column("date", width=120, anchor="center")
        self.tree_patches.pack(fill="both", expand=True, padx=5, pady=5)
        right_tab_container.add(self.tab_patches, text=" HOTFIX PATCHES ")
        
        # Services Tab
        self.tab_services = ttk.Frame(right_tab_container)
        self.tree_services = ttk.Treeview(self.tab_services, columns=("name", "disp", "status"), show="headings")
        self.tree_services.heading("name", text="SERVICE NAME")
        self.tree_services.heading("disp", text="DISPLAY NAME")
        self.tree_services.heading("status", text="STATUS")
        self.tree_services.column("name", width=120, anchor="w")
        self.tree_services.column("disp", width=180, anchor="w")
        self.tree_services.column("status", width=100, anchor="center")
        self.tree_services.pack(fill="both", expand=True, padx=5, pady=5)
        right_tab_container.add(self.tab_services, text=" ACTIVE SERVICES ")

    # --- TAB 4: SETTINGS, SYNC & EXPORTS ---
    def build_settings_tab(self):
        self.tab_settings.columnconfigure(0, weight=1)
        
        # 1. NVD Sync Section
        sync_frame = tk.LabelFrame(self.tab_settings, text="NVD CVE Data Synchronization", font=("Helvetica", 9, "bold"),
                                   bg=COLOR_CARD, fg=COLOR_TEXT, bd=1, highlightbackground=COLOR_BORDER, padx=15, pady=15)
        sync_frame.pack(fill="x", padx=15, pady=10)
        
        sync_frame.columnconfigure(1, weight=1)
        
        tk.Label(sync_frame, text="NVD API Key (Optional):", bg=COLOR_CARD, fg=COLOR_TEXT_MUTED).grid(row=0, column=0, sticky="w", pady=5)
        entry_key = ttk.Entry(sync_frame, textvariable=self.nvd_api_key, show="*")
        entry_key.grid(row=0, column=1, sticky="ew", padx=10, pady=5)
        
        btn_sync = ttk.Button(sync_frame, text="SYNC NVD FOR INSTALLED SOFTWARE", command=self.trigger_nvd_sync)
        btn_sync.grid(row=0, column=2, padx=5, pady=5)
        
        sync_desc = tk.Label(sync_frame, text="Note: Sync checks NVD API for CVEs matching your local software inventory. Without a key, requests are throttled.",
                             font=("Helvetica", 8, "italic"), bg=COLOR_CARD, fg=COLOR_TEXT_MUTED)
        sync_desc.grid(row=1, column=0, columnspan=3, sticky="w", pady=(5, 0))

        # 2. Simulation Settings
        sim_frame = tk.LabelFrame(self.tab_settings, text="Simulation Files Configuration", font=("Helvetica", 9, "bold"),
                                  bg=COLOR_CARD, fg=COLOR_TEXT, bd=1, highlightbackground=COLOR_BORDER, padx=15, pady=15)
        sim_frame.pack(fill="x", padx=15, pady=10)
        sim_frame.columnconfigure(1, weight=1)
        
        tk.Label(sim_frame, text="Mock System File Path:", bg=COLOR_CARD, fg=COLOR_TEXT_MUTED).grid(row=0, column=0, sticky="w", pady=5)
        entry_file = ttk.Entry(sim_frame, textvariable=self.mock_file_path)
        entry_file.grid(row=0, column=1, sticky="ew", padx=10, pady=5)
        
        btn_browse_file = ttk.Button(sim_frame, text="BROWSE...", command=self.browse_mock_file)
        btn_browse_file.grid(row=0, column=2, padx=5, pady=5)

        # 3. Reports Export Configuration
        report_frame = tk.LabelFrame(self.tab_settings, text="Export Vulnerability Assessment Reports", font=("Helvetica", 9, "bold"),
                                     bg=COLOR_CARD, fg=COLOR_TEXT, bd=1, highlightbackground=COLOR_BORDER, padx=15, pady=15)
        report_frame.pack(fill="x", padx=15, pady=10)
        report_frame.columnconfigure(1, weight=1)
        
        tk.Label(report_frame, text="Export Directory:", bg=COLOR_CARD, fg=COLOR_TEXT_MUTED).grid(row=0, column=0, sticky="w", pady=5)
        entry_dir = ttk.Entry(report_frame, textvariable=self.export_dir)
        entry_dir.grid(row=0, column=1, sticky="ew", padx=10, pady=5)
        
        btn_browse_dir = ttk.Button(report_frame, text="BROWSE...", command=self.browse_export_dir)
        btn_browse_dir.grid(row=0, column=2, padx=5, pady=5)
        
        btn_box = tk.Frame(report_frame, bg=COLOR_CARD)
        btn_box.grid(row=1, column=0, columnspan=3, pady=(15, 0))
        
        ttk.Button(btn_box, text="EXPORT JSON REPORT", command=lambda: self.export_reports("json")).pack(side="left", padx=10)
        ttk.Button(btn_box, text="EXPORT HTML DASHBOARD", command=lambda: self.export_reports("html")).pack(side="left", padx=10)
        ttk.Button(btn_box, text="EXPORT PDF REPORT", command=lambda: self.export_reports("pdf")).pack(side="left", padx=10)

    # --- BUTTON & INTERACTION HANDLERS ---
    def browse_mock_file(self):
        path = filedialog.askopenfilename(filetypes=[("JSON Files", "*.json")])
        if path:
            self.mock_file_path.set(path)
            
    def browse_export_dir(self):
        path = filedialog.askdirectory()
        if path:
            self.export_dir.set(path)
            
    def run_assessment(self):
        self.status_label.config(text="Scanning...", fg=COLOR_YELLOW)
        self.root.update_idletasks()
        
        # Initialize SQLite DB
        initialize_db(self.db_path)
        
        try:
            # 1. Profile gathering
            if self.simulation_mode.get():
                path = self.mock_file_path.get()
                if not os.path.exists(path):
                    messagebox.showerror("Error", f"Simulation file not found: {path}")
                    self.status_label.config(text="Error", fg=COLOR_CRITICAL)
                    return
                with open(path, "r", encoding="utf-8") as f:
                    self.profile = json.load(f)
            else:
                self.profile = run_system_enumeration()
                
            # 2. Correlate
            raw_vulns = correlate_system_profile(self.db_path, self.profile)
            
            # 3. Analyze
            analysis = analyze_vulnerabilities(self.db_path, raw_vulns)
            self.vulnerabilities = enrich_vulns_with_mitigations(self.db_path, analysis["items"])
            self.summary = analysis["summary"]
            
            # Update GUI Elements
            self.update_dashboard_ui()
            self.update_vulns_list_ui()
            self.update_system_inventory_ui()
            
            self.status_label.config(text="Scan Complete", fg=COLOR_GREEN)
        except Exception as e:
            messagebox.showerror("Scan Error", f"An error occurred during scanning: {e}")
            self.status_label.config(text="Error", fg=COLOR_CRITICAL)

    def update_dashboard_ui(self):
        counts = self.summary.get("counts", {})
        
        # Set Stat Labels
        self.stat_widgets["Critical"].config(text=str(counts.get("Critical", 0)))
        self.stat_widgets["High"].config(text=str(counts.get("High", 0)))
        self.stat_widgets["Medium"].config(text=str(counts.get("Medium", 0)))
        self.stat_widgets["Low"].config(text=str(counts.get("Low", 0)))
        self.stat_widgets["Mitigated"].config(text=str(counts.get("Mitigated", 0)))
        
        # Set System Snapshot Label
        os_info = self.profile.get("os", {})
        self.os_snap_lbl.config(
            text=f"Target OS:  {os_info.get('os_name')}\n"
                 f"Version:    {os_info.get('version')} (Build {os_info.get('build')})\n"
                 f"Arch:       {os_info.get('architecture')}\n"
                 f"Software:   {len(self.profile.get('software', []))} installed products detected\n"
                 f"Hotfixes:   {len(self.profile.get('patches', []))} patches installed\n"
                 f"Services:   {len(self.profile.get('services', []))} active processes"
        )
        
        # Populate Dashboard Tree (Clear and load top findings)
        for row in self.tree_dash.get_children():
            self.tree_dash.delete(row)
            
        for item in self.vulnerabilities[:15]:  # Show first 15 findings
            self.tree_dash.insert("", "end", values=(
                item["cve_id"],
                item["component"],
                item["cvss_severity"],
                item["status"]
            ))

    def update_vulns_list_ui(self):
        self.list_vulns.delete(0, tk.END)
        for item in self.vulnerabilities:
            status_symbol = "[✓]" if item["status"] == "Mitigated" else "[!]"
            self.list_vulns.insert(tk.END, f"{status_symbol} {item['cve_id']} - {item['cvss_severity']} ({item['cvss_score']}) - {item['component']}")
            
        # Select first item if list is not empty
        if self.vulnerabilities:
            self.list_vulns.selection_set(0)
            self.on_vuln_selected(None)
        else:
            self.text_details.delete("1.0", tk.END)
            self.text_details.insert(tk.END, "No vulnerabilities detected on the system.")

    def on_vuln_selected(self, event):
        selection = self.list_vulns.curselection()
        if not selection:
            return
            
        idx = selection[0]
        vuln = self.vulnerabilities[idx]
        
        # Clear Text
        self.text_details.delete("1.0", tk.END)
        
        # 1. Header (CVE ID & CVSS Score)
        color_tag = vuln["cvss_severity"]
        status_text = " [ACTIVE]" if vuln["status"] == "Active" else f" [MITIGATED via KB {vuln['mitigated_by']}]"
        
        self.text_details.insert(tk.END, f"{vuln['cve_id']}", "cve_title")
        self.text_details.insert(tk.END, f"  Severity: {vuln['cvss_severity']} (CVSS Score: {vuln['cvss_score']}){status_text}\n", "heading")
        self.text_details.insert(tk.END, f"Target Component: {vuln['component']} (Installed Version: {vuln['installed_version']})\n\n", "meta")
        
        # 2. Plain English Explanation (Non-Technical)
        if vuln.get("plain_english"):
            self.text_details.insert(tk.END, "💡 WHAT DOES THIS MEAN IN PLAIN ENGLISH? (NON-TECHNICAL):\n", "heading")
            self.text_details.insert(tk.END, f"{vuln['plain_english']}\n\n")
            
        if vuln.get("business_impact"):
            self.text_details.insert(tk.END, "⚠️ REAL-WORLD RISK & IMPACT:\n", "heading")
            self.text_details.insert(tk.END, f"{vuln['business_impact']}\n\n")

        # 3. Non-Technical Step-by-Step Fix Guide
        if vuln.get("non_tech_steps"):
            self.text_details.insert(tk.END, "🛠️ STEP-BY-STEP FIX GUIDE:\n", "mit_section")
            for step in vuln["non_tech_steps"]:
                self.text_details.insert(tk.END, f"  • {step}\n")
            self.text_details.insert(tk.END, "\n")

        # 4. Technical CWE Root Cause Analysis
        self.text_details.insert(tk.END, "🧠 ROOT CAUSE ANALYSIS (Explainable Security):\n", "cwe_section")
        
        cwe_box_txt = f"\n  Weakness Definition: {vuln.get('cwe_id')} - {vuln.get('cwe_name')}\n"
        cwe_box_txt += f"  Technical Summary: {vuln.get('cwe_description')}\n"
        if vuln.get('cwe_educational_notes'):
            cwe_box_txt += f"\n  Educational Context:\n  {vuln['cwe_educational_notes']}\n"
        
        self.text_details.insert(tk.END, cwe_box_txt, "cwe_box")
        self.text_details.insert(tk.END, "\n\n", "spacing")
        
        # 5. Technical Mitigations
        self.text_details.insert(tk.END, "🛡️ SYSTEM HARDENING & REMEDIATION CHECKLIST:\n", "mit_section")
        
        mit_box_txt = "\n"
        for idx_m, mit in enumerate(vuln.get("mitigations", [])):
            mit_box_txt += f"  [{idx_m + 1}] {mit['type']} (Source: {mit['source']})\n"
            mit_box_txt += f"      Guidance: {mit['guidance']}\n"
            if mit.get("reference_url"):
                mit_box_txt += f"      Advisory: {mit['reference_url']}\n"
            mit_box_txt += "\n"
            
        self.text_details.insert(tk.END, mit_box_txt, "mit_box")
        self.text_details.insert(tk.END, "\n\n", "spacing")

        # 6. Verified External Learning Links
        if vuln.get("more_links"):
            self.text_details.insert(tk.END, "📚 OFFICIAL LEARNING & VERIFIED REFERENCE LINKS:\n", "cwe_section")
            for link in vuln["more_links"]:
                self.text_details.insert(tk.END, f"  • {link['title']}\n    URL: {link['url']}\n    Note: {link.get('description', '')}\n\n")

    def update_system_inventory_ui(self):
        # Software list
        for row in self.tree_soft.get_children():
            self.tree_soft.delete(row)
        for sw in self.profile.get("software", []):
            self.tree_soft.insert("", "end", values=(sw["name"], sw["version"], sw["publisher"]))
            
        # Hotfixes list
        for row in self.tree_patches.get_children():
            self.tree_patches.delete(row)
        for p in self.profile.get("patches", []):
            self.tree_patches.insert("", "end", values=(p["id"], p["description"], p["installed_on"]))
            
        # Services list
        for row in self.tree_services.get_children():
            self.tree_services.delete(row)
        for s in self.profile.get("services", []):
            self.tree_services.insert("", "end", values=(s["name"], s["display_name"], s["status"]))

    def filter_software_list(self, event):
        query = self.entry_search.get().lower()
        # Clear list
        for row in self.tree_soft.get_children():
            self.tree_soft.delete(row)
        # Re-insert matches
        for sw in self.profile.get("software", []):
            if query in sw["name"].lower() or query in sw["publisher"].lower():
                self.tree_soft.insert("", "end", values=(sw["name"], sw["version"], sw["publisher"]))

    def trigger_nvd_sync(self):
        # Requires software profile to be populated
        if not self.profile.get("software"):
            messagebox.showwarning("Sync Warning", "Software profile is empty. Run a scan first to populate the local software inventory.")
            return
            
        self.status_label.config(text="Syncing NVD...", fg=COLOR_YELLOW)
        self.root.update_idletasks()
        
        # Run sync in thread or block briefly (with feedback)
        confirm = messagebox.askyesno("Sync NVD Data", "Synchronizing NVD data involves calling external APIs which might take some time. Do you want to continue?")
        if not confirm:
            self.status_label.config(text="Idle", fg=COLOR_GREEN)
            return
            
        try:
            added = sync_cves_for_software(
                self.db_path,
                self.profile.get("software", []),
                api_key=self.nvd_api_key.get()
            )
            messagebox.showinfo("Sync Success", f"Successfully updated local SQLite database. Added/updated {added} CVEs.")
            # Run scan again to update with new CVE matches
            self.run_assessment()
        except Exception as e:
            messagebox.showerror("Sync Error", f"Failed to sync with NVD: {e}")
            self.status_label.config(text="Error", fg=COLOR_CRITICAL)

    def export_reports(self, fmt):
        if not self.vulnerabilities:
            messagebox.showwarning("Export Error", "No scan results available to export. Run a scan first.")
            return
            
        dest_dir = self.export_dir.get()
        if not os.path.exists(dest_dir):
            os.makedirs(dest_dir, exist_ok=True)
            
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_data = {
            "os": self.profile.get("os", {}),
            "software": self.profile.get("software", []),
            "vulnerabilities": self.vulnerabilities,
            "summary": self.summary
        }
        
        try:
            if fmt == "json":
                path = os.path.join(dest_dir, f"report_{timestamp}.json")
                generate_json_report(report_data, path)
                messagebox.showinfo("Export Successful", f"JSON report saved to:\n{path}")
            elif fmt == "html":
                path = os.path.join(dest_dir, f"report_{timestamp}.html")
                generate_html_report(report_data, path)
                messagebox.showinfo("Export Successful", f"Interactive HTML dashboard saved to:\n{path}")
            elif fmt == "pdf":
                path = os.path.join(dest_dir, f"report_{timestamp}.pdf")
                generate_pdf_report(report_data, path)
                messagebox.showinfo("Export Successful", f"PDF report saved to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Failed", f"Could not generate report: {e}")
