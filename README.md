# WinVulnScope

An Explainable Vulnerability Scanning Framework for Windows Systems using CVE, CWE, and CVSS standards.

WinVulnScope is a lightweight, educational vulnerability assessment framework designed for students, security researchers, and small organizations. Unlike typical enterprise scanning engines, WinVulnScope places **explainability and usability first**, mapping discovered Common Vulnerabilities and Exposures (CVEs) to their root-cause software weaknesses (CWEs) and providing actionable, compliance-aligned mitigations (NIST, CIS, Microsoft-aligned).

---

## Key Features
- **Local Passive Scanning**: Enumerates operating system details, installed applications, hotfix patches, and active services entirely offline via Registry and Windows Management Instrumentation (WMI).
- **Explainable root-cause mapping**: Translates dry CVE descriptions into comprehensive CWE classifications, illustrating *why* a vulnerability occurs and *how* developers can prevent it.
- **Remediation & Hardening**: Maps vulnerabilities to actionable mitigations, highlighting which KB updates or system configurations (e.g. disabling SMBv1, stopping Spooler) address the risk.
- **Triple User Interface**:
  - A modern, dark-themed **Web Dashboard** (`Flask` + HTML/CSS/JS) with scanning progress bar animations, filter chips, inventory searches, settings panel, and detail dialog overlays.
  - A responsive desktop **Graphical User Interface (GUI)** using Python's native `tkinter`.
  - A colorized **Command Line Interface (CLI)** for automated scripting and terminal execution.
- **Background Scanning Scheduler**: A multi-threaded background worker that runs periodic passive checks and automatically drafts and emails a PDF vulnerability assessment report to your administrator email at the end of the day.
- **Active Alerts**:
  - **Desktop (PC) Toast Notifications**: Native Windows Balloon tooltip alerts triggered via PowerShell.
  - **SMTP Email Alerts**: Connects securely to mail servers (e.g. Gmail SMTP) to dispatch real-time summaries and PDF reports.
- **Simulation Mode**: Includes mock system profiles to test vulnerability correlation, report generation, and database matching even if the host machine is fully updated.
- **NVD API Synchronization**: Dynamic updates for local software products via the National Vulnerability Database (NVD) REST API (v2.0) with rate-limiting support.
- **Multi-Format Reporting**: Generates interactive HTML dashboards, machine-readable JSON files, and printable PDF reports.

---

## System Architecture

```
winvulnscope/
│
├── core/
│   ├── database.py       # SQLite database initialization & seeding
│   ├── enumerator.py     # Windows OS, software, patch, & service enumeration
│   ├── correlator.py     # Version constraint checking & KB patch mitigation
│   ├── analyzer.py       # CWE enrichment & severity counter statistics
│   ├── mitigation.py     # Maps CVE/CWE to Microsoft, CIS, and NIST guidance
│   ├── notifier.py       # Windows Toast alerts & SMTP Email handlers
│   ├── scheduler.py      # Background thread for daily reports & alerts
│   └── reporter.py       # JSON, HTML, and PDF report builders
│
├── data/
│   ├── seed_data.py      # Local database seed containing CWE definitions & key CVEs
│   └── config.json       # Settings file managing alerts, paths, and scheduler states
│
├── ui/
│   ├── cli.py            # Terminal interface
│   ├── gui.py            # Tkinter-based desktop dashboard
│   └── web/              # Local Flask Web Server
│       ├── app.py        # Controller routing API endpoints
│       ├── templates/
│       │   └── index.html # HTML Layout
│       └── static/
│           ├── css/
│           │   └── styles.css # Slate glassmorphism stylesheet
│           └── js/
│               └── app.js     # AJAX progress animations & modal handlers
│
├── tests/
│   └── mock_system.json  # Simulates vulnerable software versions for testing
│
├── main.py               # Central routing entry point (handles CLI, GUI, and Web)
├── requirements.txt      # Project dependencies
└── README.md             # Documentation
```

---

## Installation & Setup

### Prerequisites
- Windows OS (recommended for live system scans, though simulation mode runs cross-platform).
- Python 3.8 or higher.

### Steps
1. Navigate to the project root directory:
   ```powershell
   cd "c:\Users\dasun's one\Documents\Research"
   ```
2. Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   ```
3. Install the required Python packages:
   ```powershell
   pip install -r requirements.txt
   ```

---

## Usage Instructions

WinVulnScope provides various commands and arguments to customize its behavior.

### 1. Launching the Web Dashboard (Recommended)
Run with the `--web` flag to boot the Flask application locally:
```powershell
.venv\Scripts\python main.py --web
```
Open your browser and navigate to: **`http://127.0.0.1:5000/`**

### 2. Launching the desktop GUI
Run without parameters (or with the `--gui` flag) to launch the interactive, dark-themed window:
```powershell
.venv\Scripts\python main.py
```

### 3. Launching the CLI Scanner
Run in command-line mode to print findings directly to the console:
```powershell
.venv\Scripts\python main.py --cli
```

![Figure 4.1: Coloured CLI scan output, including CWE root-cause detail](reports/screenshots/figure_4_1_cli_scan.png)


### 4. Simulation Mode (Highly Recommended for Testing)
To view the correlation engine, CWE descriptions, and mitigation reports in action, run a simulation scanning a pre-loaded vulnerable environment:
```powershell
# Web Simulation: Launch with --web, then toggle 'Simulation Mode' in the Settings Tab
.venv\Scripts\python main.py --web

# CLI Simulation
.venv\Scripts\python main.py --cli --simulate

# GUI Simulation
.venv\Scripts\python main.py --simulate
```

### 5. Running a Periodic NVD Sync
To query the NVD API and download the latest CVE definitions for your installed software into the local SQLite database cache:
```powershell
.venv\Scripts\python main.py --sync
```
*Note: If you have an NVD API Key, pass it using `--api-key <key>` to bypass public rate-limits (requires 6 seconds spacing otherwise).*

---

## How Vulnerability Correlation Works

1. **Information Gathering**: The `enumerator` retrieves your system configuration.
2. **Product Normalization**: Software names are cleaned (e.g. `Google Chrome 100.0` is converted to `google_chrome` with version `100.0.4896.75`).
3. **Database Querying**: The `correlator` matches the normalized product names against the local SQLite database (`winvulnscope.db`).
4. **Constraint Parsing**: Version boundaries (e.g., `<6.23` or `>=2.0,<=2.15.0`) are compared using standard dot-separated integer parsing.
5. **Mitigation Validation**: The engine checks the host's hotfix list. If a cumulative update matching the CVE's remediation guidance is installed (e.g. `KB5037771` for Windows DWM), the status is marked as **"Mitigated"** instead of **"Active"**, highlighting active hardening.
