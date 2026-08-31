import sqlite3
import os
import sys

if getattr(sys, 'frozen', False):
    PROJECT_ROOT = sys._MEIPASS
    BASE_DIR = os.path.dirname(sys.executable)
else:
    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    BASE_DIR = PROJECT_ROOT

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from data.seed_data import CWES, CVES, MITIGATIONS  # noqa: E402


def get_connection(db_path):
    """Establishes connection to the SQLite database."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

def initialize_db(db_path):
    """Creates tables and populates them with seed data if they are empty."""
    db_dir = os.path.dirname(db_path)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    conn = get_connection(db_path)
    cursor = conn.cursor()
    
    # 1. Create cwes table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cwes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        educational_notes TEXT
    )
    """)
    
    # 2. Create cves table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cves (
        id TEXT PRIMARY KEY,
        description TEXT NOT NULL,
        cvss_score REAL,
        cvss_severity TEXT,
        cwe_id TEXT,
        affected_product TEXT,
        affected_version TEXT,
        FOREIGN KEY (cwe_id) REFERENCES cwes (id)
    )
    """)
    
    # 3. Create mitigations table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mitigations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cve_id TEXT,
        cwe_id TEXT,
        source TEXT NOT NULL,
        guidance TEXT NOT NULL,
        reference_url TEXT,
        FOREIGN KEY (cve_id) REFERENCES cves (id),
        FOREIGN KEY (cwe_id) REFERENCES cwes (id)
    )
    """)

    # 4. Create scan_history table for trend analysis & posture drift
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        scan_mode TEXT NOT NULL,
        total_vulns INTEGER NOT NULL,
        active_vulns INTEGER NOT NULL,
        mitigated_vulns INTEGER NOT NULL,
        critical_count INTEGER NOT NULL,
        high_count INTEGER NOT NULL,
        medium_count INTEGER NOT NULL,
        low_count INTEGER NOT NULL,
        posture_score REAL,
        raw_json TEXT
    )
    """)
    
    conn.commit()
    
    # Seed / Upsert CWES
    for cwe in CWES:
        cursor.execute(
            """
            INSERT INTO cwes (id, name, description, educational_notes)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name=excluded.name,
                description=excluded.description,
                educational_notes=excluded.educational_notes
            """,
            (cwe["id"], cwe["name"], cwe["description"], cwe["educational_notes"])
        )
        
    # Seed / Upsert CVES
    for cve in CVES:
        cursor.execute(
            """
            INSERT INTO cves (id, description, cvss_score, cvss_severity, cwe_id, affected_product, affected_version)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                description=excluded.description,
                cvss_score=excluded.cvss_score,
                cvss_severity=excluded.cvss_severity,
                cwe_id=excluded.cwe_id,
                affected_product=excluded.affected_product,
                affected_version=excluded.affected_version
            """,
            (cve["id"], cve["description"], cve["cvss_score"], cve["cvss_severity"], cve["cwe_id"], cve["affected_product"], cve["affected_version"])
        )
        
    # Seed / Sync MITIGATIONS
    for mit in MITIGATIONS:
        cursor.execute(
            """
            SELECT id FROM mitigations 
            WHERE (cve_id = ? OR (cve_id IS NULL AND ? IS NULL))
              AND (cwe_id = ? OR (cwe_id IS NULL AND ? IS NULL))
              AND guidance = ?
            """,
            (mit.get("cve_id"), mit.get("cve_id"), mit.get("cwe_id"), mit.get("cwe_id"), mit["guidance"])
        )
        if not cursor.fetchone():
            cursor.execute(
                "INSERT INTO mitigations (cve_id, cwe_id, source, guidance, reference_url) VALUES (?, ?, ?, ?, ?)",
                (mit.get("cve_id"), mit.get("cwe_id"), mit["source"], mit["guidance"], mit.get("reference_url"))
            )
        
    conn.commit()
    conn.close()


def get_cve(db_path, cve_id):
    """Retrieves a specific CVE entry."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM cves WHERE id = ?", (cve_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


def get_cwe(db_path, cwe_id):
    """Retrieves a specific CWE entry."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM cwes WHERE id = ?", (cwe_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


def get_mitigations(db_path, cve_id=None, cwe_id=None):
    """Retrieves mitigations associated with a CVE and/or CWE."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    query = "SELECT * FROM mitigations WHERE 1=1"
    params = []

    if cve_id:
        query += " AND (cve_id = ? OR cve_id IS NULL)"
        params.append(cve_id)
    if cwe_id:
        query += " AND (cwe_id = ? OR cwe_id IS NULL)"
        params.append(cwe_id)

    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def query_vulnerabilities_by_product(db_path, product_name):
    """Queries CVEs that match the given product name."""
    if not product_name:
        return []

    conn = get_connection(db_path)
    cursor = conn.cursor()
    # Perform an exact match on the product name to prevent false positives
    cursor.execute(
        "SELECT * FROM cves WHERE affected_product = ?",
        (product_name,)
    )
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_or_update_cve(db_path, cve_data):
    """Inserts or updates a CVE in the database (used for API sync)."""
    conn = get_connection(db_path)
    cursor = conn.cursor()

    # Ensure CWE exists if specified
    if cve_data.get("cwe_id"):
        cursor.execute(
            "SELECT id FROM cwes WHERE id = ?",
            (cve_data["cwe_id"],)
        )
        if not cursor.fetchone():
            # Create a placeholder CWE
            cursor.execute(
                "INSERT INTO cwes (id, name, description, educational_notes) VALUES (?, ?, ?, ?)",
                (
                    cve_data["cwe_id"],
                    "CWE Root Category",
                    "Details synchronized from NVD.",
                    "No educational notes cached."
                )
            )

    cursor.execute(
        """
        INSERT OR REPLACE INTO cves (
            id,
            description,
            cvss_score,
            cvss_severity,
            cwe_id,
            affected_product,
            affected_version
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            cve_data["id"],
            cve_data["description"],
            cve_data.get("cvss_score"),
            cve_data.get("cvss_severity"),
            cve_data.get("cwe_id"),
            cve_data.get("affected_product"),
            cve_data.get("affected_version")
        )
    )

    if cve_data.get("mitigation"):
        cursor.execute(
            """
            INSERT INTO mitigations (
                cve_id,
                cwe_id,
                source,
                guidance,
                reference_url
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                cve_data["id"],
                cve_data.get("cwe_id"),
                cve_data["mitigation"].get("source", "NVD Sync"),
                cve_data["mitigation"]["guidance"],
                cve_data["mitigation"].get("reference_url")
            )
        )

    conn.commit()
    conn.close()
