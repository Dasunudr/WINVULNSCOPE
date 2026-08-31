# core/updater.py

import requests
import time
import urllib.parse
import hashlib
import threading
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
from core.database import add_or_update_cve, get_connection

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

class TokenBucketRateLimiter:
    """Thread-safe Token Bucket Rate Limiter compliant with NIST NVD API v2.0."""
    def __init__(self, delay=6.0):
        self.delay = delay
        self.lock = threading.Lock()
        self.last_call = 0.0

    def acquire(self):
        with self.lock:
            now = time.time()
            elapsed = now - self.last_call
            if elapsed < self.delay:
                time.sleep(self.delay - elapsed)
            self.last_call = time.time()

def get_product_cache_hash(product_name, version):
    """Calculates unique MD5 hash for a product and version pair."""
    raw = f"{product_name.strip().lower()}@{version.strip().lower()}"
    return hashlib.md5(raw.encode('utf-8')).hexdigest()

def query_single_product_nvd(term, api_key, rate_limiter, verbose=True):
    """Queries NVD API v2.0 for a single search term with rate-limiting & error handling."""
    headers = {"User-Agent": "WinVulnScope-Research-Scanner/1.0"}
    if api_key:
        headers["apiKey"] = api_key

    # Acquire rate limit token before sending request
    rate_limiter.acquire()

    encoded_term = urllib.parse.quote(term)
    url = f"{NVD_API_URL}?keywordSearch={encoded_term}&resultsPerPage=5"

    try:
        response = requests.get(url, headers=headers, timeout=12)
        if response.status_code == 200:
            data = response.json()
            vulns = data.get("vulnerabilities", [])
            extracted_cves = []

            for item in vulns:
                cve_obj = item.get("cve", {})
                cve_id = cve_obj.get("id")
                if not cve_id:
                    continue

                # English description
                desc = ""
                for d in cve_obj.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break

                # CVSS 3.1 / 3.0 metrics
                cvss_score = 5.0
                cvss_severity = "Medium"
                metrics = cve_obj.get("metrics", {})
                cvss_v31 = metrics.get("cvssMetricV31", [])
                if cvss_v31:
                    m_data = cvss_v31[0].get("cvssData", {})
                    cvss_score = m_data.get("baseScore", 5.0)
                    cvss_severity = m_data.get("baseSeverity", "Medium").capitalize()
                elif metrics.get("cvssMetricV30"):
                    m_data = metrics["cvssMetricV30"][0].get("cvssData", {})
                    cvss_score = m_data.get("baseScore", 5.0)
                    cvss_severity = m_data.get("baseSeverity", "Medium").capitalize()

                # CWE Mapping
                cwe_id = None
                weaknesses = cve_obj.get("weaknesses", [])
                for w in weaknesses:
                    for desc_item in w.get("description", []):
                        if desc_item.get("lang") == "en" and desc_item.get("value", "").startswith("CWE-"):
                            cwe_id = desc_item.get("value")
                            break
                    if cwe_id:
                        break

                extracted_cves.append({
                    "id": cve_id,
                    "description": desc or f"Disclosed vulnerability in {term}",
                    "cvss_score": cvss_score,
                    "cvss_severity": cvss_severity,
                    "cwe_id": cwe_id,
                    "affected_product": term.lower().replace(" ", "_"),
                    "affected_version": "any",
                    "mitigation": {
                        "source": "NVD NIST Advisory",
                        "guidance": f"Update {term} to the latest stable vendor release or apply the latest security patches.",
                        "reference_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                    }
                })

            if verbose:
                print(f"    [+] '{term}': Synced {len(extracted_cves)} CVEs from NVD.")
            return term, extracted_cves, None

        elif response.status_code == 403:
            return term, [], "Rate limit reached (403 Forbidden). API key recommended."
        else:
            return term, [], f"HTTP {response.status_code}"

    except Exception as e:
        return term, [], str(e)

def sync_cves_for_software(db_path, software_list, api_key=None, max_workers=3, verbose=True):
    """Multi-threaded NVD synchronization engine with token-bucket rate limiting."""
    delay = 0.6 if api_key else 6.0
    rate_limiter = TokenBucketRateLimiter(delay=delay)

    # Filter and extract search keywords
    query_names = set()
    for sw in software_list:
        name = sw.get("name", "")
        if len(name.strip()) < 3 or name.lower() in ["windows", "system", "intel", "amd", "nvidia"]:
            continue
        words = name.split()
        search_term = " ".join(words[:2])
        query_names.add(search_term)

    terms_list = list(query_names)[:10]  # Optimize to top candidate products per sync

    if verbose:
        print(f"[*] Starting Multi-Threaded NVD Synchronization ({len(terms_list)} products)...")
        print(f"[*] Rate Limiter: {delay}s pacing ({'API Key Active' if api_key else 'Public Rate Mode'}).")

    total_added = 0
    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(terms_list)))) as executor:
        future_to_term = {
            executor.submit(query_single_product_nvd, term, api_key, rate_limiter, verbose): term
            for term in terms_list
        }

        for future in as_completed(future_to_term):
            term, cves, err = future.result()
            if err and verbose:
                print(f"    [-] '{term}': {err}")
            elif cves:
                for cve_record in cves:
                    add_or_update_cve(db_path, cve_record)
                    total_added += 1

    if verbose:
        print(f"[+] Multi-threaded NVD sync complete. {total_added} vulnerability records updated in local SQLite DB.")

    return total_added

def sync_cisa_kev_database(db_path, verbose=True):
    """
    Downloads and ingests the entire official CISA Known Exploited Vulnerabilities (KEV) Catalog.
    Includes over 1,600+ actively exploited real-world CVEs with remediation actions.
    """
    if verbose:
        print("[*] Fetching official CISA Known Exploited Vulnerabilities (KEV) catalog...")
    
    headers = {"User-Agent": "WinVulnScope-Research-Scanner/1.0"}
    try:
        response = requests.get(CISA_KEV_URL, headers=headers, timeout=25)
        if response.status_code != 200:
            if verbose:
                print(f"[-] Failed to download CISA KEV feed: HTTP {response.status_code}")
            return 0, f"HTTP {response.status_code}"

        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])
        if verbose:
            print(f"[+] Downloaded {len(vulnerabilities)} active CVE records from CISA KEV catalog.")
            print("[*] Ingesting records into local SQLite database...")

        conn = get_connection(db_path)
        cursor = conn.cursor()

        # Begin fast batch transaction
        inserted_cves = 0
        inserted_mitigations = 0

        for item in vulnerabilities:
            cve_id = item.get("cveID")
            if not cve_id:
                continue

            vendor = item.get("vendorProject", "Unknown")
            product = item.get("product", "Unknown").lower().replace(" ", "_")
            short_desc = item.get("shortDescription") or item.get("vulnerabilityName") or f"Vulnerability in {vendor} {product}"
            required_action = item.get("requiredAction") or "Apply official vendor security updates immediately."
            notes = item.get("notes") or f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            ransomware = item.get("knownRansomwareCampaignUse", "Unknown")
            cwes_list = item.get("cwes", [])
            cwe_id = cwes_list[0] if cwes_list and str(cwes_list[0]).startswith("CWE-") else "CWE-20"

            # Determine CVSS severity heuristic based on ransomware campaign use and exploit context
            if ransomware.lower() == "known" or "remote code execution" in short_desc.lower():
                cvss_score = 9.8
                cvss_severity = "Critical"
            elif "privilege" in short_desc.lower() or "elevation" in short_desc.lower():
                cvss_score = 8.8
                cvss_severity = "High"
            else:
                cvss_score = 7.5
                cvss_severity = "High"

            # Ensure CWE placeholder exists
            cursor.execute("SELECT id FROM cwes WHERE id = ?", (cwe_id,))
            if not cursor.fetchone():
                cursor.execute(
                    "INSERT INTO cwes (id, name, description, educational_notes) VALUES (?, ?, ?, ?)",
                    (cwe_id, f"Weakness {cwe_id}", f"Disclosed in CISA KEV catalog for {vendor} {product}.", "Follow secure coding guidelines.")
                )

            # Upsert CVE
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
                (cve_id, short_desc, cvss_score, cvss_severity, cwe_id, product, "any")
            )
            inserted_cves += 1

            # Insert Mitigation
            cursor.execute(
                """
                SELECT id FROM mitigations 
                WHERE cve_id = ? AND guidance = ?
                """,
                (cve_id, required_action)
            )
            if not cursor.fetchone():
                cursor.execute(
                    """
                    INSERT INTO mitigations (cve_id, cwe_id, source, guidance, reference_url)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (cve_id, cwe_id, "CISA KEV Catalog", required_action, notes)
                )
                inserted_mitigations += 1

        conn.commit()
        conn.close()

        if verbose:
            print(f"[OK] Ingestion complete! Added/Updated {inserted_cves} CVEs and {inserted_mitigations} Mitigations into database.")

        return inserted_cves, None

    except Exception as e:
        if verbose:
            print(f"[-] Error syncing CISA KEV database: {e}")
        return 0, str(e)
