# tests/test_scanner.py

import unittest
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.correlator import parse_version, compare_versions, matches_version_constraint, normalize_product_name, check_patch_mitigation
from core.database import initialize_db, get_cve, get_cwe, get_mitigations
from core.security_auditor import run_security_baseline_audit, get_uac_status, get_firewall_status
from core.domain_auditor import audit_active_directory, get_domain_membership

class TestWinVulnScope(unittest.TestCase):
    def test_version_parsing(self):
        self.assertEqual(parse_version("116.0.5845.187"), [116, 0, 5845, 187])
        self.assertEqual(parse_version("6.23"), [6, 23])
        self.assertEqual(parse_version("2.0-beta9"), [2, 0, 9])
        self.assertEqual(parse_version("any"), [])
        self.assertEqual(parse_version(None), [])
        
    def test_version_comparison(self):
        self.assertTrue(compare_versions([100, 0], '<', [116, 0]))
        self.assertTrue(compare_versions([116, 0, 5845, 187], '>=', [116, 0]))
        self.assertTrue(compare_versions([6, 10], '<=', [6, 23]))
        self.assertTrue(compare_versions([6, 23], '==', [6, 23, 0]))
        self.assertFalse(compare_versions([117, 0], '<', [116, 0]))
        
    def test_version_constraints(self):
        self.assertTrue(matches_version_constraint("100.0.4896.75", "<116.0.5845.187"))
        self.assertTrue(matches_version_constraint("6.10", "<6.23"))
        self.assertTrue(matches_version_constraint("2.14.1", ">=2.0-beta9,<=2.15.0"))
        self.assertTrue(matches_version_constraint("10.0.22631.3500", ">=10.0.22000,<=10.0.22631.3880"))
        self.assertFalse(matches_version_constraint("120.0", "<116.0"))
        
    def test_product_normalization(self):
        self.assertEqual(normalize_product_name("Google Chrome"), "google_chrome")
        self.assertEqual(normalize_product_name("RARLAB WinRAR"), "winrar")
        self.assertEqual(normalize_product_name("7-Zip 26.02 (x64)"), "7zip")
        self.assertEqual(normalize_product_name("Microsoft 365 - en-us"), "microsoft_365")
        self.assertEqual(normalize_product_name("Microsoft Windows 10 Pro"), "microsoft_windows_10_pro")

    def test_patch_mitigation_override(self):
        mitigations = [
            {"cve_id": "CVE-2024-30051", "guidance": "Apply security update KB5037771"}
        ]
        installed_patches_unmitigated = [{"id": "KB5000000"}]
        installed_patches_mitigated = [{"id": "KB5037771"}]

        is_mitigated_1, kb1 = check_patch_mitigation("CVE-2024-30051", installed_patches_unmitigated, mitigations)
        self.assertFalse(is_mitigated_1)
        self.assertIsNone(kb1)

        is_mitigated_2, kb2 = check_patch_mitigation("CVE-2024-30051", installed_patches_mitigated, mitigations)
        self.assertTrue(is_mitigated_2)
        self.assertEqual(kb2, "KB5037771")

    def test_security_baseline_audit(self):
        audit = run_security_baseline_audit()
        self.assertIn("posture_score", audit)
        self.assertIn("checks", audit)
        self.assertGreater(len(audit["checks"]), 0)
        self.assertIn(audit["checks"][0]["status"], ["PASS", "FAIL", "WARNING"])

    def test_domain_auditor(self):
        membership = get_domain_membership()
        self.assertIn("is_domain_joined", membership)
        self.assertIn("domain_name", membership)

        ad_audit = audit_active_directory(simulate=True)
        self.assertEqual(ad_audit["status"], "Domain-Active")
        self.assertGreater(len(ad_audit["domain_policies"]), 0)

    def test_database_initialization(self):
        test_db_path = "tests/test_winvulnscope.db"
        if os.path.exists(test_db_path):
            os.remove(test_db_path)
            
        try:
            initialize_db(test_db_path)
            self.assertTrue(os.path.exists(test_db_path))
            
            # Verify 2024 CVE and CWE seed data
            cve = get_cve(test_db_path, "CVE-2024-38063")
            self.assertIsNotNone(cve)
            self.assertEqual(cve["cwe_id"], "CWE-787")
            self.assertEqual(cve["cvss_severity"], "Critical")
            
            cwe = get_cwe(test_db_path, "CWE-787")
            self.assertIsNotNone(cwe)
            self.assertEqual(cwe["name"], "Out-of-bounds Write")

            mits = get_mitigations(test_db_path, cve_id="CVE-2024-38063")
            self.assertGreater(len(mits), 0)
        finally:
            if os.path.exists(test_db_path):
                os.remove(test_db_path)

if __name__ == '__main__':
    unittest.main()
