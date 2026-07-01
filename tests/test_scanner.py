# tests/test_scanner.py

import unittest
import os
import sys

# Add root folder to python path to import modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.correlator import parse_version, compare_versions, matches_version_constraint, normalize_product_name
from core.database import initialize_db, get_cve, get_cwe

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
        self.assertFalse(matches_version_constraint("120.0", "<116.0"))
        
    def test_product_normalization(self):
        self.assertEqual(normalize_product_name("Google Chrome"), "google_chrome")
        self.assertEqual(normalize_product_name("RARLAB WinRAR"), "winrar")
        self.assertEqual(normalize_product_name("Microsoft Windows 10 Pro"), "microsoft_windows_10_pro")

    def test_database_initialization(self):
        test_db_path = "tests/test_winvulnscope.db"
        
        # Remove old test DB if it exists
        if os.path.exists(test_db_path):
            os.remove(test_db_path)
            
        try:
            # Initialize database
            initialize_db(test_db_path)
            self.assertTrue(os.path.exists(test_db_path))
            
            # Verify seed data exists
            cve = get_cve(test_db_path, "CVE-2017-0144")
            self.assertIsNotNone(cve)
            self.assertEqual(cve["cwe_id"], "CWE-119")
            
            cwe = get_cwe(test_db_path, "CWE-119")
            self.assertIsNotNone(cwe)
            self.assertIn("Improper Restriction of Operations", cwe["name"])
        finally:
            # Clean up test DB
            if os.path.exists(test_db_path):
                os.remove(test_db_path)

if __name__ == '__main__':
    unittest.main()
