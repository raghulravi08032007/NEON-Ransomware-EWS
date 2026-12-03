"""
Automated Test Suite for NEON//RANSOMWARE EWS
Enhancement 4 — Threat Feed Updates (Member 4)

Covers:
1. ThreatDatabase: Schema, seed data, queries, stats, and match logging
2. ThreatFeedCollector: ThreatFox & URLhaus parsing, ransomware detection
3. ThreatMatcher: File hashing, IP/domain matching, risk +80 bump
4. Output Format: Verifies exact THREAT INTELLIGENCE MATCH template
5. Live File Evaluation: Hashing real file on disk and matching against DB
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

# Add root directory to path
root_dir = Path(__file__).resolve().parent.parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

from enhancement_4_threat_feed.threat_feed_db import ThreatDatabase
from enhancement_4_threat_feed.threat_feed_collector import (
    ThreatFeedCollector,
    is_ransomware_indicator,
)
from enhancement_4_threat_feed.threat_matcher import (
    ThreatMatcher,
    ThreatMatchResult,
    DEFAULT_THREAT_RISK,
)


class TestThreatFeedUpdates(unittest.TestCase):
    def setUp(self):
        # Use an isolated temporary database for clean test runs
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".db")
        os.close(self.temp_db_fd)
        self.db = ThreatDatabase(db_path=self.temp_db_path)
        self.matcher = ThreatMatcher(db=self.db, risk_per_match=80)

    def tearDown(self):
        try:
            if os.path.exists(self.temp_db_path):
                os.remove(self.temp_db_path)
        except OSError:
            pass

    def test_database_initialization_and_seed_data(self):
        """Verify database tables and initial seed dataset are loaded properly."""
        stats = self.db.get_stats()
        self.assertGreater(stats["total_indicators"], 20)
        self.assertGreater(stats["file_hashes"], 10)
        self.assertGreater(stats["malicious_ips"], 3)
        self.assertGreater(stats["malicious_domains"], 2)
        self.assertGreater(stats["ransomware_indicators"], 20)

    def test_indicator_normalization_and_lookups(self):
        """Verify case insensitivity and IP port stripping in lookups."""
        # LockBit hash in uppercase
        hash_upper = "D9C0258DC7FE56F91665A3D75C04C59A35E76A086B6279F0FBDF5BC06DF8B8D6"
        res = self.db.lookup_hash(hash_upper)
        self.assertIsNotNone(res)
        self.assertEqual(res["threat_family"], "LockBit 3.0")

        # IP with port lookup
        res_ip = self.db.lookup_ip("108.181.115.254:443")
        self.assertIsNotNone(res_ip)
        self.assertEqual(res_ip["threat_family"], "RansomHub")

        # IP without port matching
        res_ip_clean = self.db.lookup_ip("108.181.115.254")
        self.assertIsNotNone(res_ip_clean)

    def test_ransomware_keyword_classifier(self):
        """Test detection of ransomware families and keywords."""
        self.assertTrue(is_ransomware_indicator("LockBit 3.0 payload"))
        self.assertTrue(is_ransomware_indicator("Akira Ransomware note"))
        self.assertTrue(is_ransomware_indicator("win.ransomhub botnet_cc"))
        self.assertTrue(is_ransomware_indicator("BlackCat exfiltration"))
        self.assertFalse(is_ransomware_indicator("harmless_utility"))

    def test_threat_matcher_and_risk_increase(self):
        """Verify that a match bumps risk by +80 and records the required fields."""
        matched_results = []
        self.matcher.add_match_listener(lambda r: matched_results.append(r))

        # Test with known LockBit hash
        test_hash = "d9c0258dc7fe56f91665a3d75c04c59a35e76a086b6279f0fbdf5bc06df8b8d6"
        result = self.matcher.match_indicator(test_hash, ioc_type="File Hash", context="Unit Test")

        self.assertIsNotNone(result)
        self.assertTrue(result.matched)
        self.assertEqual(result.risk_increase, 80)
        self.assertEqual(result.ioc_type, "File Hash")
        self.assertIn("LockBit", result.threat)
        self.assertEqual(len(matched_results), 1)

        # Check that match was recorded to DB
        matches = self.db.get_recent_matches(limit=10)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["indicator"], test_hash)
        self.assertEqual(matches[0]["risk_increase"], 80)
        self.assertIn("ThreatFox", matches[0]["source"])

    def test_main_output_template(self):
        """
        Verify exact main output specified in prompt:
        THREAT INTELLIGENCE MATCH

        Indicator: abc123
        Type: File Hash
        Threat: Known Ransomware
        Risk: +80
        """
        result = self.matcher.match_indicator("abc123", ioc_type="File Hash")
        self.assertIsNotNone(result)

        expected_banner = (
            "THREAT INTELLIGENCE MATCH\n\n"
            "Indicator: abc123\n"
            "Type: File Hash\n"
            "Threat: Known Ransomware\n"
            "Risk: +80"
        )
        self.assertEqual(result.banner, expected_banner)

    def test_live_file_hash_evaluation(self):
        """Verify hashing a real file on disk and matching against threat database."""
        # Create a file containing test content matching abc123 demo
        with tempfile.NamedTemporaryFile(delete=False, mode="w", suffix=".exe") as tf:
            tf.write("Known Ransomware Mock Payload")
            temp_path = tf.name

        try:
            # Calculate file hashes
            hashes = self.matcher.compute_file_hashes(temp_path)
            self.assertIsNotNone(hashes)
            self.assertIn("sha256", hashes)
            self.assertIn("md5", hashes)

            # Store the computed hash into DB as Known Ransomware
            self.db.store_indicator({
                "indicator": hashes["sha256"],
                "ioc_type": "File Hash",
                "threat_name": "Known Ransomware",
                "threat_family": "LockBit 3.0",
                "is_ransomware": 1,
                "source": "ThreatFox (abuse.ch)",
                "confidence": 100
            })

            # Now evaluate the file path through threat_matcher
            match_res = self.matcher.match_file(temp_path)
            self.assertIsNotNone(match_res)
            self.assertTrue(match_res.matched)
            self.assertEqual(match_res.indicator, hashes["sha256"])
            self.assertEqual(match_res.risk_increase, 80)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_malicious_ip_and_domain_matches(self):
        """Verify IP and domain matches."""
        # IP match
        res_ip = self.matcher.match_ip("193.106.191.162")
        self.assertIsNotNone(res_ip)
        self.assertEqual(res_ip.ioc_type, "Malicious IP")
        self.assertEqual(res_ip.risk_increase, 80)

        # Domain match
        res_dom = self.matcher.match_domain("lockbitsupp.com")
        self.assertIsNotNone(res_dom)
        self.assertEqual(res_dom.ioc_type, "Malicious Domain")
        self.assertEqual(res_dom.risk_increase, 80)

    def test_bulk_store_and_search(self):
        """Verify high performance bulk storing and searching."""
        test_records = [
            {
                "indicator": f"198.51.100.{i}",
                "ioc_type": "Malicious IP",
                "threat_name": "Known Ransomware C2",
                "threat_family": "Akira",
                "is_ransomware": 1,
                "source": "ThreatFox",
                "confidence": 90
            }
            for i in range(50)
        ]
        count = self.db.bulk_store_indicators(test_records)
        self.assertEqual(count, 50)

        search_res = self.db.search_indicators("198.51.100", ioc_type="Malicious IP", limit=100)
        self.assertEqual(len(search_res), 50)


if __name__ == "__main__":
    unittest.main()
