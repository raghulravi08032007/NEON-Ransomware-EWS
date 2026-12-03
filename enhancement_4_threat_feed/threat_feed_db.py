"""
Local Threat Intelligence Database Manager for NEON//RANSOMWARE EWS
Enhancement 4 — Threat Feed Updates

Manages SQLite storage for:
- Malicious IPs
- Malicious Domains
- File Hashes (MD5, SHA256, SHA1)
- Ransomware Indicators & Threat Families
- Match History and Sync Logs
"""

import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

from .seed_data import SEED_INDICATORS

DB_FILENAME = "threat_intelligence.db"


class ThreatDatabase:
    """Thread-safe SQLite database manager for local threat intelligence storage."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            base_dir = Path(__file__).resolve().parent
            self.db_path = str(base_dir / DB_FILENAME)
        else:
            self.db_path = str(db_path)

        self._lock = threading.Lock()
        self.initialize_database()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize_database(self) -> None:
        """Create tables, indexes, and seed initial ransomware dataset if empty."""
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()

                # Indicators table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS indicators (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        indicator TEXT UNIQUE NOT NULL,
                        ioc_type TEXT NOT NULL,
                        threat_name TEXT NOT NULL,
                        threat_family TEXT DEFAULT 'Generic Malware',
                        is_ransomware INTEGER DEFAULT 0,
                        source TEXT NOT NULL,
                        confidence INTEGER DEFAULT 100,
                        first_seen TEXT,
                        last_updated TEXT,
                        tags TEXT DEFAULT '',
                        raw_metadata TEXT DEFAULT ''
                    )
                """)

                # Indexes for lightning-fast matching
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ind_value ON indicators(indicator)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ind_type ON indicators(ioc_type)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ind_ransom ON indicators(is_ransomware)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ind_family ON indicators(threat_family)")

                # Threat matches audit table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS threat_matches (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        indicator TEXT NOT NULL,
                        ioc_type TEXT NOT NULL,
                        threat TEXT NOT NULL,
                        threat_family TEXT,
                        risk_increase INTEGER DEFAULT 80,
                        source TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        context TEXT DEFAULT ''
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_matches_time ON threat_matches(timestamp)")

                # Sync logs table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS feed_sync_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        source TEXT NOT NULL,
                        status TEXT NOT NULL,
                        indicators_fetched INTEGER DEFAULT 0,
                        indicators_added INTEGER DEFAULT 0,
                        last_update TEXT NOT NULL,
                        error_message TEXT DEFAULT ''
                    )
                """)

                conn.commit()

                # Check if indicators table is empty, and populate seed data if so
                cursor.execute("SELECT COUNT(*) AS cnt FROM indicators")
                count = cursor.fetchone()["cnt"]
                if count == 0:
                    self._populate_seed_data(cursor)
                    conn.commit()

            finally:
                conn.close()

    def _populate_seed_data(self, cursor: sqlite3.Cursor) -> None:
        """Preload vetted real-world ransomware indicators."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        seed_records = []
        for item in SEED_INDICATORS:
            norm_val = self.normalize_indicator(item["indicator"])
            seed_records.append((
                norm_val,
                item.get("ioc_type", "Ransomware Indicator"),
                item.get("threat_name", "Known Ransomware"),
                item.get("threat_family", "Ransomware"),
                item.get("is_ransomware", 1),
                item.get("source", "ThreatFox (abuse.ch)"),
                item.get("confidence", 100),
                now,
                now,
                item.get("tags", "ransomware"),
                "Offline Verified Seed Dataset"
            ))

        cursor.executemany("""
            INSERT OR REPLACE INTO indicators (
                indicator, ioc_type, threat_name, threat_family,
                is_ransomware, source, confidence, first_seen,
                last_updated, tags, raw_metadata
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, seed_records)

    @staticmethod
    def normalize_indicator(val: str) -> str:
        """Strip spaces and normalize for consistent matching."""
        if not val:
            return ""
        val = val.strip().lower()
        # Remove surrounding quotes if present
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            val = val[1:-1].strip()
        return val

    def store_indicator(self, record: Dict[str, Any]) -> bool:
        """Store or update a single indicator."""
        return self.bulk_store_indicators([record]) > 0

    def bulk_store_indicators(self, records: List[Dict[str, Any]]) -> int:
        """Bulk upsert indicators into local SQLite database for maximum speed."""
        if not records:
            return 0

        rows = []
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for r in records:
            ind = self.normalize_indicator(r.get("indicator", ""))
            if not ind:
                continue

            ioc_type = r.get("ioc_type", "Generic Indicator")
            threat_name = r.get("threat_name", "Known Malicious Activity")
            threat_family = r.get("threat_family", "Generic Malware")
            is_ransomware = 1 if r.get("is_ransomware") else 0
            source = r.get("source", "Threat Feed")
            confidence = int(r.get("confidence", 100))
            first_seen = r.get("first_seen", now)
            last_updated = r.get("last_updated", now)
            tags = r.get("tags", "")
            raw = str(r.get("raw_metadata", ""))

            rows.append((
                ind, ioc_type, threat_name, threat_family, is_ransomware,
                source, confidence, first_seen, last_updated, tags, raw
            ))

        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.executemany("""
                    INSERT INTO indicators (
                        indicator, ioc_type, threat_name, threat_family,
                        is_ransomware, source, confidence, first_seen,
                        last_updated, tags, raw_metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(indicator) DO UPDATE SET
                        ioc_type = excluded.ioc_type,
                        threat_name = excluded.threat_name,
                        threat_family = excluded.threat_family,
                        is_ransomware = max(indicators.is_ransomware, excluded.is_ransomware),
                        source = excluded.source,
                        confidence = excluded.confidence,
                        last_updated = excluded.last_updated,
                        tags = excluded.tags,
                        raw_metadata = excluded.raw_metadata
                """, rows)
                conn.commit()
                return len(rows)
            finally:
                conn.close()

    def lookup_indicator(self, val: str, ioc_type: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """
        Fast lookup of an indicator against the local threat database.
        Supports normalized exact lookup, IP with/without port, and hashes.
        """
        if not val:
            return None

        norm_val = self.normalize_indicator(val)

        candidates = [norm_val]
        # If IP:port, also check the IP without port
        if ":" in norm_val and not norm_val.startswith("http"):
            parts = norm_val.split(":")
            if len(parts) == 2 and parts[1].isdigit():
                candidates.append(parts[0])

        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                for cand in candidates:
                    if ioc_type:
                        cursor.execute("""
                            SELECT * FROM indicators
                            WHERE indicator = ? AND ioc_type = ?
                            LIMIT 1
                        """, (cand, ioc_type))
                    else:
                        cursor.execute("""
                            SELECT * FROM indicators
                            WHERE indicator = ?
                            LIMIT 1
                        """, (cand,))

                    row = cursor.fetchone()
                    if row:
                        return dict(row)

                # If candidate is an IP, check if any stored 'ip:port' starts with this IP
                if ":" not in norm_val:
                    cursor.execute("""
                        SELECT * FROM indicators
                        WHERE indicator LIKE ? AND (ioc_type = 'Malicious IP' OR ioc_type = 'ip:port')
                        LIMIT 1
                    """, (f"{norm_val}:%",))
                    row = cursor.fetchone()
                    if row:
                        return dict(row)

                return None
            finally:
                conn.close()

    def lookup_hash(self, hash_value: str) -> Optional[Dict[str, Any]]:
        """Lookup a file hash (SHA256, MD5, SHA1)."""
        return self.lookup_indicator(hash_value, ioc_type="File Hash")

    def lookup_ip(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Lookup an IP address (with or without port)."""
        return self.lookup_indicator(ip_address, ioc_type="Malicious IP")

    def lookup_domain(self, domain_name: str) -> Optional[Dict[str, Any]]:
        """Lookup a domain name or hostname."""
        return self.lookup_indicator(domain_name, ioc_type="Malicious Domain")

    def record_match(
        self,
        indicator: str,
        ioc_type: str,
        threat: str,
        threat_family: str,
        source: str,
        risk_increase: int = 80,
        context: str = "",
        timestamp: Optional[str] = None
    ) -> int:
        """Record an observed threat-feed match into the audit log."""
        if timestamp is None:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO threat_matches (
                        indicator, ioc_type, threat, threat_family,
                        risk_increase, source, timestamp, context
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    indicator, ioc_type, threat, threat_family,
                    risk_increase, source, timestamp, context
                ))
                conn.commit()
                return cursor.lastrowid
            finally:
                conn.close()

    def get_recent_matches(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent threat-feed matches for GUI display and audit."""
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT * FROM threat_matches
                    ORDER BY id DESC
                    LIMIT ?
                """, (limit,))
                return [dict(r) for r in cursor.fetchall()]
            finally:
                conn.close()

    def log_sync(
        self,
        source: str,
        status: str,
        fetched: int,
        added: int,
        error_msg: str = "",
        timestamp: Optional[str] = None
    ) -> None:
        """Log a feed synchronization operation."""
        if timestamp is None:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO feed_sync_log (
                        source, status, indicators_fetched,
                        indicators_added, last_update, error_message
                    ) VALUES (?, ?, ?, ?, ?, ?)
                """, (source, status, fetched, added, timestamp, error_msg))
                conn.commit()
            finally:
                conn.close()

    def get_stats(self) -> Dict[str, Any]:
        """Get aggregate counts, breakdown by type, last update, and match counts."""
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()

                cursor.execute("SELECT COUNT(*) AS total FROM indicators")
                total = cursor.fetchone()["total"]

                cursor.execute("SELECT COUNT(*) AS cnt FROM indicators WHERE ioc_type = 'Malicious IP'")
                ips = cursor.fetchone()["cnt"]

                cursor.execute("SELECT COUNT(*) AS cnt FROM indicators WHERE ioc_type = 'Malicious Domain'")
                domains = cursor.fetchone()["cnt"]

                cursor.execute("SELECT COUNT(*) AS cnt FROM indicators WHERE ioc_type = 'File Hash'")
                hashes = cursor.fetchone()["cnt"]

                cursor.execute("SELECT COUNT(*) AS cnt FROM indicators WHERE is_ransomware = 1")
                ransomware = cursor.fetchone()["cnt"]

                cursor.execute("SELECT COUNT(*) AS cnt FROM threat_matches")
                matches = cursor.fetchone()["cnt"]

                cursor.execute("SELECT last_update, status, source FROM feed_sync_log ORDER BY id DESC LIMIT 1")
                last_sync = cursor.fetchone()
                last_update_str = last_sync["last_update"] if last_sync else "Seed Data Initialized"
                last_status = last_sync["status"] if last_sync else "CACHED"

                return {
                    "total_indicators": total,
                    "malicious_ips": ips,
                    "malicious_domains": domains,
                    "file_hashes": hashes,
                    "ransomware_indicators": ransomware,
                    "total_matches": matches,
                    "last_update": last_update_str,
                    "feed_status": last_status
                }
            finally:
                conn.close()

    def search_indicators(self, query: str, ioc_type: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Search indicators in the local database by query string or type."""
        norm_q = f"%{self.normalize_indicator(query)}%"
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                if ioc_type and ioc_type != "ALL":
                    cursor.execute("""
                        SELECT * FROM indicators
                        WHERE (indicator LIKE ? OR threat_family LIKE ? OR tags LIKE ?)
                          AND ioc_type = ?
                        ORDER BY id DESC
                        LIMIT ?
                    """, (norm_q, norm_q, norm_q, ioc_type, limit))
                else:
                    cursor.execute("""
                        SELECT * FROM indicators
                        WHERE indicator LIKE ? OR threat_family LIKE ? OR tags LIKE ?
                        ORDER BY id DESC
                        LIMIT ?
                    """, (norm_q, norm_q, norm_q, limit))

                return [dict(r) for r in cursor.fetchall()]
            finally:
                conn.close()

    def clear_matches(self) -> None:
        """Clear recorded matches for test resetting."""
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM threat_matches")
                conn.commit()
            finally:
                conn.close()
