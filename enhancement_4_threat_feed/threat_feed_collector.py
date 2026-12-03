"""
Threat Feed Collector and Parser for NEON//RANSOMWARE EWS
Enhancement 4 — Threat Feed Updates

Connects to real public threat intelligence sources:
1. ThreatFox (abuse.ch) — IOCs for domains, IPs, file hashes, ransomware tags, threat families
2. URLhaus (abuse.ch)   — Malware download URLs, domains, and payload distributions
3. Feodo Tracker (abuse.ch) — Botnet C2 IP blocklist and malware families

Collects:
- Malicious IPs
- Malicious domains
- File hashes (SHA256, MD5, SHA1)
- Ransomware indicators
- Threat-family information

Parses incoming threat-feed data and stores indicators locally in SQLite.
Supports automatic scheduled background updates.
"""

import csv
import json
import logging
import threading
import time
from datetime import datetime
from typing import Callable, Dict, List, Optional, Any
from urllib.parse import urlparse
import requests

from .threat_feed_db import ThreatDatabase

logger = logging.getLogger("ThreatFeedCollector")

# Feed URLs
THREATFOX_CSV_URL = "https://threatfox.abuse.ch/export/csv/recent/"
URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
FEODO_TRACKER_JSON_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"

DEFAULT_USER_AGENT = "NEON-Ransomware-EWS-Live-Detector/4.0 (+threat-intelligence-feed)"
DEFAULT_TIMEOUT = 12

RANSOMWARE_KEYWORDS = {
    "ransom", "ransomware", "lockbit", "blackcat", "alphv", "akira",
    "cuba", "phobos", "ryuk", "conti", "crysis", "revil", "sodinokibi",
    "hive", "royal", "play", "bianlian", "medusa", "clop", "cl0p",
    "crypt", "encryptor", "locker", "wannacry", "wncry", "maze",
    "babuk", "avaddon", "ragnar", "blackbyte", "mallox", "ransomhub",
    "cactus", "rhysida", "inc", "hunters"
}


def is_ransomware_indicator(text: str) -> bool:
    """Check if given malware name, tags, or indicator contains ransomware keywords."""
    if not text:
        return False
    lower = text.lower()
    return any(kw in lower for kw in RANSOMWARE_KEYWORDS)


class ThreatFeedCollector:
    """Manages fetching, parsing, and storing real threat intelligence feeds."""

    def __init__(self, db: Optional[ThreatDatabase] = None, user_agent: str = DEFAULT_USER_AGENT):
        self.db = db or ThreatDatabase()
        self.user_agent = user_agent
        self.headers = {"User-Agent": self.user_agent}
        self.is_updating = False

    def fetch_threatfox(self, max_records: Optional[int] = 4000) -> List[Dict[str, Any]]:
        """
        Fetch and parse ThreatFox recent IOC feed from abuse.ch.
        Extracts malicious IPs, domains, hashes, and threat families.
        """
        records: List[Dict[str, Any]] = []
        try:
            logger.info("Connecting to ThreatFox feed: %s", THREATFOX_CSV_URL)
            response = requests.get(THREATFOX_CSV_URL, headers=self.headers, timeout=DEFAULT_TIMEOUT)
            response.raise_for_status()

            raw_text = response.text
            lines = [line for line in raw_text.splitlines() if not line.startswith("#") and line.strip()]

            reader = csv.reader(lines, skipinitialspace=True)
            for row in reader:
                if len(row) < 13:
                    continue

                first_seen = row[0].strip()
                ioc_value = row[2].strip()
                raw_type = row[3].strip().lower()
                threat_type = row[4].strip()
                malware_family = row[7].strip()
                if not malware_family or malware_family == "None":
                    malware_family = row[5].strip()  # fk_malware
                confidence = int(row[9].strip()) if row[9].strip().isdigit() else 100
                tags = row[12].strip()

                # Normalize IOC Type to our standardized taxonomy
                ioc_type = "Generic Indicator"
                if "hash" in raw_type or len(ioc_value) in (32, 40, 64) and not "." in ioc_value:
                    ioc_type = "File Hash"
                elif "ip" in raw_type:
                    ioc_type = "Malicious IP"
                elif "domain" in raw_type:
                    ioc_type = "Malicious Domain"
                elif "url" in raw_type:
                    ioc_type = "Malicious Domain"
                    # Also extract hostname
                    parsed = urlparse(ioc_value)
                    if parsed.netloc:
                        ioc_value = parsed.netloc

                combined_info = f"{malware_family} {tags} {threat_type}"
                is_ransom = is_ransomware_indicator(combined_info)
                threat_name = "Known Ransomware" if is_ransom else f"Malware ({threat_type or 'Payload'})"

                records.append({
                    "indicator": ioc_value,
                    "ioc_type": ioc_type,
                    "threat_name": threat_name,
                    "threat_family": malware_family or "Unknown Family",
                    "is_ransomware": 1 if is_ransom else 0,
                    "source": "ThreatFox (abuse.ch)",
                    "confidence": confidence,
                    "first_seen": first_seen,
                    "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "tags": tags,
                    "raw_metadata": f"ThreatFox ID: {row[1].strip()}"
                })

                if max_records and len(records) >= max_records:
                    break

            logger.info("ThreatFox parsed %d indicators successfully", len(records))
            return records

        except Exception as e:
            logger.error("Failed to fetch ThreatFox feed: %s", e)
            raise

    def fetch_urlhaus(self, max_records: Optional[int] = 2000) -> List[Dict[str, Any]]:
        """
        Fetch and parse URLhaus recent distribution feed from abuse.ch.
        Extracts malicious domains, IPs, and payload distributors.
        """
        records: List[Dict[str, Any]] = []
        try:
            logger.info("Connecting to URLhaus feed: %s", URLHAUS_CSV_URL)
            response = requests.get(URLHAUS_CSV_URL, headers=self.headers, timeout=DEFAULT_TIMEOUT)
            response.raise_for_status()

            raw_text = response.text
            lines = [line for line in raw_text.splitlines() if not line.startswith("#") and line.strip()]

            reader = csv.reader(lines, skipinitialspace=True)
            for row in reader:
                if len(row) < 7:
                    continue

                date_added = row[1].strip()
                raw_url = row[2].strip()
                threat_type = row[5].strip()
                tags = row[6].strip()

                parsed = urlparse(raw_url)
                host = parsed.netloc.split(":")[0] if parsed.netloc else ""
                if not host:
                    continue

                # Determine if IP or Domain
                is_ip = all(p.isdigit() for p in host.split(".")) and len(host.split(".")) == 4
                ioc_type = "Malicious IP" if is_ip else "Malicious Domain"

                is_ransom = is_ransomware_indicator(f"{tags} {threat_type}")
                threat_name = "Known Ransomware" if is_ransom else "Malicious Distribution Host"

                # Extract malware family from tags if present
                family = "Unknown Family"
                tag_list = [t.strip() for t in tags.split(",") if t.strip() and t.strip().lower() != "none"]
                if tag_list:
                    family = tag_list[0]

                records.append({
                    "indicator": host,
                    "ioc_type": ioc_type,
                    "threat_name": threat_name,
                    "threat_family": family,
                    "is_ransomware": 1 if is_ransom else 0,
                    "source": "URLhaus (abuse.ch)",
                    "confidence": 90,
                    "first_seen": date_added,
                    "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "tags": tags,
                    "raw_metadata": f"URLhaus: {raw_url}"
                })

                if max_records and len(records) >= max_records:
                    break

            logger.info("URLhaus parsed %d indicators successfully", len(records))
            return records

        except Exception as e:
            logger.error("Failed to fetch URLhaus feed: %s", e)
            raise

    def fetch_feodotracker(self) -> List[Dict[str, Any]]:
        """
        Fetch and parse Feodo Tracker botnet C2 IP blocklist.
        """
        records: List[Dict[str, Any]] = []
        try:
            logger.info("Connecting to Feodo Tracker feed: %s", FEODO_TRACKER_JSON_URL)
            response = requests.get(FEODO_TRACKER_JSON_URL, headers=self.headers, timeout=DEFAULT_TIMEOUT)
            response.raise_for_status()

            data = response.json()
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            for item in data:
                ip = item.get("ip_address")
                if not ip:
                    continue
                malware = item.get("malware", "Botnet C2")
                first_seen = item.get("first_seen", now)
                is_ransom = is_ransomware_indicator(malware)

                records.append({
                    "indicator": ip,
                    "ioc_type": "Malicious IP",
                    "threat_name": "Known Ransomware C2" if is_ransom else f"Botnet C2 ({malware})",
                    "threat_family": malware,
                    "is_ransomware": 1 if is_ransom else 0,
                    "source": "Feodo Tracker (abuse.ch)",
                    "confidence": 95,
                    "first_seen": first_seen,
                    "last_updated": now,
                    "tags": f"c2,botnet,{malware}",
                    "raw_metadata": f"AS: {item.get('as_name', 'N/A')}"
                })

            logger.info("Feodo Tracker parsed %d indicators successfully", len(records))
            return records

        except Exception as e:
            logger.error("Failed to fetch Feodo Tracker feed: %s", e)
            raise

    def update_all_feeds(
        self,
        progress_cb: Optional[Callable[[str, int, str], None]] = None
    ) -> Dict[str, Any]:
        """
        Connect to real threat sources, retrieve current indicators,
        parse incoming data, and store locally in database.
        """
        self.is_updating = True
        summary = {
            "success": True,
            "total_fetched": 0,
            "total_added": 0,
            "sources": {},
            "errors": []
        }

        # 1. ThreatFox
        try:
            if progress_cb:
                progress_cb("ThreatFox (abuse.ch)", 0, "Connecting to live feed...")
            records = self.fetch_threatfox()
            added = self.db.bulk_store_indicators(records)
            self.db.log_sync("ThreatFox", "SUCCESS", len(records), added)
            summary["sources"]["ThreatFox"] = {"fetched": len(records), "added": added}
            summary["total_fetched"] += len(records)
            summary["total_added"] += added
            if progress_cb:
                progress_cb("ThreatFox (abuse.ch)", added, f"Saved {added} indicators")
        except Exception as e:
            msg = f"ThreatFox error: {e}"
            self.db.log_sync("ThreatFox", "ERROR", 0, 0, str(e))
            summary["errors"].append(msg)
            if progress_cb:
                progress_cb("ThreatFox (abuse.ch)", 0, msg)

        # 2. URLhaus
        try:
            if progress_cb:
                progress_cb("URLhaus (abuse.ch)", 0, "Connecting to live feed...")
            records = self.fetch_urlhaus()
            added = self.db.bulk_store_indicators(records)
            self.db.log_sync("URLhaus", "SUCCESS", len(records), added)
            summary["sources"]["URLhaus"] = {"fetched": len(records), "added": added}
            summary["total_fetched"] += len(records)
            summary["total_added"] += added
            if progress_cb:
                progress_cb("URLhaus (abuse.ch)", added, f"Saved {added} indicators")
        except Exception as e:
            msg = f"URLhaus error: {e}"
            self.db.log_sync("URLhaus", "ERROR", 0, 0, str(e))
            summary["errors"].append(msg)
            if progress_cb:
                progress_cb("URLhaus (abuse.ch)", 0, msg)

        # 3. Feodo Tracker
        try:
            if progress_cb:
                progress_cb("Feodo Tracker (abuse.ch)", 0, "Connecting to live feed...")
            records = self.fetch_feodotracker()
            added = self.db.bulk_store_indicators(records)
            self.db.log_sync("Feodo Tracker", "SUCCESS", len(records), added)
            summary["sources"]["Feodo Tracker"] = {"fetched": len(records), "added": added}
            summary["total_fetched"] += len(records)
            summary["total_added"] += added
            if progress_cb:
                progress_cb("Feodo Tracker (abuse.ch)", added, f"Saved {added} indicators")
        except Exception as e:
            msg = f"Feodo Tracker error: {e}"
            self.db.log_sync("Feodo Tracker", "ERROR", 0, 0, str(e))
            summary["errors"].append(msg)
            if progress_cb:
                progress_cb("Feodo Tracker (abuse.ch)", 0, msg)

        self.is_updating = False
        summary["success"] = len(summary["errors"]) == 0
        return summary


class ThreatFeedAutoUpdater:
    """
    Background worker thread that automatically updates the threat feed database
    at a regular scheduled interval.
    """

    def __init__(
        self,
        collector: ThreatFeedCollector,
        interval_seconds: int = 1800,  # 30 minutes default
        on_complete: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_status: Optional[Callable[[str], None]] = None
    ):
        self.collector = collector
        self.interval_seconds = interval_seconds
        self.on_complete = on_complete
        self.on_status = on_status
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self, run_immediately: bool = False) -> None:
        """Start the background auto-updater loop."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            args=(run_immediately,),
            name="ThreatFeedAutoUpdater",
            daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Signal the background auto-updater to stop."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

    def _run_loop(self, run_immediately: bool) -> None:
        if run_immediately:
            self._do_update()

        while not self._stop_event.is_set():
            # Wait for interval or stop signal
            if self._stop_event.wait(timeout=self.interval_seconds):
                break
            self._do_update()

    def _do_update(self) -> None:
        if self.on_status:
            self.on_status("SYNCING")

        try:
            summary = self.collector.update_all_feeds()
            if self.on_complete:
                self.on_complete(summary)
            if self.on_status:
                status = "ONLINE" if summary["success"] or summary["total_added"] > 0 else "ERROR"
                self.on_status(status)
        except Exception as e:
            logger.error("AutoUpdater sync failed: %s", e)
            if self.on_status:
                self.on_status("ERROR")
