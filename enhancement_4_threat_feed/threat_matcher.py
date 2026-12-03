"""
Threat Intelligence Matcher for NEON//RANSOMWARE EWS
Enhancement 4 — Threat Feed Updates

Performs:
- Observed indicator matching against local threat intelligence database
- File hashing (SHA256, MD5) of newly created/modified files
- Malicious IP & Domain matching
- Known ransomware indicator detection
- Risk score incrementation (+80)
- Match recording (Indicator, Type, Threat, Source, Timestamp)
- Standardized Alert Formatting matching exact project specification:

THREAT INTELLIGENCE MATCH

Indicator: <value>
Type: <type>
Threat: <threat>
Risk: +80
"""

import hashlib
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .threat_feed_db import ThreatDatabase

logger = logging.getLogger("ThreatMatcher")

DEFAULT_THREAT_RISK = 80


class ThreatMatchResult:
    """Encapsulates the result of a threat intelligence match evaluation."""

    def __init__(
        self,
        matched: bool,
        indicator: str = "",
        ioc_type: str = "",
        threat: str = "",
        threat_family: str = "",
        source: str = "",
        risk_increase: int = DEFAULT_THREAT_RISK,
        timestamp: Optional[str] = None,
        context: str = "",
        banner: str = ""
    ):
        self.matched = matched
        self.indicator = indicator
        self.ioc_type = ioc_type
        self.threat = threat
        self.threat_family = threat_family
        self.source = source
        self.risk_increase = risk_increase
        self.timestamp = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.context = context
        self.banner = banner

    def to_dict(self) -> Dict[str, Any]:
        return {
            "matched": self.matched,
            "indicator": self.indicator,
            "ioc_type": self.ioc_type,
            "threat": self.threat,
            "threat_family": self.threat_family,
            "source": self.source,
            "risk_increase": self.risk_increase,
            "timestamp": self.timestamp,
            "context": self.context,
            "banner": self.banner
        }


class ThreatMatcher:
    """Engine for evaluating observed events and files against the threat database."""

    def __init__(
        self,
        db: Optional[ThreatDatabase] = None,
        risk_per_match: int = DEFAULT_THREAT_RISK
    ):
        self.db = db or ThreatDatabase()
        self.risk_per_match = risk_per_match
        self._listeners: List[Callable[[ThreatMatchResult], None]] = []

    def add_match_listener(self, callback: Callable[[ThreatMatchResult], None]) -> None:
        """Register a callback invoked whenever a threat match is detected."""
        if callback not in self._listeners:
            self._listeners.append(callback)

    def remove_match_listener(self, callback: Callable[[ThreatMatchResult], None]) -> None:
        if callback in self._listeners:
            self._listeners.remove(callback)

    def _notify_listeners(self, result: ThreatMatchResult) -> None:
        for cb in self._listeners:
            try:
                cb(result)
            except Exception as e:
                logger.error("Error in threat match callback: %s", e)

    @staticmethod
    def compute_file_hashes(file_path: str, max_size_mb: int = 150) -> Optional[Dict[str, str]]:
        """
        Compute SHA256 and MD5 hashes of a file in 64KB chunks.
        Safely returns None if file cannot be opened (e.g. currently locked).
        """
        p = Path(file_path)
        if not p.is_file():
            return None

        try:
            size = p.stat().st_size
            if size > max_size_mb * 1024 * 1024:
                # Skip excessively large files to avoid latency during live monitoring
                return None

            sha256 = hashlib.sha256()
            md5 = hashlib.md5()

            with open(p, "rb") as f:
                while chunk := f.read(65536):
                    sha256.update(chunk)
                    md5.update(chunk)

            return {
                "sha256": sha256.hexdigest().lower(),
                "md5": md5.hexdigest().lower()
            }
        except (PermissionError, FileNotFoundError, OSError):
            return None

    @staticmethod
    def format_alert_banner(
        indicator: str,
        ioc_type: str,
        threat: str,
        risk: int = DEFAULT_THREAT_RISK
    ) -> str:
        """
        Generate exact output banner specified in requirements:

        THREAT INTELLIGENCE MATCH

        Indicator: abc123...
        Type: File Hash
        Threat: Known Ransomware
        Risk: +80
        """
        return (
            "THREAT INTELLIGENCE MATCH\n\n"
            f"Indicator: {indicator}\n"
            f"Type: {ioc_type}\n"
            f"Threat: {threat}\n"
            f"Risk: +{risk}"
        )

    def match_file(self, file_path: str) -> Optional[ThreatMatchResult]:
        """
        Evaluate a file against the threat database by checking:
        1. File Name / Ransomware note patterns
        2. Computed SHA256 file hash
        3. Computed MD5 file hash
        """
        p = Path(file_path)
        filename = p.name

        # 1. Check filename against known ransomware indicators
        name_match = self.db.lookup_indicator(filename)
        if name_match:
            return self._build_and_record_match(
                indicator=filename,
                ioc_type="Ransomware Indicator",
                threat_row=name_match,
                context=f"File detected: {file_path}"
            )

        # 2. Compute hashes
        hashes = self.compute_file_hashes(file_path)
        if not hashes:
            return None

        # Check SHA256
        sha_match = self.db.lookup_hash(hashes["sha256"])
        if sha_match:
            return self._build_and_record_match(
                indicator=hashes["sha256"],
                ioc_type="File Hash",
                threat_row=sha_match,
                context=f"SHA256 of file: {file_path}"
            )

        # Check MD5
        md5_match = self.db.lookup_hash(hashes["md5"])
        if md5_match:
            return self._build_and_record_match(
                indicator=hashes["md5"],
                ioc_type="File Hash",
                threat_row=md5_match,
                context=f"MD5 of file: {file_path}"
            )

        return None

    def match_indicator(
        self,
        indicator_value: str,
        ioc_type: Optional[str] = None,
        context: str = ""
    ) -> Optional[ThreatMatchResult]:
        """
        Check any raw indicator string (hash, IP, domain, URL) against the threat database.
        """
        if not indicator_value:
            return None

        norm_val = indicator_value.strip().lower()

        # If it's a file on disk, evaluate as file
        if Path(indicator_value).is_file():
            return self.match_file(indicator_value)

        # Direct DB lookup
        row = self.db.lookup_indicator(norm_val, ioc_type=ioc_type)
        if row:
            matched_type = row.get("ioc_type", ioc_type or "Generic Indicator")
            return self._build_and_record_match(
                indicator=norm_val,
                ioc_type=matched_type,
                threat_row=row,
                context=context or "Direct Query"
            )

        return None

    def match_ip(self, ip_address: str, context: str = "") -> Optional[ThreatMatchResult]:
        """Check observed IP address against threat database."""
        row = self.db.lookup_ip(ip_address)
        if row:
            return self._build_and_record_match(
                indicator=ip_address,
                ioc_type="Malicious IP",
                threat_row=row,
                context=context or "Network Connection"
            )
        return None

    def match_domain(self, domain_name: str, context: str = "") -> Optional[ThreatMatchResult]:
        """Check observed domain name against threat database."""
        row = self.db.lookup_domain(domain_name)
        if row:
            return self._build_and_record_match(
                indicator=domain_name,
                ioc_type="Malicious Domain",
                threat_row=row,
                context=context or "DNS / Domain Query"
            )
        return None

    def _build_and_record_match(
        self,
        indicator: str,
        ioc_type: str,
        threat_row: Dict[str, Any],
        context: str
    ) -> ThreatMatchResult:
        """Record match to database, generate banner, and notify listeners."""
        threat_family = threat_row.get("threat_family", "Generic Malware")
        is_ransom = bool(threat_row.get("is_ransomware", 0))

        # Standardized Threat Title
        if is_ransom:
            if threat_family and threat_family.lower() not in ("ransomware", "known ransomware", "generic malware", "generic"):
                threat = f"Known Ransomware ({threat_family})"
            else:
                threat = "Known Ransomware"
        else:
            threat = threat_row.get("threat_name", "Known Threat Indicator")

        source = threat_row.get("source", "Threat Feed")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Record to local database
        self.db.record_match(
            indicator=indicator,
            ioc_type=ioc_type,
            threat=threat,
            threat_family=threat_family,
            source=source,
            risk_increase=self.risk_per_match,
            context=context,
            timestamp=now
        )

        banner = self.format_alert_banner(
            indicator=indicator,
            ioc_type=ioc_type,
            threat=threat,
            risk=self.risk_per_match
        )

        result = ThreatMatchResult(
            matched=True,
            indicator=indicator,
            ioc_type=ioc_type,
            threat=threat,
            threat_family=threat_family,
            source=source,
            risk_increase=self.risk_per_match,
            timestamp=now,
            context=context,
            banner=banner
        )

        self._notify_listeners(result)
        return result
