"""
Security event data models and severity definitions.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict


class Severity(IntEnum):
    """Event severity levels with comparison support (INFO < LOW < MEDIUM < HIGH < CRITICAL)."""
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    def __str__(self) -> str:
        return self.name


class EventType:
    """Standard security event type constants."""
    RANSOMWARE_ALERT = "RANSOMWARE_ALERT"
    AI_DETECTION = "AI_DETECTION"
    HONEYPOT_TRIGGER = "HONEYPOT_TRIGGER"
    THREAT_FEED_MATCH = "THREAT_FEED_MATCH"
    SYSTEM = "SYSTEM"


DISPLAY_NAMES: Dict[str, str] = {
    EventType.RANSOMWARE_ALERT: "Ransomware Alert",
    EventType.AI_DETECTION: "AI Detection",
    EventType.HONEYPOT_TRIGGER: "Honeypot Trigger",
    EventType.THREAT_FEED_MATCH: "Threat Feed Match",
    EventType.SYSTEM: "System",
}


@dataclass
class SecurityEvent:
    """Dataclass representing a standardized security event across the EWS system."""
    event_type: str
    title: str
    severity: Severity
    source: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])

    def display_name(self) -> str:
        """Returns human-readable event name."""
        return DISPLAY_NAMES.get(self.event_type, self.event_type.replace("_", " ").title())

    def to_dict(self) -> Dict[str, Any]:
        """Serializes security event to a plain dictionary."""
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "title": self.title,
            "severity": str(self.severity),
            "severity_level": int(self.severity),
            "source": self.source,
            "details": self.details,
            "timestamp": self.timestamp,
            "display_name": self.display_name(),
        }
