"""
Simulator generating realistic security events matching teammates' exact payload contracts.
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict, Optional

try:
    import numpy as np
except ImportError:
    np = None

from .adapters import (
    AIEventReporter,
    from_ai_result,
    from_honeypot,
    from_ransomware_alert,
    from_threat_match,
)
from .event_bus import EventBus, get_bus


class FakeThreatMatchResult:
    """Mock representing Member 4 ThreatMatchResult object with banner attribute."""

    def __init__(self, indicator: str, threat: str, ioc_type: str = "File Hash"):
        self.matched = True
        self.indicator = indicator
        self.ioc_type = ioc_type
        self.threat = threat
        self.threat_family = threat.split()[0] if threat else "Unknown"
        self.source = "ThreatFox (abuse.ch)"
        self.risk_increase = 80
        self.timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        self.context = f"High severity IOC match found in feed for {indicator}"
        self.banner = f"🚨 THREAT FEED ALERT: {threat} detected!"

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
            "banner": self.banner,
        }


def sim_ransomware_alert(bus: Optional[EventBus] = None) -> None:
    """Simulates a base EWS ransomware alert (threshold exceeded)."""
    if bus is None:
        bus = get_bus()
    event = from_ransomware_alert(
        score=195.0,
        threshold=150.0,
        source="EWS Engine",
        top_event="High Entropy Burst Write",
        active_processes=8,
    )
    bus.publish(event)


def sim_ai_detection(level: str = "SUSPICIOUS", bus: Optional[EventBus] = None) -> None:
    """Simulates Member 2 RansomwareAIDetector result dict (supporting numpy float64)."""
    if bus is None:
        bus = get_bus()

    conf_val = 94.5 if level == "RANSOMWARE" else (78.0 if level == "SUSPICIOUS" else 15.0)
    if np is not None:
        conf_val = np.float64(conf_val)

    ai_dict = {
        "ai_prediction": level,
        "confidence": conf_val,
        "anomaly_score": 0.92 if level == "RANSOMWARE" else 0.65,
        "adapted_risk_score": 88.0 if level == "RANSOMWARE" else 55.0,
        "heuristic_prediction": level,
        "feature_importance": {
            "Renames/sec": 34.2,
            "Entropy Delta": 29.8,
            "Suspicious Extension": 18.5,
        },
    }

    event = from_ai_result(ai_dict)
    if event:
        bus.publish(event)


def sim_honeypot(op: str = "RENAMED", bus: Optional[EventBus] = None) -> None:
    """Simulates Member 3 Honeypot decoy trigger."""
    if bus is None:
        bus = get_bus()

    decoy_payload = {
        "file": "financial_backup_2026.xlsx",
        "path": "C:/EWS/Decoys/financial_backup_2026.xlsx",
        "operation": op,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "count": random.randint(1, 4),
    }

    event = from_honeypot(decoy_payload)
    bus.publish(event)


def sim_threat_match(bus: Optional[EventBus] = None) -> None:
    """Simulates Member 4 Threat Feed match."""
    if bus is None:
        bus = get_bus()

    threats = [
        ("d9c0258dc7fe56f91665a3d75c04c59a35e76a086b6279f0fbdf5bc06df8b8d6", "Known Ransomware (LockBit 3.0)"),
        ("8a1e2f3d4c5b6a7b8c9d0e1f2a3b4c5d", "BlackCat / ALPHV Ransomware Payload"),
        ("192.168.100.45", "Malicious C2 Server IP"),
    ]
    ioc, threat_name = random.choice(threats)

    mock_match = FakeThreatMatchResult(indicator=ioc, threat=threat_name)
    event = from_threat_match(mock_match)
    bus.publish(event)


def sim_burst(n: int = 20, bus: Optional[EventBus] = None) -> None:
    """Generates a burst of realistic events across all categories."""
    if bus is None:
        bus = get_bus()

    funcs = [
        lambda: sim_ransomware_alert(bus),
        lambda: sim_ai_detection("RANSOMWARE", bus),
        lambda: sim_ai_detection("SUSPICIOUS", bus),
        lambda: sim_honeypot("RENAMED", bus),
        lambda: sim_honeypot("DELETED", bus),
        lambda: sim_threat_match(bus),
    ]

    for _ in range(n):
        fn = random.choice(funcs)
        fn()
        time.sleep(0.02)
