"""
Enhancement 5: Blockchain Logging & User Awareness for NEON//RANSOMWARE EWS.

This package provides:
- Thread-safe Security Event Bus
- Teammate Data Adapters (AI, Threat Feed, Honeypot, Base EWS)
- Local Tamper-Evident SHA-256 Blockchain Ledger
- Automated Ledger Service with Deduplication & Verification
- Headless User Awareness & Recommendation Engine
- Embedded Neon Cyberpunk Tkinter/ttkbootstrap GUI Panel
"""

from __future__ import annotations

import sys
from typing import Any

from .security_event import SecurityEvent, EventType, Severity
from .event_bus import EventBus, get_bus
from .adapters import (
    from_threat_match,
    threat_match_listener,
    from_ai_result,
    AIEventReporter,
    from_honeypot,
    from_ransomware_alert,
    from_system,
    AlertEdgeDetector,
)
from .blockchain_ledger import (
    Block,
    BlockchainLedger,
    VerifyResult,
    get_default_ledger,
)
from .ledger_service import LedgerService
from .awareness_content import SAFETY_TIPS, INCIDENT_STEPS, CHECKLIST_ITEMS, QUIZ_BANK
from .awareness_engine import AwarenessEngine, Recommendation

__all__ = [
    "SecurityEvent",
    "EventType",
    "Severity",
    "EventBus",
    "get_bus",
    "from_threat_match",
    "threat_match_listener",
    "from_ai_result",
    "AIEventReporter",
    "from_honeypot",
    "from_ransomware_alert",
    "from_system",
    "AlertEdgeDetector",
    "Block",
    "BlockchainLedger",
    "VerifyResult",
    "get_default_ledger",
    "LedgerService",
    "SAFETY_TIPS",
    "INCIDENT_STEPS",
    "CHECKLIST_ITEMS",
    "QUIZ_BANK",
    "AwarenessEngine",
    "Recommendation",
    "BlockchainAwarenessPanel",
    "IntegrityBadge",
    "IncidentPopup",
    "BlockchainAwarenessApp",
]


def __getattr__(name: str) -> Any:
    """Lazy import for GUI components to allow headless server execution."""
    if name in ("BlockchainAwarenessPanel", "IntegrityBadge", "IncidentPopup", "BlockchainAwarenessApp"):
        from . import blockchain_awareness_gui
        return getattr(blockchain_awareness_gui, name)
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")
