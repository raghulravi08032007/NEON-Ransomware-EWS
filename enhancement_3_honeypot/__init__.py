"""
NEON//RANSOMWARE EWS
Enhancement 3 — Deception Environment / Honeypots (Member 3)

Modules:
- honeypot_manager: Creates fake directories, files, and monitors access.
- standalone_app: Launcher for the Honeypot standalone interface.
"""

from .honeypot_manager import HoneypotManager, HoneypotEvent

__all__ = [
    "HoneypotManager",
    "HoneypotEvent",
]
