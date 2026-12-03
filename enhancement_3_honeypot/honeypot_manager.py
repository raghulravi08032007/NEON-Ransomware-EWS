"""Safe honeypot manager used by the integrated EWS.

Decoys are created only inside a uniquely named .neon_ews_decoys_* folder.
Cleanup removes only that exact folder, never similarly named user folders.
"""
from __future__ import annotations
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Any

@dataclass
class HoneypotEvent:
    file_path: str
    operation: str
    timestamp: float
    risk_level: str = "CRITICAL"

class HoneypotManager:
    def __init__(self, risk_score_penalty: int = 100):
        self.risk_score_penalty = risk_score_penalty
        self.honeypot_paths: set[str] = set()
        self.listeners: list[Callable[[HoneypotEvent], Any]] = []
        self.events: list[HoneypotEvent] = []
        self.active = False
        self.target_dir: Path | None = None
        self.decoy_root: Path | None = None

    def add_listener(self, callback):
        self.listeners.append(callback)

    def deploy_honeypots(self, target_directory: str):
        if self.active:
            return self.get_stats()
        self.target_dir = Path(target_directory).resolve()
        self.target_dir.mkdir(parents=True, exist_ok=True)
        self.decoy_root = self.target_dir / f".neon_ews_decoys_{uuid.uuid4().hex[:8]}"
        self.decoy_root.mkdir()
        decoys = {
            "confidential/employee_records.csv": "Synthetic decoy data only. No real personal data.\n",
            "backup_keys/master_key.pem": "DECOY KEY - NOT A REAL CREDENTIAL\n",
            "financial_records/payroll.csv": "employee_id,amount\nDECOY,0\n",
            "passwords/passwords.txt": "DECOY: never store real passwords here\n",
            "important_backup.zip.txt": "Harmless honeypot marker file.\n",
        }
        for rel, content in decoys.items():
            p = self.decoy_root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        self.honeypot_paths = {str(p.resolve()) for p in self.decoy_root.rglob('*')}
        self.honeypot_paths.add(str(self.decoy_root.resolve()))
        self.active = True
        return self.get_stats()

    def remove_honeypots(self):
        # Delete only the uniquely-created decoy root. Never recursively delete the monitored folder.
        if self.decoy_root and self.decoy_root.exists() and self.decoy_root.name.startswith('.neon_ews_decoys_'):
            shutil.rmtree(self.decoy_root, ignore_errors=True)
        self.honeypot_paths.clear()
        self.active = False
        self.decoy_root = None
        self.target_dir = None

    def is_honeypot(self, path: str) -> bool:
        if not self.active or not self.decoy_root:
            return False
        try:
            p = Path(path).resolve()
            return p == self.decoy_root.resolve() or self.decoy_root.resolve() in p.parents
        except OSError:
            return False

    def check_event(self, path: str, operation: str):
        if not self.is_honeypot(path):
            return None
        evt = HoneypotEvent(str(path), str(operation).upper(), time.time())
        self.events.append(evt)
        for cb in tuple(self.listeners):
            try: cb(evt)
            except Exception: pass
        return evt

    def get_stats(self):
        return {"total_deployed": len(self.honeypot_paths), "total_triggered": len(self.events),
                "status": "ACTIVE" if self.active else "INACTIVE", "last_trigger": self.events[-1] if self.events else None}
