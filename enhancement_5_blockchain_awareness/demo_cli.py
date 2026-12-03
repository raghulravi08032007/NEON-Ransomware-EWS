"""
Headless CLI demonstration printing exact spec output blocks, tamper detection, and recovery.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Add workspace parent to sys.path
package_dir = Path(__file__).resolve().parent
workspace_dir = package_dir.parent
if str(workspace_dir) not in sys.path:
    sys.path.insert(0, str(workspace_dir))

from enhancement_5_blockchain_awareness.adapters import (
    from_ai_result,
    from_honeypot,
    from_ransomware_alert,
    from_threat_match,
)
from enhancement_5_blockchain_awareness.awareness_engine import AwarenessEngine
from enhancement_5_blockchain_awareness.blockchain_ledger import BlockchainLedger
from enhancement_5_blockchain_awareness.event_bus import EventBus
from enhancement_5_blockchain_awareness.ledger_service import LedgerService
from enhancement_5_blockchain_awareness.simulator import FakeThreatMatchResult


def run_demo() -> int:
    print("=" * 60)
    print("NEON//RANSOMWARE EWS - ENHANCEMENT 5 DEMO CLI")
    print("=" * 60)
    print()

    demo_dir = Path("demo_scratch_data")
    demo_dir.mkdir(exist_ok=True)
    ledger_path = demo_dir / "demo_ledger.jsonl"

    bus = EventBus()
    ledger = BlockchainLedger(ledger_path)
    service = LedgerService(bus, ledger, verify_interval=60.0)
    service.start()
    awareness = AwarenessEngine(state_path=demo_dir / "demo_awareness.json")

    print("[1] Publishing security events across all teammate shapes...")

    # 1. Ransomware Alert
    alert_event = from_ransomware_alert(score=195.0, threshold=150.0, top_event="High Entropy Write Burst")
    bus.publish(alert_event)

    # 2. AI Detection
    ai_event = from_ai_result({
        "ai_prediction": "RANSOMWARE",
        "confidence": 94.5,
        "anomaly_score": 0.92,
        "adapted_risk_score": 88.0,
        "heuristic_prediction": "RANSOMWARE",
        "feature_importance": {"Renames/sec": 34.2, "Entropy": 29.8},
    })
    if ai_event:
        bus.publish(ai_event)

    # 3. Honeypot Trigger
    hp_event = from_honeypot({
        "file": "decoy_passwords.xlsx",
        "path": "C:/EWS/Decoys/decoy_passwords.xlsx",
        "operation": "RENAMED",
        "time": "2026-10-03 14:02:11",
        "count": 3,
    })
    bus.publish(hp_event)

    # 4. Threat Feed Match
    tf_event = from_threat_match(
        FakeThreatMatchResult(
            indicator="d9c0258dc7fe56f91665a3d75c04c59a35e76a086b6279f0fbdf5bc06df8b8d6",
            threat="Known Ransomware (LockBit 3.0)",
        )
    )
    bus.publish(tf_event)

    # Wait for queue drain
    time.sleep(0.4)

    print("\n" + "=" * 40)
    print("SPEC OUTPUT BLOCK 1: BLOCKCHAIN INTEGRITY")
    print("=" * 40)
    print(ledger.format_status())

    print("\n" + "=" * 40)
    print("SPEC OUTPUT BLOCK 2: RECOMMENDATION ENGINE")
    print("=" * 40)
    print(awareness.format_recommendation(alert_event))

    print("\n" + "=" * 40)
    print("DEMONSTRATING IN-MEMORY TAMPER DETECTION...")
    print("=" * 40)

    # Tamper block 1 in memory
    target_idx = 1 if len(ledger) > 1 else 0
    ledger.simulate_tamper(target_idx)

    print(ledger.format_status())

    print("\n" + "=" * 40)
    print("RESTORING CLEAN LEDGER FROM DISK...")
    print("=" * 40)
    ledger.reload_from_disk()

    print(ledger.format_status())

    service.stop()
    bus.close()

    print("\n✓ DEMO COMPLETED SUCCESSFULLY WITH EXIT CODE 0.")
    return 0


if __name__ == "__main__":
    sys.exit(run_demo())
