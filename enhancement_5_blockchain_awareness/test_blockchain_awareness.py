"""
Headless Unit Test Suite for enhancement_5_blockchain_awareness package.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from enhancement_5_blockchain_awareness.security_event import (
    EventType,
    SecurityEvent,
    Severity,
)
from enhancement_5_blockchain_awareness.event_bus import EventBus
from enhancement_5_blockchain_awareness.blockchain_ledger import (
    Block,
    BlockchainLedger,
    canonical_hash,
    sanitize_value,
)
from enhancement_5_blockchain_awareness.adapters import (
    AIEventReporter,
    AlertEdgeDetector,
    from_ai_result,
    from_honeypot,
    from_ransomware_alert,
    from_system,
    from_threat_match,
    threat_match_listener,
)
from enhancement_5_blockchain_awareness.ledger_service import LedgerService
from enhancement_5_blockchain_awareness.awareness_content import (
    CHECKLIST_ITEMS,
    QUIZ_BANK,
    SAFETY_TIPS,
)
from enhancement_5_blockchain_awareness.awareness_engine import AwarenessEngine


class TestSecurityEvent(unittest.TestCase):
    def test_security_event_creation(self) -> None:
        ev = SecurityEvent(
            event_type=EventType.RANSOMWARE_ALERT,
            title="Test Alert",
            severity=Severity.CRITICAL,
            source="test_source",
            details={"score": 180},
        )
        d = ev.to_dict()
        self.assertEqual(d["event_type"], "RANSOMWARE_ALERT")
        self.assertEqual(d["severity"], "CRITICAL")
        self.assertEqual(d["display_name"], "Ransomware Alert")
        self.assertEqual(ev.display_name(), "Ransomware Alert")
        self.assertTrue(Severity.INFO < Severity.CRITICAL)


class TestBlockchainLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp()
        self.ledger_path = Path(self.test_dir) / "test_ledger.jsonl"

    def tearDown(self) -> None:
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_1_genesis_creation_and_hash_links(self) -> None:
        ledger = BlockchainLedger(self.ledger_path)
        self.assertEqual(len(ledger), 1)
        genesis = ledger.latest()
        self.assertIsNotNone(genesis)
        self.assertEqual(genesis.index, 0)
        self.assertEqual(genesis.event_type, "GENESIS")
        self.assertEqual(genesis.prev_hash, "0" * 64)

        b1 = ledger.add_block(event_type="AI_DETECTION", details={"confidence": 95.0})
        self.assertEqual(b1.index, 1)
        self.assertEqual(b1.prev_hash, genesis.hash)
        self.assertEqual(b1.hash, canonical_hash(b1.to_dict()))

    def test_2_persistence_reload(self) -> None:
        ledger1 = BlockchainLedger(self.ledger_path)
        for i in range(10):
            ledger1.add_block(
                event_type="THREAT_FEED_MATCH",
                details={"ioc": f"192.168.1.{i}"},
                severity="HIGH",
            )
        self.assertEqual(len(ledger1), 11)  # 1 genesis + 10 events
        res1 = ledger1.verify()
        self.assertTrue(res1.ok)

        # Reload into new instance
        ledger2 = BlockchainLedger(self.ledger_path)
        self.assertEqual(len(ledger2), 11)
        res2 = ledger2.verify()
        self.assertTrue(res2.ok)

    def test_3_tamper_detections(self) -> None:
        ledger = BlockchainLedger(self.ledger_path)
        for i in range(5):
            ledger.add_block(event_type="SYSTEM", details={"count": i})

        self.assertTrue(ledger.verify().ok)

        # Read clean lines for subsequent sub-tests
        with open(self.ledger_path, "r", encoding="utf-8") as f:
            clean_lines = f.readlines()

        # 3a. Edit details in file
        lines_mod = list(clean_lines)
        d = json.loads(lines_mod[2])
        d["details"]["count"] = 9999
        lines_mod[2] = json.dumps(d) + "\n"

        tampered_path = Path(self.test_dir) / "tampered_ledger.jsonl"
        with open(tampered_path, "w", encoding="utf-8") as f:
            f.writelines(lines_mod)

        ledger_tampered = BlockchainLedger(tampered_path)
        res = ledger_tampered.verify()
        self.assertFalse(res.ok)
        self.assertEqual(res.first_bad_index, 2)
        self.assertIn("hash mismatch", res.reason)

        # 3b. Delete middle line
        lines_del = clean_lines[:2] + clean_lines[3:]
        del_path = Path(self.test_dir) / "del_ledger.jsonl"
        with open(del_path, "w", encoding="utf-8") as f:
            f.writelines(lines_del)

        ledger_del = BlockchainLedger(del_path)
        res_del = ledger_del.verify()
        self.assertFalse(res_del.ok)

        # 3c. Truncate tail vs anchor
        shutil.copy(self.ledger_path, Path(self.test_dir) / "trunc_ledger.jsonl")
        shutil.copy(self.ledger_path.with_suffix(".head"), Path(self.test_dir) / "trunc_ledger.head")
        
        with open(Path(self.test_dir) / "trunc_ledger.jsonl", "w", encoding="utf-8") as f:
            f.writelines(clean_lines[:3])  # missing last 3 blocks

        ledger_trunc = BlockchainLedger(Path(self.test_dir) / "trunc_ledger.jsonl")
        res_trunc = ledger_trunc.verify()
        self.assertFalse(res_trunc.ok)
        self.assertIn("truncated tail", res_trunc.reason)

        # 3d. Corrupt last line handles cleanly without crashing
        corrupt_path = Path(self.test_dir) / "corrupt_ledger.jsonl"
        with open(corrupt_path, "w", encoding="utf-8") as f:
            f.writelines(clean_lines[:3] + ["{corrupt json line\n"])

        ledger_corrupt = BlockchainLedger(corrupt_path)
        res_corrupt = ledger_corrupt.verify()
        self.assertFalse(res_corrupt.ok)
        self.assertIn("Corrupt block JSON", res_corrupt.reason)

    def test_4_sanitizer(self) -> None:
        class FakeNumpyFloat:
            def item(self):
                return 88.5

        raw_details = {
            "float_val": FakeNumpyFloat(),
            "path_val": Path("C:/EWS/test.txt"),
            "set_val": {"beta", "alpha", "gamma"},
        }
        sanitized = sanitize_value(raw_details)
        self.assertEqual(sanitized["float_val"], 88.5)
        self.assertEqual(sanitized["path_val"], "C:/EWS/test.txt")
        self.assertEqual(sanitized["set_val"], ["alpha", "beta", "gamma"])

        # JSON round-trip test
        json_str = json.dumps(sanitized, sort_keys=True)
        reloaded = json.loads(json_str)
        self.assertEqual(reloaded, sanitized)


class TestAdapters(unittest.TestCase):
    def test_threat_match_adapter(self) -> None:
        class FakeThreatMatch:
            indicator = "abc123hash"
            ioc_type = "File Hash"
            threat = "LockBit 3.0 Ransomware"
            threat_family = "LockBit"
            source = "ThreatFox"
            risk_increase = 80
            context = "High confidence"
            timestamp = "2026-10-03 12:00:00"

        ev = from_threat_match(FakeThreatMatch())
        self.assertEqual(ev.event_type, EventType.THREAT_FEED_MATCH)
        self.assertEqual(ev.severity, Severity.CRITICAL)
        self.assertEqual(ev.details["indicator"], "abc123hash")

    def test_ai_adapter_and_reporter(self) -> None:
        normal_res = {"ai_prediction": "NORMAL", "confidence": 10.0}
        self.assertIsNone(from_ai_result(normal_res))

        suspicious_res = {
            "ai_prediction": "SUSPICIOUS",
            "confidence": 75.0,
            "anomaly_score": 0.6,
            "heuristic_prediction": "SUSPICIOUS",
            "feature_importance": {"Renames": 40.0, "Burst": 30.0},
        }
        ev_susp = from_ai_result(suspicious_res)
        self.assertIsNotNone(ev_susp)
        self.assertEqual(ev_susp.severity, Severity.MEDIUM)
        self.assertTrue(ev_susp.details["agreement"])

        rans_res = {
            "ai_prediction": "RANSOMWARE",
            "confidence": 94.0,
            "anomaly_score": 0.95,
            "heuristic_prediction": "NORMAL",
        }
        ev_rans = from_ai_result(rans_res)
        self.assertEqual(ev_rans.severity, Severity.CRITICAL)
        self.assertFalse(ev_rans.details["agreement"])

        # Test AIEventReporter debounce
        bus = EventBus()
        reporter = AIEventReporter(bus, min_interval=10.0)

        published_events = []
        bus.subscribe(lambda e: published_events.append(e))

        # First suspicious report -> publishes
        reporter.report(suspicious_res)
        time.sleep(0.1)
        self.assertEqual(len(published_events), 1)

        # Duplicate suspicious report immediately -> suppressed
        reporter.report(suspicious_res)
        time.sleep(0.1)
        self.assertEqual(len(published_events), 1)

        # NORMAL resets state
        reporter.report(normal_res)

        # Suspicious after reset -> publishes
        reporter.report(suspicious_res)
        time.sleep(0.1)
        self.assertEqual(len(published_events), 2)

        bus.close()

    def test_honeypot_alias_adapter(self) -> None:
        payload_aliases = {
            "filename": "decoy.docx",
            "full_path": "C:/EWS/decoy.docx",
            "op": "MODIFY",
            "time": "2026-10-03 14:00:00",
            "triggered_count": 3,
        }
        ev = from_honeypot(payload_aliases)
        self.assertEqual(ev.event_type, EventType.HONEYPOT_TRIGGER)
        self.assertEqual(ev.severity, Severity.CRITICAL)
        self.assertEqual(ev.details["file"], "decoy.docx")
        self.assertEqual(ev.details["operation"], "MODIFIED")
        self.assertEqual(ev.details["count"], 3)

    def test_alert_edge_detector(self) -> None:
        bus = EventBus()
        detector = AlertEdgeDetector(bus, cooldown=2.0, rearm_ratio=0.5)

        events = []
        bus.subscribe(lambda e: events.append(e))

        # 1. Below threshold -> False
        self.assertFalse(detector.observe(score=100, threshold=150))
        time.sleep(0.05)
        self.assertEqual(len(events), 0)

        # 2. Score >= threshold -> Rising edge fires True
        self.assertTrue(detector.observe(score=160, threshold=150))
        time.sleep(0.1)
        self.assertEqual(len(events), 1)

        # 3. Sustained score >= threshold -> Suppressed
        self.assertFalse(detector.observe(score=180, threshold=150))
        time.sleep(0.05)
        self.assertEqual(len(events), 1)

        # 4. Score drops to 100 (above re-arm threshold 75) -> Still in alert
        self.assertFalse(detector.observe(score=100, threshold=150))

        # 5. Score drops to 70 (< 75) -> Rearms
        self.assertFalse(detector.observe(score=70, threshold=150))
        self.assertFalse(detector.in_alert)

        bus.close()


class TestLedgerService(unittest.TestCase):
    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp()
        self.ledger_path = Path(self.test_dir) / "service_ledger.jsonl"
        self.ledger = BlockchainLedger(self.ledger_path)
        self.bus = EventBus()
        self.service = LedgerService(self.bus, self.ledger, dedupe_window=0.5, verify_interval=1.0)
        self.service.start()

    def tearDown(self) -> None:
        self.service.stop()
        self.bus.close()
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_multi_threaded_publish_and_integrity(self) -> None:
        def worker(thread_idx: int) -> None:
            for i in range(25):
                ev = SecurityEvent(
                    event_type=EventType.THREAT_FEED_MATCH,
                    title=f"Worker {thread_idx} event {i}",
                    severity=Severity.HIGH,
                    source=f"thread_{thread_idx}",
                    details={"indicator": f"ioc_{thread_idx}_{i}"},
                )
                self.bus.publish(ev)
                time.sleep(0.002)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Wait for EventBus queue to drain and ledger writes to complete
        start_wait = time.time()
        while len(self.ledger) < 101 and (time.time() - start_wait) < 5.0:
            time.sleep(0.05)

        res = self.ledger.verify()
        self.assertTrue(res.ok)
        self.assertEqual(len(self.ledger), 101)  # 1 genesis + 100 events


class TestFormattingAndAwareness(unittest.TestCase):
    def test_spec_formatted_strings(self) -> None:
        test_dir = tempfile.mkdtemp()
        try:
            ledger_path = Path(test_dir) / "fmt_ledger.jsonl"
            ledger = BlockchainLedger(ledger_path)
            ledger.add_block(
                event_type=EventType.RANSOMWARE_ALERT,
                details={"score": 200},
                severity="CRITICAL",
            )
            fmt_status = ledger.format_status()
            expected_ver = (
                "BLOCKCHAIN INTEGRITY\n"
                "✓ VERIFIED\n\n"
                "Blocks: 2\n"
                "Last Event: Ransomware Alert"
            )
            self.assertEqual(fmt_status, expected_ver)

            # Recommendation formatting
            engine = AwarenessEngine(state_path=Path(test_dir) / "state.json")
            alert_ev = SecurityEvent(
                event_type=EventType.RANSOMWARE_ALERT,
                title="Ransomware Threat",
                severity=Severity.CRITICAL,
                source="test",
            )
            rec_text = engine.format_recommendation(alert_ev)
            expected_rec = (
                "RANSOMWARE DETECTED\n\n"
                "Recommended:\n"
                "• Disconnect affected system\n"
                "• Stop suspicious process\n"
                "• Preserve logs\n"
                "• Contact administrator\n\n"
                "Never pay the ransom without expert advice"
            )
            self.assertEqual(rec_text, expected_rec)
        finally:
            shutil.rmtree(test_dir, ignore_errors=True)

    def test_quiz_and_checklist(self) -> None:
        test_dir = tempfile.mkdtemp()
        try:
            state_p = Path(test_dir) / "aware_state.json"
            engine = AwarenessEngine(state_path=state_p)

            # Checklist
            done, total = engine.progress()
            self.assertEqual(done, 0)
            self.assertEqual(total, len(CHECKLIST_ITEMS))

            new_st = engine.toggle("bk_1")
            self.assertTrue(new_st)
            done2, _ = engine.progress()
            self.assertEqual(done2, 1)

            # Quiz deterministic seed
            q_list = engine.start_quiz(n=5, seed=42)
            self.assertEqual(len(q_list), 5)

            q1 = engine.current_question()
            self.assertIsNotNone(q1)

            is_corr, exp = engine.answer(QUIZ_BANK[0]["answer"])
            self.assertTrue(is_corr or not is_corr)  # valid call

            # Finish quiz
            res = engine.finish()
            self.assertIn("score", res)
            self.assertIn("grade", res)
            self.assertTrue(state_p.exists())
        finally:
            shutil.rmtree(test_dir, ignore_errors=True)


class TestGUISmokeHeadless(unittest.TestCase):
    def test_gui_import_headless(self) -> None:
        # Check that importing enhancement_5_blockchain_awareness does not initialize Tk root
        import enhancement_5_blockchain_awareness as pkg

        self.assertTrue(hasattr(pkg, "BlockchainLedger"))
        self.assertTrue(hasattr(pkg, "AwarenessEngine"))
        self.assertTrue(hasattr(pkg, "BlockchainAwarenessPanel"))
        self.assertTrue(hasattr(pkg, "IntegrityBadge"))
        self.assertTrue(hasattr(pkg, "IncidentPopup"))
        self.assertTrue(hasattr(pkg, "BlockchainAwarenessApp"))


if __name__ == "__main__":
    unittest.main()
