"""
LedgerService bridging EventBus events to the BlockchainLedger with deduplication and periodic integrity checks.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .event_bus import EventBus
from .blockchain_ledger import Block, BlockchainLedger
from .security_event import EventType, SecurityEvent, Severity

logger = logging.getLogger(__name__)


class LedgerService:
    """Automated service capturing events from EventBus into BlockchainLedger."""

    def __init__(
        self,
        bus: EventBus,
        ledger: BlockchainLedger,
        log_system: bool = False,
        dedupe_window: float = 2.0,
        verify_interval: float = 30.0,
    ) -> None:
        self.bus = bus
        self.ledger = ledger
        self.log_system = log_system
        self.dedupe_window = dedupe_window
        self.verify_interval = verify_interval

        self._running = False
        self._unsubscribe: Optional[Callable[[], None]] = None
        self._lock = threading.Lock()

        # Deduplication cache: key -> timestamp
        self._recent_events: Dict[Tuple[str, str], float] = {}
        self.suppressed_count = 0

        # Status tracking for integrity flip notification
        self._last_verified_status: Optional[bool] = None

        # Block callbacks
        self._block_callbacks: List[Callable[[Block], None]] = []

        # Periodic verifier thread
        self._verify_thread: Optional[threading.Thread] = None

    def on_block(self, callback: Callable[[Block], None]) -> Callable[[], None]:
        """Registers a callback invoked whenever a block is added."""
        with self._lock:
            self._block_callbacks.append(callback)

        def remove() -> None:
            with self._lock:
                if callback in self._block_callbacks:
                    self._block_callbacks.remove(callback)

        return remove

    def _get_dedupe_key(self, event: SecurityEvent) -> Optional[Tuple[str, str]]:
        """Computes deduplication key for an event."""
        if event.event_type == EventType.HONEYPOT_TRIGGER:
            f = str(event.details.get("file", ""))
            op = str(event.details.get("operation", ""))
            return ("HONEYPOT", f"{f}:{op}")

        if event.event_type == EventType.THREAT_FEED_MATCH:
            ioc = str(event.details.get("indicator", ""))
            return ("THREAT", ioc)

        if event.event_type == EventType.AI_DETECTION:
            pred = str(event.details.get("ai_prediction", ""))
            return ("AI", pred)

        if event.event_type == EventType.SYSTEM:
            msg = str(event.details.get("message", event.title))
            return ("SYSTEM", msg)

        # Alerts are not deduped by payload (edge detector handles alert frequency)
        return None

    def _is_duplicate(self, event: SecurityEvent) -> bool:
        key = self._get_dedupe_key(event)
        if key is None:
            return False

        now = time.time()
        with self._lock:
            # Clean expired keys
            expired = [k for k, ts in self._recent_events.items() if (now - ts) > self.dedupe_window]
            for k in expired:
                del self._recent_events[k]

            if key in self._recent_events:
                self.suppressed_count += 1
                return True

            self._recent_events[key] = now
            return False

    def _handle_event(self, event: SecurityEvent) -> None:
        """Subscriber callback handling incoming events from EventBus."""
        if not self._running:
            return

        # Check log_system filter
        if event.event_type == EventType.SYSTEM and not self.log_system:
            return

        # Deduplication check
        if self._is_duplicate(event):
            return

        # Append to blockchain ledger
        try:
            block = self.ledger.add_event(event)

            # Notify block callbacks
            with self._lock:
                callbacks = list(self._block_callbacks)
            for cb in callbacks:
                try:
                    cb(block)
                except Exception as err:
                    logger.error(f"Block callback error: {err}", exc_info=True)
        except Exception as err:
            logger.error(f"LedgerService failed to add block for event {event.event_id}: {err}", exc_info=True)

    def _verify_loop(self) -> None:
        """Background thread executing periodic integrity verifications."""
        while self._running:
            time.sleep(self.verify_interval)
            if not self._running:
                break
            self.check_integrity()

    def check_integrity(self) -> bool:
        """Executes verification and publishes SYSTEM event if status flips to TAMPERED."""
        res = self.ledger.verify()
        with self._lock:
            if self._last_verified_status is not None:
                if self._last_verified_status is True and res.ok is False:
                    # Status flipped to TAMPERED! Publish SYSTEM integrity failure event
                    # (Note: this system event will not be appended to chain if log_system is False)
                    fail_event = SecurityEvent(
                        event_type=EventType.SYSTEM,
                        title="INTEGRITY FAILURE DETECTED",
                        severity=Severity.HIGH,
                        source="Blockchain Ledger Service",
                        details={
                            "reason": res.reason,
                            "first_bad_index": res.first_bad_index,
                            "checked": res.checked,
                        },
                    )
                    self.bus.publish(fail_event)

            self._last_verified_status = res.ok
        return res.ok

    def start(self) -> None:
        """Starts the LedgerService and background verification thread."""
        with self._lock:
            if self._running:
                return
            self._running = True
            self._unsubscribe = self.bus.subscribe(self._handle_event)

            # Initial status check
            res = self.ledger.verify()
            self._last_verified_status = res.ok

            self._verify_thread = threading.Thread(
                target=self._verify_loop, name="EWS-LedgerService-Verifier", daemon=True
            )
            self._verify_thread.start()

    def stop(self) -> None:
        """Stops the service cleanly."""
        with self._lock:
            if not self._running:
                return
            self._running = False
            if self._unsubscribe:
                self._unsubscribe()
                self._unsubscribe = None

    def stats(self) -> Dict[str, Any]:
        """Returns service metrics."""
        st = self.ledger.stats()
        with self._lock:
            st["suppressed_count"] = self.suppressed_count
            st["running"] = self._running
        return st
