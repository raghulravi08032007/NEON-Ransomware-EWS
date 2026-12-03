"""
Thread-safe event bus for publishing and subscribing to security events.
"""

from __future__ import annotations

import logging
import queue
import threading
from typing import Callable, List, Optional, Set

from .security_event import SecurityEvent

logger = logging.getLogger(__name__)

_GLOBAL_BUS: Optional[EventBus] = None
_GLOBAL_BUS_LOCK = threading.Lock()


class _Subscription:
    def __init__(self, callback: Callable[[SecurityEvent], None], event_types: Optional[Set[str]] = None):
        self.callback = callback
        self.event_types = event_types  # None means subscribe to all types


class EventBus:
    """Publish-subscribe event bus running callbacks on a single daemon dispatcher thread."""

    def __init__(self) -> None:
        self._queue: queue.Queue[Optional[SecurityEvent]] = queue.Queue()
        self._subscriptions: List[_Subscription] = []
        self._sub_lock = threading.Lock()
        self._running = True

        self._dispatcher_thread = threading.Thread(
            target=self._dispatch_loop, name="EWS-EventBus-Dispatcher", daemon=True
        )
        self._dispatcher_thread.start()

    def publish(self, event: SecurityEvent) -> None:
        """Publish a security event asynchronously. Thread-safe and non-blocking."""
        if not self._running:
            return
        try:
            self._queue.put_nowait(event)
        except Exception as err:
            logger.error(f"EventBus.publish failed: {err}", exc_info=True)

    def subscribe(
        self, callback: Callable[[SecurityEvent], None], event_types: Optional[List[str]] = None
    ) -> Callable[[], None]:
        """Subscribe a callback function to events. Returns an unsubscribe callable."""
        type_set = set(event_types) if event_types is not None else None
        sub = _Subscription(callback, type_set)
        with self._sub_lock:
            self._subscriptions.append(sub)

        def unsubscribe() -> None:
            with self._sub_lock:
                if sub in self._subscriptions:
                    self._subscriptions.remove(sub)

        return unsubscribe

    def create_queue(self, event_types: Optional[List[str]] = None) -> queue.Queue[SecurityEvent]:
        """Create a thread-safe Queue populated with published events (useful for GUI queues)."""
        q: queue.Queue[SecurityEvent] = queue.Queue()

        def _enqueue(event: SecurityEvent) -> None:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass

        self.subscribe(_enqueue, event_types=event_types)
        return q

    def _dispatch_loop(self) -> None:
        while self._running:
            try:
                event = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue

            if event is None:  # Shutdown marker
                break

            with self._sub_lock:
                current_subs = list(self._subscriptions)

            for sub in current_subs:
                if sub.event_types is None or event.event_type in sub.event_types:
                    try:
                        sub.callback(event)
                    except Exception as err:
                        logger.error(
                            f"Error executing event bus subscriber {sub.callback}: {err}",
                            exc_info=True,
                        )

    def close(self) -> None:
        """Stop the event bus dispatcher cleanly."""
        if not self._running:
            return
        self._running = False
        try:
            self._queue.put_nowait(None)
        except Exception:
            pass
        if self._dispatcher_thread.is_alive() and threading.current_thread() != self._dispatcher_thread:
            self._dispatcher_thread.join(timeout=1.0)


def get_bus() -> EventBus:
    """Returns the process-wide default EventBus instance."""
    global _GLOBAL_BUS
    if _GLOBAL_BUS is None:
        with _GLOBAL_BUS_LOCK:
            if _GLOBAL_BUS is None:
                _GLOBAL_BUS = EventBus()
    return _GLOBAL_BUS
