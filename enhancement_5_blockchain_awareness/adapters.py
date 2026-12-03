"""
Adapters translating teammate event shapes and engine states into standard SecurityEvents.

Design rule: Uses duck-typing (getattr/dict.get) with no direct imports of teammate modules.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, Optional, Union

from .event_bus import EventBus
from .blockchain_ledger import sanitize_value
from .security_event import EventType, SecurityEvent, Severity

logger = logging.getLogger(__name__)


def _extract_field(obj: Any, keys: list[str], default: Any = None) -> Any:
    """Helper to extract a field from an object or dict across multiple key aliases."""
    if isinstance(obj, dict):
        for k in keys:
            if k in obj:
                return obj[k]
    for k in keys:
        if hasattr(obj, k):
            val = getattr(obj, k)
            if val is not None:
                return val
    return default


def from_threat_match(result: Any) -> SecurityEvent:
    """Adapts Member 4 ThreatMatchResult (or dict) to a SecurityEvent."""
    indicator = _extract_field(result, ["indicator", "ioc", "hash", "ip", "domain"], "unknown")
    ioc_type = _extract_field(result, ["ioc_type", "type", "category"], "unknown")
    threat = _extract_field(result, ["threat", "threat_name", "title"], "unknown threat")
    threat_family = _extract_field(result, ["threat_family", "family"], "unknown")
    source = _extract_field(result, ["source", "feed", "provider"], "Threat Feed")
    risk_increase = _extract_field(result, ["risk_increase", "risk_score", "score"], 80)
    context = _extract_field(result, ["context", "description", "banner"], "")
    feed_timestamp = _extract_field(result, ["timestamp", "time", "date"], "")

    details = {
        "indicator": str(indicator),
        "ioc_type": str(ioc_type),
        "threat": str(threat),
        "threat_family": str(threat_family),
        "source": str(source),
        "risk_increase": sanitize_value(risk_increase),
        "context": str(context),
        "feed_timestamp": str(feed_timestamp),
    }

    threat_str = str(threat).lower()
    severity = Severity.CRITICAL if "ransomware" in threat_str else Severity.HIGH

    return SecurityEvent(
        event_type=EventType.THREAT_FEED_MATCH,
        title=f"Threat Feed Match: {threat}",
        severity=severity,
        source=str(source),
        details=details,
    )


def threat_match_listener(bus: EventBus) -> Callable[[Any], None]:
    """Passable direct listener for Member 4 ThreatMatcher.add_match_listener."""
    def listener(result: Any) -> None:
        try:
            event = from_threat_match(result)
            bus.publish(event)
        except Exception as err:
            logger.error(f"threat_match_listener error: {err}", exc_info=True)

    return listener


def from_ai_result(result: Dict[str, Any]) -> Optional[SecurityEvent]:
    """Adapts Member 2 RansomwareAIDetector result dict to SecurityEvent (or None if NORMAL)."""
    if not isinstance(result, dict):
        return None

    ai_pred = str(result.get("ai_prediction", "NORMAL")).upper()
    if ai_pred == "NORMAL":
        return None

    conf_raw = result.get("confidence", 0.0)
    confidence = float(sanitize_value(conf_raw))

    anomaly_score = float(sanitize_value(result.get("anomaly_score", 0.0)))
    adapted_risk_score = float(sanitize_value(result.get("adapted_risk_score", 0.0)))
    heuristic_pred = str(result.get("heuristic_prediction", "NORMAL")).upper()

    agreement = (ai_pred == heuristic_pred)

    feat_imp = result.get("feature_importance", {})
    top_features = {}
    if isinstance(feat_imp, dict):
        sorted_feats = sorted(
            feat_imp.items(),
            key=lambda item: float(sanitize_value(item[1])),
            reverse=True
        )
        top_features = {k: sanitize_value(v) for k, v in sorted_feats[:3]}

    details = {
        "ai_prediction": ai_pred,
        "confidence": confidence,
        "anomaly_score": anomaly_score,
        "adapted_risk_score": adapted_risk_score,
        "heuristic_prediction": heuristic_pred,
        "agreement": agreement,
        "top_features": top_features,
    }

    if ai_pred == "RANSOMWARE":
        severity = Severity.CRITICAL if confidence >= 90.0 else Severity.HIGH
    elif ai_pred == "SUSPICIOUS":
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW

    return SecurityEvent(
        event_type=EventType.AI_DETECTION,
        title=f"AI Detection: {ai_pred} ({confidence:.1f}% confidence)",
        severity=severity,
        source="AI Detector",
        details=details,
    )


class AIEventReporter:
    """Debouncer for AI detection results. Reports state changes or persistent non-NORMAL state after min_interval."""

    def __init__(self, bus: EventBus, min_interval: float = 30.0) -> None:
        self.bus = bus
        self.min_interval = min_interval
        self.last_prediction: str = "NORMAL"
        self.last_published_time: float = 0.0

    def report(self, result: Dict[str, Any]) -> Optional[SecurityEvent]:
        """Processes AI detection payload and publishes when appropriate."""
        if not isinstance(result, dict):
            return None

        current_pred = str(result.get("ai_prediction", "NORMAL")).upper()

        if current_pred == "NORMAL":
            self.last_prediction = "NORMAL"
            self.last_published_time = 0.0
            return None

        now = time.time()
        should_publish = (
            current_pred != self.last_prediction or
            (now - self.last_published_time) >= self.min_interval
        )

        if should_publish:
            event = from_ai_result(result)
            if event:
                self.last_prediction = current_pred
                self.last_published_time = now
                self.bus.publish(event)
                return event
        return None


def from_honeypot(trigger: Any) -> SecurityEvent:
    """Adapts Member 3 Honeypot trigger payload (object or dict) with alias resolution."""
    filename = _extract_field(trigger, ["file", "filename", "honeypot_file", "honeypot", "name"], "unknown_decoy")
    filepath = _extract_field(trigger, ["path", "file_path", "full_path"], "unknown_path")

    raw_op = _extract_field(trigger, ["operation", "op", "event", "event_type", "action"], "MODIFIED")
    op_str = str(raw_op).upper()

    op_map = {
        "ACCESS": "ACCESSED",
        "MODIFY": "MODIFIED",
        "RENAME": "RENAMED",
        "DELETE": "DELETED",
        "CREATE": "CREATED",
        "READ": "ACCESSED",
        "WRITE": "MODIFIED",
    }
    operation = op_map.get(op_str, op_str)

    trigger_time = _extract_field(trigger, ["time", "timestamp"], "")
    count = _extract_field(trigger, ["count", "triggered_count", "total_triggered"], 1)

    details = {
        "file": str(filename),
        "path": str(filepath),
        "operation": str(operation),
        "trigger_time": str(trigger_time),
        "count": sanitize_value(count),
    }

    return SecurityEvent(
        event_type=EventType.HONEYPOT_TRIGGER,
        title=f"Honeypot Decoy {operation}: {filename}",
        severity=Severity.CRITICAL,
        source="Honeypot Monitor",
        details=details,
    )


def from_ransomware_alert(score: float, threshold: float, **context: Any) -> SecurityEvent:
    """Constructs a RANSOMWARE_ALERT SecurityEvent."""
    src = context.pop("source", "EWS Base Engine")
    details = {
        "score": float(sanitize_value(score)),
        "threshold": float(sanitize_value(threshold)),
        **{k: sanitize_value(v) for k, v in context.items()},
    }
    return SecurityEvent(
        event_type=EventType.RANSOMWARE_ALERT,
        title="Ransomware Threat Threshold Exceeded",
        severity=Severity.CRITICAL,
        source=str(src),
        details=details,
    )


def from_system(message: str, **details: Any) -> SecurityEvent:
    """Constructs a SYSTEM SecurityEvent."""
    severity = details.pop("severity", Severity.INFO)
    if isinstance(severity, str):
        try:
            severity = Severity[severity.upper()]
        except KeyError:
            severity = Severity.INFO

    return SecurityEvent(
        event_type=EventType.SYSTEM,
        title=message,
        severity=severity,
        source="System Monitor",
        details={"message": message, **{k: sanitize_value(v) for k, v in details.items()}},
    )


class AlertEdgeDetector:
    """Rising-edge detector for level-based EWS alerts."""

    def __init__(self, bus: EventBus, cooldown: float = 15.0, rearm_ratio: float = 0.5) -> None:
        self.bus = bus
        self.cooldown = cooldown
        self.rearm_ratio = rearm_ratio
        self.in_alert = False
        self.last_alert_time = 0.0

    def observe(self, score: float, threshold: float, **context: Any) -> bool:
        """Observes risk score vs threshold and publishes RANSOMWARE_ALERT on rising edge."""
        now = time.time()

        if not self.in_alert and score >= threshold:
            if (now - self.last_alert_time) >= self.cooldown:
                self.in_alert = True
                self.last_alert_time = now
                event = from_ransomware_alert(score, threshold, **context)
                self.bus.publish(event)
                return True
        elif self.in_alert and score < (threshold * self.rearm_ratio):
            self.in_alert = False

        return False
