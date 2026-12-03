"""
Headless Awareness Engine providing recommendations, security checklist tracking, and quiz execution.
"""

from __future__ import annotations

import json
import logging
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .awareness_content import CHECKLIST_ITEMS, INCIDENT_STEPS, QUIZ_BANK, SAFETY_TIPS
from .security_event import EventType, SecurityEvent, Severity

logger = logging.getLogger(__name__)


@dataclass
class Recommendation:
    """Actionable user recommendation structure."""
    headline: str
    bullets: List[str]
    severity: Severity

    def format_text(self) -> str:
        bullet_str = "\n".join(f"• {b}" for b in self.bullets)
        text = f"{self.headline}\n\nRecommended:\n{bullet_str}"
        if "Never pay the ransom" not in text:
            text += "\n\nNever pay the ransom without expert advice"
        return text


class AwarenessEngine:
    """Engine handling event recommendations, checklist persistence, and interactive quiz sessions."""

    def __init__(self, state_path: Optional[Union[str, Path]] = None) -> None:
        if state_path is None:
            state_path = Path("awareness_state.json")
        else:
            state_path = Path(state_path)

        self.state_path = state_path.resolve()
        self._checked_items: set[str] = set()
        self.best_quiz_score: float = 0.0

        # Current quiz session state
        self._quiz_questions: List[Dict[str, Any]] = []
        self._quiz_index: int = 0
        self._quiz_score: int = 0

        self._load_state()

    def _load_state(self) -> None:
        if not self.state_path.exists():
            return
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._checked_items = set(data.get("checked_items", []))
            self.best_quiz_score = float(data.get("best_quiz_score", 0.0))
        except Exception as err:
            logger.warning(f"Could not load awareness state: {err}")

    def _save_state(self) -> None:
        data = {
            "checked_items": sorted(list(self._checked_items)),
            "best_quiz_score": self.best_quiz_score,
        }
        try:
            tmp_path = self.state_path.with_suffix(".tmp")
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            tmp_path.replace(self.state_path)
        except Exception as err:
            logger.error(f"Failed to save awareness state: {err}", exc_info=True)

    def recommend(self, event: SecurityEvent) -> Recommendation:
        """Generates tailored recommendations based on SecurityEvent type."""
        ev_type = event.event_type

        if ev_type == EventType.RANSOMWARE_ALERT:
            return Recommendation(
                headline="RANSOMWARE DETECTED",
                bullets=[
                    "Disconnect affected system",
                    "Stop suspicious process",
                    "Preserve logs",
                    "Contact administrator",
                ],
                severity=Severity.CRITICAL,
            )

        if ev_type == EventType.HONEYPOT_TRIGGER:
            f_name = event.details.get("file", "decoy file")
            return Recommendation(
                headline="HONEYPOT TRIGGERED",
                bullets=[
                    f"Do not delete the decoy file ({f_name})",
                    "Identify which process touched the file",
                    "Isolate affected machine from network",
                    "Contact security team immediately",
                ],
                severity=Severity.CRITICAL,
            )

        if ev_type == EventType.THREAT_FEED_MATCH:
            threat = event.details.get("threat", "Known Threat")
            ioc = event.details.get("indicator", "IOC")
            return Recommendation(
                headline="THREAT INTELLIGENCE MATCH",
                bullets=[
                    f"Quarantine the identified file/IP ({ioc})",
                    f"Do not execute or open payload associated with {threat}",
                    "Check system logs for prior access",
                    "Report match to administrator",
                ],
                severity=event.severity,
            )

        if ev_type == EventType.AI_DETECTION:
            pred = event.details.get("ai_prediction", "SUSPICIOUS")
            return Recommendation(
                headline="AI FLAGGED SUSPICIOUS/RANSOMWARE BEHAVIOR",
                bullets=[
                    f"Inspect process behavior flagged as {pred}",
                    "Monitor file modification burst rates",
                    "Prepare network isolation if risk escalates",
                    "Audit recent user file activities",
                ],
                severity=event.severity,
            )

        return Recommendation(
            headline="SECURITY EVENT NOTIFICATION",
            bullets=[
                "Review security event details",
                "Verify system integrity status",
                "Follow standard operational guidelines",
            ],
            severity=event.severity,
        )

    def format_recommendation(self, event: SecurityEvent) -> str:
        """Returns exact string formatting for recommendations."""
        return self.recommend(event).format_text()

    # --- Checklist API ---

    def get_checklist(self) -> List[Dict[str, Any]]:
        """Returns checklist items with current checked status."""
        result = []
        for item in CHECKLIST_ITEMS:
            item_copy = dict(item)
            item_copy["checked"] = item["id"] in self._checked_items
            result.append(item_copy)
        return result

    def toggle(self, item_id: str) -> bool:
        """Toggles check state of a checklist item. Returns new state."""
        if item_id in self._checked_items:
            self._checked_items.remove(item_id)
            new_state = False
        else:
            self._checked_items.add(item_id)
            new_state = True
        self._save_state()
        return new_state

    def progress(self) -> Tuple[int, int]:
        """Returns tuple of (done_count, total_count)."""
        return len(self._checked_items), len(CHECKLIST_ITEMS)

    # --- Quiz API ---

    def start_quiz(self, n: int = 5, seed: Optional[int] = None) -> List[Dict[str, Any]]:
        """Initializes a new quiz session with n questions."""
        bank = list(QUIZ_BANK)
        if seed is not None:
            rng = random.Random(seed)
            rng.shuffle(bank)
        else:
            random.shuffle(bank)

        n_clamped = min(n, len(bank))
        self._quiz_questions = bank[:n_clamped]
        self._quiz_index = 0
        self._quiz_score = 0
        return self._quiz_questions

    def current_question(self) -> Optional[Dict[str, Any]]:
        """Returns current question dict without revealing the answer index."""
        if self._quiz_index < 0 or self._quiz_index >= len(self._quiz_questions):
            return None
        q = dict(self._quiz_questions[self._quiz_index])
        # Omit correct answer index for caller privacy
        q_safe = {
            "id": q["id"],
            "question": q["question"],
            "options": q["options"],
            "number": self._quiz_index + 1,
            "total": len(self._quiz_questions),
        }
        return q_safe

    def answer(self, choice_index: int) -> Tuple[bool, str]:
        """Answers current question. Returns (correct: bool, explanation: str)."""
        if self._quiz_index < 0 or self._quiz_index >= len(self._quiz_questions):
            return False, "No active question."

        q = self._quiz_questions[self._quiz_index]
        correct_idx = q["answer"]
        is_correct = (choice_index == correct_idx)

        if is_correct:
            self._quiz_score += 1

        explanation = q["explanation"]
        self._quiz_index += 1
        return is_correct, explanation

    def finish(self) -> Dict[str, Any]:
        """Finishes current quiz session and returns final results."""
        total = len(self._quiz_questions)
        score = self._quiz_score
        percent = (score / total * 100.0) if total > 0 else 0.0

        if percent >= 90:
            grade = "A+ Cyber Defender"
        elif percent >= 75:
            grade = "B Security Aware"
        elif percent >= 50:
            grade = "C Needs Improvement"
        else:
            grade = "D High Vulnerability Risk"

        if percent > self.best_quiz_score:
            self.best_quiz_score = percent
            self._save_state()

        return {
            "score": score,
            "total": total,
            "percent": percent,
            "grade": grade,
            "best_score": self.best_quiz_score,
        }
