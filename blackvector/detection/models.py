
"""Data models for BlackVector detection results."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class DetectionResult:
    """Represent the outcome of evaluating a detection rule."""

    rule_id: str
    rule_name: str
    severity: str
    description: str
    matched: bool
    event_count: int = 0
    matched_events: tuple[dict[str, Any], ...] = ()
    evaluated_at: str = ""

    def __post_init__(self) -> None:
        """Populate the evaluation timestamp when one is not provided."""

        if not self.evaluated_at:
            timestamp = datetime.now(UTC).isoformat(timespec="seconds")
            object.__setattr__(self, "evaluated_at", timestamp.replace(
                "+00:00", "Z"
            ))
