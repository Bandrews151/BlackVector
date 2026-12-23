
"""Rule evaluation logic for BlackVector."""

from datetime import UTC, datetime, timedelta
from typing import Any

from blackvector.detection.models import DetectionResult


class DetectionEvaluator:
    """Evaluate detection rules against authentication events."""

    def evaluate_authentication_failures(
        self,
        rule: dict[str, Any],
        events: list[dict[str, Any]],
        evaluated_at: datetime | None = None,
    ) -> DetectionResult:
        """Detect repeated authentication failures within a time window."""

        if evaluated_at is None:
            evaluated_at = datetime.now(UTC)

        if evaluated_at.tzinfo is None:
            raise ValueError("evaluated_at must be timezone-aware.")

        if not rule.get("enabled", False):
            raise ValueError("Cannot evaluate a disabled detection rule.")

        required_fields = {"id", "name", "description", "severity",
                           "threshold", "window_seconds"}

        missing_fields = required_fields - rule.keys()

        if missing_fields:
            raise ValueError(
                f"Detection rule missing fields: {sorted(missing_fields)}"
            )

        threshold = rule["threshold"]
        window_seconds = rule["window_seconds"]

        if not isinstance(threshold, int) or isinstance(threshold, bool):
            raise ValueError("Rule threshold must be an integer.")

        if threshold < 1:
            raise ValueError("Rule threshold must be greater than zero.")

        if not isinstance(window_seconds, int) or isinstance(
            window_seconds, bool
        ):
            raise ValueError("Rule window_seconds must be an integer.")

        if window_seconds < 1:
            raise ValueError("Rule window_seconds must be greater than zero.")

        window_start = evaluated_at - timedelta(seconds=window_seconds)
        matched_events = []

        for event in events:
            if event.get("event_type") != "authentication_failure":
                continue

            timestamp_value = event.get("occurred_at")

            if not timestamp_value:
                continue

            try:
                event_time = datetime.fromisoformat(
                    timestamp_value.replace("Z", "+00:00")
                )
            except (ValueError, AttributeError):
                continue

            if event_time.tzinfo is None:
                continue

            if window_start <= event_time <= evaluated_at:
                matched_events.append(event)

        event_count = len(matched_events)

        return DetectionResult(
            rule_id=rule["id"],
            rule_name=rule["name"],
            severity=rule["severity"],
            description=rule["description"],
            matched=event_count >= threshold,
            event_count=event_count,
            matched_events=tuple(matched_events),
        )
