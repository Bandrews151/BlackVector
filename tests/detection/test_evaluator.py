
"""Tests for BlackVector detection evaluator."""

from datetime import UTC, datetime, timedelta

import pytest

from blackvector.detection.evaluator import DetectionEvaluator


@pytest.fixture
def evaluator() -> DetectionEvaluator:
    return DetectionEvaluator()


@pytest.fixture
def rule() -> dict:
    return {
        "id": "BV-001",
        "name": "Repeated Authentication Failures",
        "description": "Detects repeated failed authentication attempts.",
        "severity": "HIGH",
        "enabled": True,
        "threshold": 5,
        "window_seconds": 300,
    }


@pytest.fixture
def evaluation_time() -> datetime:
    return datetime(2026, 12, 23, 5, 0, 0, tzinfo=UTC)


def create_event(timestamp: datetime) -> dict:
    return {
        "event_type": "authentication_failure",
        "username": "testuser",
        "source_ip": "192.168.1.100",
        "occurred_at": timestamp.isoformat(),
    }


def test_detects_threshold_reached(
    evaluator, rule, evaluation_time
):
    events = [
        create_event(evaluation_time - timedelta(seconds=number * 30))
        for number in range(5)
    ]

    result = evaluator.evaluate_authentication_failures(
        rule, events, evaluation_time
    )

    assert result.matched is True
    assert result.event_count == 5
    assert result.rule_id == "BV-001"


def test_does_not_detect_below_threshold(
    evaluator, rule, evaluation_time
):
    events = [
        create_event(evaluation_time - timedelta(seconds=number * 30))
        for number in range(4)
    ]

    result = evaluator.evaluate_authentication_failures(
        rule, events, evaluation_time
    )

    assert result.matched is False
    assert result.event_count == 4


def test_ignores_events_outside_window(
    evaluator, rule, evaluation_time
):
    events = [
        create_event(evaluation_time - timedelta(seconds=400))
        for _ in range(5)
    ]

    result = evaluator.evaluate_authentication_failures(
        rule, events, evaluation_time
    )

    assert result.matched is False
    assert result.event_count == 0


def test_ignores_future_events(
    evaluator, rule, evaluation_time
):
    events = [
        create_event(evaluation_time + timedelta(seconds=30))
        for _ in range(5)
    ]

    result = evaluator.evaluate_authentication_failures(
        rule, events, evaluation_time
    )

    assert result.matched is False
    assert result.event_count == 0


def test_ignores_other_event_types(
    evaluator, rule, evaluation_time
):
    events = [
        {
            **create_event(evaluation_time),
            "event_type": "authentication_success",
        }
        for _ in range(5)
    ]

    result = evaluator.evaluate_authentication_failures(
        rule, events, evaluation_time
    )

    assert result.matched is False
    assert result.event_count == 0


def test_rejects_disabled_rule(
    evaluator, rule, evaluation_time
):
    rule["enabled"] = False

    with pytest.raises(ValueError, match="disabled"):
        evaluator.evaluate_authentication_failures(
            rule, [], evaluation_time
        )


def test_rejects_invalid_threshold(
    evaluator, rule, evaluation_time
):
    rule["threshold"] = 0

    with pytest.raises(ValueError, match="greater than zero"):
        evaluator.evaluate_authentication_failures(
            rule, [], evaluation_time
        )


def test_rejects_naive_evaluation_time(
    evaluator, rule
):
    naive_time = datetime(2026, 12, 23, 5, 0, 0)

    with pytest.raises(ValueError, match="timezone-aware"):
        evaluator.evaluate_authentication_failures(
            rule, [], naive_time
        )
