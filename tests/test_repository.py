
"""Tests for BlackVector database repository operations."""

import json
from pathlib import Path

import pytest

from blackvector.database.repository import DatabaseRepository
from blackvector.database.schema import initialize_schema


@pytest.fixture
def repository(tmp_path: Path) -> DatabaseRepository:
    """Create a repository with an initialized temporary database."""

    database_path = tmp_path / "blackvector.db"
    initialize_schema(database_path)

    return DatabaseRepository(database_path)


def test_add_system_event(repository: DatabaseRepository) -> None:
    """Verify system events can be inserted successfully."""

    event_id = repository.add_system_event(
        event_type="process_detected",
        source="process_monitor",
        message="Unexpected process detected.",
        severity="HIGH",
    )

    assert event_id > 0


def test_add_system_event_with_details(
    repository: DatabaseRepository,
) -> None:
    """Verify additional event details are stored as JSON."""

    details = {
        "process_name": "suspicious_process",
        "process_id": 1234,
    }

    repository.add_system_event(
        event_type="process_detected",
        source="process_monitor",
        message="Unexpected process detected.",
        details=details,
    )

    events = repository.get_system_events()

    stored_details = json.loads(events[0]["details"])

    assert stored_details == details


def test_get_system_events(repository: DatabaseRepository) -> None:
    """Verify system events can be retrieved."""

    repository.add_system_event(
        event_type="test_event",
        source="test",
        message="First test event.",
    )

    events = repository.get_system_events()

    assert len(events) == 1
    assert events[0]["message"] == "First test event."


def test_get_system_events_filters_by_severity(
    repository: DatabaseRepository,
) -> None:
    """Verify events can be filtered by severity."""

    repository.add_system_event(
        event_type="normal_event",
        source="test",
        message="Normal event.",
        severity="INFO",
    )

    repository.add_system_event(
        event_type="security_event",
        source="test",
        message="Security event.",
        severity="HIGH",
    )

    events = repository.get_system_events(severity="HIGH")

    assert len(events) == 1
    assert events[0]["severity"] == "HIGH"


def test_get_system_events_respects_limit(
    repository: DatabaseRepository,
) -> None:
    """Verify event retrieval respects the requested limit."""

    for number in range(5):
        repository.add_system_event(
            event_type="test_event",
            source="test",
            message=f"Test event {number}.",
        )

    events = repository.get_system_events(limit=3)

    assert len(events) == 3


def test_invalid_event_severity_is_rejected(
    repository: DatabaseRepository,
) -> None:
    """Verify invalid event severity values are rejected."""

    with pytest.raises(ValueError, match="Invalid event severity"):
        repository.add_system_event(
            event_type="test_event",
            source="test",
            message="Invalid severity test.",
            severity="EXTREME",
        )


def test_invalid_retrieval_limit_is_rejected(
    repository: DatabaseRepository,
) -> None:
    """Verify zero or negative retrieval limits are rejected."""

    with pytest.raises(ValueError, match="greater than zero"):
        repository.get_system_events(limit=0)
