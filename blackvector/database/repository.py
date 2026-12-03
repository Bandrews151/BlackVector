
"""Database repository for BlackVector security monitoring data."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blackvector.database.connection import get_connection


class DatabaseRepository:
    """Provide database operations for BlackVector."""

    def __init__(self, database_path: str | Path) -> None:
        """Initialize the repository with a database path."""

        self.database_path = database_path

    @staticmethod
    def _current_timestamp() -> str:
        """Return the current UTC timestamp."""

        return datetime.now(UTC).isoformat(timespec="seconds").replace(
            "+00:00", "Z"
        )

    def add_system_event(
        self,
        event_type: str,
        source: str,
        message: str,
        severity: str = "INFO",
        details: dict[str, Any] | None = None,
        observed_at: str | None = None,
    ) -> int:
        """Insert a system event and return its database ID."""

        valid_severities = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

        if severity not in valid_severities:
            raise ValueError(f"Invalid event severity: {severity}")

        timestamp = observed_at or self._current_timestamp()
        details_json = json.dumps(details) if details is not None else None

        with get_connection(self.database_path) as connection:
            cursor = connection.execute(
                """
                INSERT INTO system_events (
                    event_type,
                    source,
                    severity,
                    message,
                    details,
                    observed_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event_type,
                    source,
                    severity,
                    message,
                    details_json,
                    timestamp,
                ),
            )

            return int(cursor.lastrowid)

    def get_system_events(
        self,
        limit: int = 100,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve system events, optionally filtered by severity."""

        if limit < 1:
            raise ValueError("Limit must be greater than zero.")

        query = "SELECT * FROM system_events"
        parameters: list[Any] = []

        if severity is not None:
            valid_severities = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

            if severity not in valid_severities:
                raise ValueError(f"Invalid event severity: {severity}")

            query += " WHERE severity = ?"
            parameters.append(severity)

        query += " ORDER BY observed_at DESC, id DESC LIMIT ?"
        parameters.append(limit)

        with get_connection(self.database_path) as connection:
            results = connection.execute(query, parameters).fetchall()

            return [dict(row) for row in results]
