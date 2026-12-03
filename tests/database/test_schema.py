"""Tests for BlackVector database schema initialization."""

import sqlite3
from pathlib import Path

import pytest

from blackvector.database.connection import get_connection
from blackvector.database.schema import initialize_schema

EXPECTED_TABLES = {
    "alerts",
    "authentication_events",
    "file_baselines",
    "file_integrity_events",
    "network_events",
    "system_events",
    "users",
}

EXPECTED_INDEXES = {
    "idx_system_events_observed_at",
    "idx_authentication_events_username",
    "idx_authentication_events_occurred_at",
    "idx_file_integrity_events_detected_at",
    "idx_network_events_detected_at",
    "idx_alerts_severity",
    "idx_alerts_status",
    "idx_users_uid",
}


def test_schema_creates_all_tables(tmp_path: Path) -> None:
    """Verify all expected database tables are created."""

    database_path = tmp_path / "blackvector.db"

    initialize_schema(database_path)

    with get_connection(database_path) as connection:
        result = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()

    actual_tables = {row["name"] for row in result}

    assert EXPECTED_TABLES.issubset(actual_tables)


def test_schema_creates_all_indexes(tmp_path: Path) -> None:
    """Verify all expected database indexes are created."""

    database_path = tmp_path / "blackvector.db"

    initialize_schema(database_path)

    with get_connection(database_path) as connection:
        result = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
        ).fetchall()

    actual_indexes = {row["name"] for row in result}

    assert EXPECTED_INDEXES.issubset(actual_indexes)


def test_schema_initialization_is_idempotent(tmp_path: Path) -> None:
    """Verify repeated initialization preserves existing database data."""

    database_path = tmp_path / "blackvector.db"

    initialize_schema(database_path)

    with get_connection(database_path) as connection:
        connection.execute(
            """
            INSERT INTO alerts (
                rule_id, title, description, severity, created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            ("BV-001", "Test alert", "Test description", "HIGH", "2026-12-02T12:00:00Z"),
        )

    initialize_schema(database_path)

    with get_connection(database_path) as connection:
        result = connection.execute(
            "SELECT COUNT(*) AS total FROM alerts"
        ).fetchone()

    assert result["total"] == 1


def test_file_baseline_rejects_duplicate_paths(tmp_path: Path) -> None:
    """Verify monitored file paths cannot have duplicate baselines."""

    database_path = tmp_path / "blackvector.db"

    initialize_schema(database_path)

    with get_connection(database_path) as connection:
        connection.execute(
            """
            INSERT INTO file_baselines (
                file_path, hash_algorithm, file_hash,
                file_size, last_modified, last_scanned
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("/etc/passwd", "sha256", "abc123", 100, "2026-12-02", "2026-12-02"),
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO file_baselines (
                    file_path, hash_algorithm, file_hash,
                    file_size, last_modified, last_scanned
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                ("/etc/passwd", "sha256", "def456", 100, "2026-12-02", "2026-12-02"),
            )


def test_users_reject_duplicate_usernames(tmp_path: Path) -> None:
    """Verify local usernames must be unique."""

    database_path = tmp_path / "blackvector.db"

    initialize_schema(database_path)

    with get_connection(database_path) as connection:
        connection.execute(
            """
            INSERT INTO users (
                username, uid, gid, first_seen, last_seen
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            ("testuser", 1001, 1001, "2026-12-02", "2026-12-02"),
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO users (
                    username, uid, gid, first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                ("testuser", 1002, 1002, "2026-12-02", "2026-12-02"),
            )