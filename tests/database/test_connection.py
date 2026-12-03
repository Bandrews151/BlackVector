
"""Tests for BlackVector SQLite connection management."""

from pathlib import Path

import pytest

from blackvector.database.connection import get_connection


def test_database_connection_creates_file(tmp_path: Path) -> None:
    """Verify database files and parent directories are created."""

    database_path = tmp_path / "data" / "blackvector.db"

    with get_connection(database_path) as connection:
        connection.execute("CREATE TABLE test (id INTEGER PRIMARY KEY)")

    assert database_path.is_file()


def test_connection_returns_sqlite_rows(tmp_path: Path) -> None:
    """Verify query results support column-name access."""

    database_path = tmp_path / "blackvector.db"

    with get_connection(database_path) as connection:
        connection.execute(
            "CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT)"
        )
        connection.execute(
            "INSERT INTO test (name) VALUES (?)",
            ("BlackVector",),
        )

        result = connection.execute(
            "SELECT name FROM test"
        ).fetchone()

        assert result["name"] == "BlackVector"


def test_foreign_keys_are_enabled(tmp_path: Path) -> None:
    """Verify SQLite foreign key enforcement is enabled."""

    with get_connection(tmp_path / "blackvector.db") as connection:
        result = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()

        assert result[0] == 1


def test_transaction_rolls_back_on_exception(tmp_path: Path) -> None:
    """Verify failed transactions are rolled back."""

    database_path = tmp_path / "blackvector.db"

    with pytest.raises(RuntimeError, match="Test rollback"):
        with get_connection(database_path) as connection:
            connection.execute(
                "CREATE TABLE rollback_test (id INTEGER PRIMARY KEY)"
            )
            raise RuntimeError("Test rollback")

    with get_connection(database_path) as connection:
        result = connection.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name = 'rollback_test'
            """
        ).fetchone()

        assert result is None
