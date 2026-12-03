
"""SQLite connection management for BlackVector."""

import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def get_connection(
    database_path: str | Path,
) -> Generator[sqlite3.Connection, None, None]:
    """Create and manage a SQLite database connection."""

    path_string = str(database_path)

    if path_string != ":memory:":
        path = Path(database_path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path_string = str(path)

    connection = sqlite3.connect(
        path_string,
        timeout=5.0,
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")

    if path_string != ":memory:":
        connection.execute("PRAGMA journal_mode = WAL")

    try:
        connection.execute("BEGIN")
        
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
