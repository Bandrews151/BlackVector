"""Database schema initialization for BlackVector."""

from pathlib import Path

from blackvector.database.connection import get_connection

SCHEMA = """
CREATE TABLE IF NOT EXISTS system_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    message TEXT NOT NULL,
    details TEXT,
    observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authentication_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_ip TEXT,
    source TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL UNIQUE,
    hash_algorithm TEXT NOT NULL,
    file_hash TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    last_modified TEXT NOT NULL,
    last_scanned TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_integrity_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,
    event_type TEXT NOT NULL,
    previous_hash TEXT,
    current_hash TEXT,
    detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    protocol TEXT,
    local_address TEXT,
    local_port INTEGER,
    remote_address TEXT,
    remote_port INTEGER,
    process_id INTEGER,
    process_name TEXT,
    detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'NEW',
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    uid INTEGER NOT NULL UNIQUE,
    gid INTEGER NOT NULL,
    home_directory TEXT,
    shell TEXT,
    is_privileged INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_system_events_observed_at
    ON system_events(observed_at);

CREATE INDEX IF NOT EXISTS idx_authentication_events_username
    ON authentication_events(username);

CREATE INDEX IF NOT EXISTS idx_authentication_events_occurred_at
    ON authentication_events(occurred_at);

CREATE INDEX IF NOT EXISTS idx_authentication_events_type_time
    ON authentication_events(event_type, occurred_at);

CREATE INDEX IF NOT EXISTS idx_file_integrity_events_detected_at
    ON file_integrity_events(detected_at);

CREATE INDEX IF NOT EXISTS idx_network_events_detected_at
    ON network_events(detected_at);

CREATE INDEX IF NOT EXISTS idx_alerts_severity
    ON alerts(severity);

CREATE INDEX IF NOT EXISTS idx_alerts_status
    ON alerts(status);

CREATE INDEX IF NOT EXISTS idx_users_uid
    ON users(uid);
"""


def initialize_schema(database_path: str | Path) -> None:
    """Create BlackVector database tables and indexes if they do not exist."""

    with get_connection(database_path) as connection:
        connection.executescript(
            f"""
            BEGIN;
            {SCHEMA}
            COMMIT;
            """
        )