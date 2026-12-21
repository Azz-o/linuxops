from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS metric_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    load_1m REAL NOT NULL,
    load_5m REAL NOT NULL,
    load_15m REAL NOT NULL,
    ram_percent REAL NOT NULL,
    swap_percent REAL NOT NULL,
    zombie_count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_metric_samples_recorded_at
    ON metric_samples (recorded_at);

CREATE TABLE IF NOT EXISTS disk_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at TEXT NOT NULL,
    mountpoint TEXT NOT NULL,
    usage_percent REAL NOT NULL,
    inode_percent REAL NOT NULL,
    read_only INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_disk_samples_mount_time
    ON disk_samples (mountpoint, recorded_at);

CREATE TABLE IF NOT EXISTS alert_rules (
    rule_key TEXT PRIMARY KEY,
    metric TEXT NOT NULL,
    threshold REAL NOT NULL,
    sustained_polls INTEGER NOT NULL,
    severity TEXT NOT NULL,
    enabled INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT NOT NULL,
    metric TEXT NOT NULL,
    target TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    threshold REAL NOT NULL,
    observed_value REAL NOT NULL,
    consecutive_hits INTEGER NOT NULL,
    opened_at TEXT NOT NULL,
    resolved_at TEXT,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_events_status_opened
    ON alert_events (status, opened_at);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at TEXT NOT NULL,
    source TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    unit TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_recorded_at
    ON audit_events (recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_outcome_recorded
    ON audit_events (outcome, recorded_at DESC);
"""


@contextmanager
def connect_sqlite(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a WAL-mode SQLite connection with safe concurrency pragmas."""
    if str(db_path) != ":memory:":
        db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

