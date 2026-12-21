from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from app.alerts.models import DEFAULT_ALERT_RULES, AlertEvent, AlertRule
from app.collectors.models import ResourceSnapshot
from app.database.models import AuditEvent, AuditOutcome, DiskSampleRecord, MetricSampleRecord
from app.database.session import SCHEMA_SQL, connect_sqlite

AlertFilter = Literal["open", "resolved", "all"]


def to_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def from_utc_iso(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(UTC)


class LinuxOpsRepository:
    """SQLite persistence layer for metrics, alerts, audit logs, and runtime settings."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def initialize(self) -> None:
        with connect_sqlite(self.db_path) as conn:
            conn.executescript(SCHEMA_SQL)
            for rule in DEFAULT_ALERT_RULES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO alert_rules
                        (rule_key, metric, threshold, sustained_polls, severity, enabled)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rule.rule_key,
                        rule.metric,
                        rule.threshold,
                        rule.sustained_polls,
                        rule.severity,
                        1 if rule.enabled else 0,
                    ),
                )

    def save_snapshot(self, snapshot: ResourceSnapshot) -> None:
        ts = to_utc_iso(snapshot.recorded_at)
        with connect_sqlite(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO metric_samples
                    (recorded_at, cpu_percent, load_1m, load_5m, load_15m,
                     ram_percent, swap_percent, zombie_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    snapshot.cpu_percent,
                    snapshot.load_1m,
                    snapshot.load_5m,
                    snapshot.load_15m,
                    snapshot.ram_percent,
                    snapshot.swap_percent,
                    snapshot.zombie_count,
                ),
            )
            conn.executemany(
                """
                INSERT INTO disk_samples
                    (recorded_at, mountpoint, usage_percent, inode_percent, read_only)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        ts,
                        disk.mountpoint,
                        disk.usage_percent,
                        disk.inode_percent,
                        1 if disk.read_only else 0,
                    )
                    for disk in snapshot.disks
                ],
            )

    def prune_old_samples(self, retention_hours: int, now: datetime | None = None) -> int:
        ref = now or datetime.now(UTC)
        cutoff = to_utc_iso(ref - timedelta(hours=retention_hours))
        with connect_sqlite(self.db_path) as conn:
            cur_metrics = conn.execute(
                "DELETE FROM metric_samples WHERE recorded_at < ?", (cutoff,)
            )
            conn.execute("DELETE FROM disk_samples WHERE recorded_at < ?", (cutoff,))
            return max(cur_metrics.rowcount, 0)

    def get_metric_history(
        self, window_hours: int, now: datetime | None = None
    ) -> list[MetricSampleRecord]:
        ref = now or datetime.now(UTC)
        cutoff = to_utc_iso(ref - timedelta(hours=window_hours))
        with connect_sqlite(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT recorded_at, cpu_percent, load_1m, load_5m, load_15m,
                       ram_percent, swap_percent, zombie_count
                FROM metric_samples
                WHERE recorded_at >= ?
                ORDER BY recorded_at ASC
                """,
                (cutoff,),
            ).fetchall()
        return [
            MetricSampleRecord(
                recorded_at=from_utc_iso(row["recorded_at"]),
                cpu_percent=row["cpu_percent"],
                load_1m=row["load_1m"],
                load_5m=row["load_5m"],
                load_15m=row["load_15m"],
                ram_percent=row["ram_percent"],
                swap_percent=row["swap_percent"],
                zombie_count=row["zombie_count"],
            )
            for row in rows
        ]

    def get_disk_history(
        self,
        window_hours: int,
        mountpoint: str | None = None,
        now: datetime | None = None,
    ) -> list[DiskSampleRecord]:
        ref = now or datetime.now(UTC)
        cutoff = to_utc_iso(ref - timedelta(hours=window_hours))
        with connect_sqlite(self.db_path) as conn:
            if mountpoint:
                rows = conn.execute(
                    """
                    SELECT recorded_at, mountpoint, usage_percent, inode_percent, read_only
                    FROM disk_samples
                    WHERE recorded_at >= ? AND mountpoint = ?
                    ORDER BY recorded_at ASC
                    """,
                    (cutoff, mountpoint),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT recorded_at, mountpoint, usage_percent, inode_percent, read_only
                    FROM disk_samples
                    WHERE recorded_at >= ?
                    ORDER BY recorded_at ASC
                    """,
                    (cutoff,),
                ).fetchall()
        return [
            DiskSampleRecord(
                recorded_at=from_utc_iso(row["recorded_at"]),
                mountpoint=row["mountpoint"],
                usage_percent=row["usage_percent"],
                inode_percent=row["inode_percent"],
                read_only=bool(row["read_only"]),
            )
            for row in rows
        ]

    def list_alert_rules(self) -> list[AlertRule]:
        with connect_sqlite(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT rule_key, metric, threshold, sustained_polls, severity, enabled
                FROM alert_rules
                ORDER BY rule_key ASC
                """
            ).fetchall()
        return [
            AlertRule(
                rule_key=row["rule_key"],
                metric=row["metric"],
                threshold=row["threshold"],
                sustained_polls=row["sustained_polls"],
                severity=row["severity"],
                enabled=bool(row["enabled"]),
            )
            for row in rows
        ]

    def update_alert_rule(
        self,
        rule_key: str,
        *,
        threshold: float | None = None,
        sustained_polls: int | None = None,
        enabled: bool | None = None,
    ) -> AlertRule | None:
        with connect_sqlite(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT rule_key, metric, threshold, sustained_polls, severity, enabled
                FROM alert_rules WHERE rule_key = ?
                """,
                (rule_key,),
            ).fetchone()
            if row is None:
                return None

            updated = AlertRule(
                rule_key=row["rule_key"],
                metric=row["metric"],
                threshold=row["threshold"] if threshold is None else threshold,
                sustained_polls=(
                    row["sustained_polls"] if sustained_polls is None else sustained_polls
                ),
                severity=row["severity"],
                enabled=bool(row["enabled"]) if enabled is None else enabled,
            )
            conn.execute(
                """
                UPDATE alert_rules
                SET threshold = ?, sustained_polls = ?, enabled = ?
                WHERE rule_key = ?
                """,
                (
                    updated.threshold,
                    updated.sustained_polls,
                    1 if updated.enabled else 0,
                    rule_key,
                ),
            )
            return updated

    def _row_to_alert(self, row: sqlite3.Row) -> AlertEvent:
        return AlertEvent(
            id=row["id"],
            rule_key=row["rule_key"],
            metric=row["metric"],
            target=row["target"],
            severity=row["severity"],
            status=row["status"],
            threshold=row["threshold"],
            observed_value=row["observed_value"],
            consecutive_hits=row["consecutive_hits"],
            opened_at=from_utc_iso(row["opened_at"]),
            resolved_at=from_utc_iso(row["resolved_at"]) if row["resolved_at"] else None,
            message=row["message"],
        )

    def list_alerts(self, status: AlertFilter = "all", limit: int = 100) -> list[AlertEvent]:
        with connect_sqlite(self.db_path) as conn:
            if status == "open":
                rows = conn.execute(
                    """
                    SELECT * FROM alert_events
                    WHERE status = 'OPEN'
                    ORDER BY opened_at DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            elif status == "resolved":
                rows = conn.execute(
                    """
                    SELECT * FROM alert_events
                    WHERE status = 'RESOLVED'
                    ORDER BY resolved_at DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM alert_events
                    ORDER BY opened_at DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [self._row_to_alert(row) for row in rows]

    def open_alert(self, event: AlertEvent) -> AlertEvent:
        with connect_sqlite(self.db_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO alert_events
                    (rule_key, metric, target, severity, status, threshold,
                     observed_value, consecutive_hits, opened_at, resolved_at, message)
                VALUES (?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, NULL, ?)
                """,
                (
                    event.rule_key,
                    event.metric,
                    event.target,
                    event.severity,
                    event.threshold,
                    event.observed_value,
                    event.consecutive_hits,
                    to_utc_iso(event.opened_at),
                    event.message,
                ),
            )
            return event.model_copy(update={"id": cursor.lastrowid, "status": "OPEN"})

    def update_open_alert(
        self,
        alert_id: int,
        observed_value: float,
        consecutive_hits: int,
        message: str,
    ) -> None:
        with connect_sqlite(self.db_path) as conn:
            conn.execute(
                """
                UPDATE alert_events
                SET observed_value = ?, consecutive_hits = ?, message = ?
                WHERE id = ? AND status = 'OPEN'
                """,
                (observed_value, consecutive_hits, message, alert_id),
            )

    def resolve_alert(self, alert_id: int, resolved_at: datetime) -> None:
        with connect_sqlite(self.db_path) as conn:
            conn.execute(
                """
                UPDATE alert_events
                SET status = 'RESOLVED', resolved_at = ?
                WHERE id = ? AND status = 'OPEN'
                """,
                (to_utc_iso(resolved_at), alert_id),
            )

    def record_audit_event(self, event: AuditEvent) -> AuditEvent:
        with connect_sqlite(self.db_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_events
                    (recorded_at, source, client_ip, unit, action, outcome, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    to_utc_iso(event.recorded_at),
                    event.source,
                    event.client_ip,
                    event.unit,
                    event.action,
                    event.outcome,
                    event.detail,
                ),
            )
            return event.model_copy(update={"id": cursor.lastrowid})

    def list_audit_events(
        self,
        outcome: AuditOutcome | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        with connect_sqlite(self.db_path) as conn:
            if outcome is not None:
                rows = conn.execute(
                    """
                    SELECT id, recorded_at, source, client_ip, unit, action, outcome, detail
                    FROM audit_events
                    WHERE outcome = ?
                    ORDER BY recorded_at DESC, id DESC
                    LIMIT ?
                    """,
                    (outcome, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, recorded_at, source, client_ip, unit, action, outcome, detail
                    FROM audit_events
                    ORDER BY recorded_at DESC, id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [
            AuditEvent(
                id=row["id"],
                recorded_at=from_utc_iso(row["recorded_at"]),
                source=row["source"],
                client_ip=row["client_ip"],
                unit=row["unit"],
                action=row["action"],
                outcome=row["outcome"],
                detail=row["detail"],
            )
            for row in rows
        ]

    def get_settings(self) -> dict[str, str]:
        with connect_sqlite(self.db_path) as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        return {str(row["key"]): str(row["value"]) for row in rows}

    def set_setting(self, key: str, value: str) -> None:
        with connect_sqlite(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value)
                VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )

