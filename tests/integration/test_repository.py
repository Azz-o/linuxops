from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.collectors.simulated import SimulatedCollector
from app.database.models import AuditEvent
from app.database.repository import LinuxOpsRepository
from app.database.session import connect_sqlite


def test_repository_enables_wal_and_seeds_default_rules(tmp_path: Path) -> None:
    db_path = tmp_path / "linuxops.db"
    repo = LinuxOpsRepository(db_path)
    repo.initialize()

    with connect_sqlite(db_path) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert str(mode).lower() == "wal"

    rules = repo.list_alert_rules()
    assert {r.rule_key for r in rules} >= {
        "cpu_high",
        "ram_high",
        "disk_high",
        "inode_high",
        "disk_readonly",
        "service_failed",
    }


def test_repository_saves_queries_and_prunes_metrics(tmp_path: Path) -> None:
    repo = LinuxOpsRepository(tmp_path / "linuxops.db")
    repo.initialize()

    now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)
    old_time = now - timedelta(hours=100)
    recent_time = now - timedelta(hours=2)

    old_snap = SimulatedCollector(now_fn=lambda: old_time).get_resource_snapshot()
    recent_snap = SimulatedCollector(now_fn=lambda: recent_time).get_resource_snapshot()

    repo.save_snapshot(old_snap)
    repo.save_snapshot(recent_snap)

    assert len(repo.get_metric_history(window_hours=24, now=now)) == 1
    assert len(repo.get_disk_history(window_hours=24, mountpoint="/", now=now)) == 1

    deleted = repo.prune_old_samples(retention_hours=72, now=now)
    assert deleted == 1
    assert len(repo.get_metric_history(window_hours=200, now=now)) == 1


def test_repository_updates_rules_and_settings(tmp_path: Path) -> None:
    repo = LinuxOpsRepository(tmp_path / "linuxops.db")
    repo.initialize()

    updated = repo.update_alert_rule("cpu_high", threshold=92.5, sustained_polls=5, enabled=False)
    assert updated is not None
    assert updated.threshold == 92.5
    assert updated.sustained_polls == 5
    assert updated.enabled is False

    repo.set_setting("watched_services", "ssh,netwatch")
    repo.set_setting("watched_services", "ssh,cron,netwatch")
    assert repo.get_settings() == {"watched_services": "ssh,cron,netwatch"}


def test_repository_records_and_filters_audit_events(tmp_path: Path) -> None:
    repo = LinuxOpsRepository(tmp_path / "linuxops.db")
    repo.initialize()

    t0 = datetime(2026, 12, 21, 14, 0, 0, tzinfo=UTC)
    ev1 = repo.record_audit_event(
        AuditEvent(
            recorded_at=t0,
            source="api",
            client_ip="127.0.0.1",
            unit="cron.service",
            action="restart",
            outcome="success",
            detail="ok",
        )
    )
    ev2 = repo.record_audit_event(
        AuditEvent(
            recorded_at=t0 + timedelta(seconds=5),
            source="api",
            client_ip="192.168.1.90",
            unit="ssh.service",
            action="restart",
            outcome="denied",
            detail="not allowlisted",
        )
    )

    assert ev1.id is not None and ev2.id is not None
    all_events = repo.list_audit_events()
    assert [e.id for e in all_events] == [ev2.id, ev1.id]

    denied = repo.list_audit_events(outcome="denied")
    assert len(denied) == 1
    assert denied[0].unit == "ssh.service"

