from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.collectors.base import SystemCollector
from app.collectors.models import LogQuery
from app.collectors.simulated import SimulatedCollector

FIXED_NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)


def test_simulated_collector_satisfies_protocol() -> None:
    collector = SimulatedCollector(now_fn=lambda: FIXED_NOW)
    assert isinstance(collector, SystemCollector)


def test_inventory_and_healthy_snapshot() -> None:
    collector = SimulatedCollector(scenario="healthy", now_fn=lambda: FIXED_NOW)
    inv = collector.get_inventory()
    snap = collector.get_resource_snapshot(top_n=3)

    assert inv.hostname == "pi-noc-node01"
    assert inv.cpu_cores_logical == 4
    assert snap.recorded_at == FIXED_NOW
    assert len(snap.top_processes) == 3
    assert snap.zombie_count == 0
    assert all(not d.read_only for d in snap.disks)


def test_degraded_snapshot_exposes_alert_conditions() -> None:
    collector = SimulatedCollector(scenario="degraded", now_fn=lambda: FIXED_NOW)
    snap = collector.get_resource_snapshot()

    assert snap.cpu_percent >= 90.0
    assert snap.zombie_count > 0
    root_disk = next(d for d in snap.disks if d.mountpoint == "/")
    boot_disk = next(d for d in snap.disks if d.mountpoint == "/boot/firmware")
    assert root_disk.inode_percent >= 90.0
    assert boot_disk.read_only is True


def test_service_filtering_and_watched_matching() -> None:
    collector = SimulatedCollector(scenario="degraded", now_fn=lambda: FIXED_NOW)

    failed = collector.list_services(state="failed")
    assert [s.name for s in failed] == ["cron.service"]

    watched = collector.list_services(watched_services=["ssh", "netwatch.service"], state="watched")
    assert {s.name for s in watched} == {"ssh.service", "netwatch.service"}
    assert all(s.watched for s in watched)


def test_log_query_filters_by_level_unit_time_and_search() -> None:
    collector = SimulatedCollector(now_fn=lambda: FIXED_NOW)

    errors = collector.query_logs(LogQuery(level="err", since_minutes=60))
    assert len(errors) == 2
    assert {e.level for e in errors} == {"err", "crit"}

    ssh_recent = collector.query_logs(LogQuery(unit="ssh", since_minutes=60))
    assert len(ssh_recent) == 1
    assert ssh_recent[0].unit == "ssh.service"

    ssh_all = collector.query_logs(LogQuery(unit="ssh", since_minutes=240))
    assert len(ssh_all) == 2

    inode_hits = collector.query_logs(LogQuery(search="INODE", since_minutes=60))
    assert len(inode_hits) == 1
    assert inode_hits[0].unit == "kernel"


def test_log_query_rejects_flag_injection() -> None:
    with pytest.raises(ValidationError):
        LogQuery(unit="--system")

