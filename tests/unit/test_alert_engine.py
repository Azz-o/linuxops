from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.alerts.engine import AlertEngine
from app.collectors.simulated import SimulatedCollector
from app.database.repository import LinuxOpsRepository


def test_alert_engine_enforces_sustained_polls_and_resolves(tmp_path: Path) -> None:
    repo = LinuxOpsRepository(tmp_path / "linuxops.db")
    repo.initialize()
    engine = AlertEngine(repo)

    t0 = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)
    degraded = SimulatedCollector(scenario="degraded", now_fn=lambda: t0)
    watched = ("ssh", "cron")

    # Poll 1: immediate rules (sustained=1) fire, 3-poll rules do not yet
    res1 = engine.evaluate(
        degraded.get_resource_snapshot(),
        degraded.list_services(watched_services=watched),
    )
    opened_keys_1 = {a.rule_key for a in res1.opened}
    assert opened_keys_1 == {"disk_readonly", "service_failed"}

    # Poll 2: still under sustained_polls=3 for CPU/RAM/disk/inode/zombies
    t1 = t0 + timedelta(seconds=15)
    degraded_2 = SimulatedCollector(scenario="degraded", now_fn=lambda: t1)
    res2 = engine.evaluate(
        degraded_2.get_resource_snapshot(),
        degraded_2.list_services(watched_services=watched),
    )
    assert res2.opened == []
    assert res2.resolved == []

    # Poll 3: sustained threshold met for CPU, RAM, disk, inode, and zombies
    t2 = t0 + timedelta(seconds=30)
    degraded_3 = SimulatedCollector(scenario="degraded", now_fn=lambda: t2)
    res3 = engine.evaluate(
        degraded_3.get_resource_snapshot(),
        degraded_3.list_services(watched_services=watched),
    )
    assert {a.rule_key for a in res3.opened} == {
        "cpu_high",
        "ram_high",
        "disk_high",
        "inode_high",
        "zombies_present",
    }
    assert res3.active_count == 7

    # Simulate daemon restart: new AlertEngine must NOT duplicate open alerts
    restarted_engine = AlertEngine(repo)
    t3 = t0 + timedelta(seconds=45)
    degraded_4 = SimulatedCollector(scenario="degraded", now_fn=lambda: t3)
    res4 = restarted_engine.evaluate(
        degraded_4.get_resource_snapshot(),
        degraded_4.list_services(watched_services=watched),
    )
    assert res4.opened == []
    assert res4.active_count == 7
    assert len(repo.list_alerts(status="open")) == 7

    # Healthy poll resolves all open incidents
    t4 = t0 + timedelta(seconds=60)
    healthy = SimulatedCollector(scenario="healthy", now_fn=lambda: t4)
    res5 = restarted_engine.evaluate(
        healthy.get_resource_snapshot(),
        healthy.list_services(watched_services=watched),
    )
    assert len(res5.resolved) == 7
    assert res5.active_count == 0
    assert repo.list_alerts(status="open") == []
    assert len(repo.list_alerts(status="resolved")) == 7

