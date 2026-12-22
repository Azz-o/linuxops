from __future__ import annotations

from datetime import UTC, datetime

from app.collectors.simulated import SimulatedCollector
from app.scheduler import SchedulerStatus
from app.services.prometheus import escape_prom_label, render_prometheus_metrics

FIXED_NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)


def test_escape_prom_label_handles_quotes_backslashes_and_newlines() -> None:
    assert escape_prom_label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'


def test_render_prometheus_metrics_outputs_expected_series() -> None:
    collector = SimulatedCollector(scenario="degraded", now_fn=lambda: FIXED_NOW)
    inv = collector.get_inventory()
    snap = collector.get_resource_snapshot()
    svcs = collector.list_services(watched_services=["ssh", "cron"])
    sched = SchedulerStatus(
        running=True,
        poll_count=12,
        last_poll_at=FIXED_NOW,
        last_success_at=FIXED_NOW,
        webhooks_sent=3,
    )

    text = render_prometheus_metrics(
        inventory=inv,
        snapshot=snap,
        services=svcs,
        open_alerts=2,
        scheduler_status=sched,
        collector_mode="simulated",
        version="1.2.0",
    )

    expected_info = (
        'linuxops_info{version="1.2.0",hostname="pi-noc-node01",collector_mode="simulated"} 1'
    )
    assert text.endswith("\n")
    assert expected_info in text
    assert "linuxops_cpu_usage_percent 93.50" in text
    assert 'linuxops_load_average{period="1m"} 4.65' in text
    assert 'linuxops_disk_usage_percent{mountpoint="/",fstype="ext4"} 92.20' in text
    assert 'linuxops_disk_inode_percent{mountpoint="/",fstype="ext4"} 94.00' in text
    assert 'linuxops_disk_readonly{mountpoint="/boot/firmware",fstype="vfat"} 1' in text
    assert 'linuxops_service_failed{unit="cron.service",watched="true"} 1' in text
    assert 'linuxops_service_active{unit="ssh.service",watched="true"} 1' in text
    assert "linuxops_alerts_open 2" in text
    assert "linuxops_scheduler_polls_total 12" in text
    assert "linuxops_scheduler_healthy 1" in text
    assert "linuxops_webhooks_sent_total 3" in text

