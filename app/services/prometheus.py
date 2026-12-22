from __future__ import annotations

from collections.abc import Callable, Sequence

from app import __version__
from app.collectors.models import ResourceSnapshot, ServiceUnit, SystemInventory
from app.config import AppConfig
from app.scheduler import SchedulerStatus, TelemetryScheduler
from app.services.alerts import AlertService
from app.services.inspector import ServiceInspector
from app.services.telemetry import TelemetryService

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def escape_prom_label(value: str) -> str:
    """Escape a Prometheus label value according to the text exposition format."""
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: dict[str, str]) -> str:
    parts = [f'{key}="{escape_prom_label(val)}"' for key, val in labels.items()]
    return "{" + ",".join(parts) + "}"


def render_prometheus_metrics(
    *,
    inventory: SystemInventory,
    snapshot: ResourceSnapshot,
    services: Sequence[ServiceUnit],
    open_alerts: int,
    scheduler_status: SchedulerStatus,
    collector_mode: str,
    version: str = __version__,
) -> str:
    """Render host, storage, service, alert, and scheduler telemetry in Prometheus format."""
    lines: list[str] = []

    info_labels = _format_labels(
        {
            "version": version,
            "hostname": inventory.hostname,
            "collector_mode": collector_mode,
        }
    )
    lines.extend(
        [
            "# HELP linuxops_info Static LinuxOps daemon and host metadata.",
            "# TYPE linuxops_info gauge",
            f"linuxops_info{info_labels} 1",
            "# HELP linuxops_uptime_seconds System uptime in seconds.",
            "# TYPE linuxops_uptime_seconds gauge",
            f"linuxops_uptime_seconds {inventory.uptime_seconds}",
            "# HELP linuxops_cpu_usage_percent Current CPU utilization percentage.",
            "# TYPE linuxops_cpu_usage_percent gauge",
            f"linuxops_cpu_usage_percent {snapshot.cpu_percent:.2f}",
            "# HELP linuxops_load_average System load average over 1m, 5m, and 15m.",
            "# TYPE linuxops_load_average gauge",
            f'linuxops_load_average{{period="1m"}} {snapshot.load_1m:.2f}',
            f'linuxops_load_average{{period="5m"}} {snapshot.load_5m:.2f}',
            f'linuxops_load_average{{period="15m"}} {snapshot.load_15m:.2f}',
            "# HELP linuxops_memory_usage_percent Memory utilization percentage.",
            "# TYPE linuxops_memory_usage_percent gauge",
            f"linuxops_memory_usage_percent {snapshot.ram_percent:.2f}",
            "# HELP linuxops_memory_used_bytes Used memory in bytes.",
            "# TYPE linuxops_memory_used_bytes gauge",
            f"linuxops_memory_used_bytes {snapshot.ram_used_bytes}",
            "# HELP linuxops_memory_total_bytes Total physical memory in bytes.",
            "# TYPE linuxops_memory_total_bytes gauge",
            f"linuxops_memory_total_bytes {inventory.ram_total_bytes}",
            "# HELP linuxops_swap_usage_percent Swap utilization percentage.",
            "# TYPE linuxops_swap_usage_percent gauge",
            f"linuxops_swap_usage_percent {snapshot.swap_percent:.2f}",
            "# HELP linuxops_zombie_processes Number of zombie processes currently detected.",
            "# TYPE linuxops_zombie_processes gauge",
            f"linuxops_zombie_processes {snapshot.zombie_count}",
        ]
    )

    if snapshot.disks:
        lines.extend(
            [
                "# HELP linuxops_disk_usage_percent Disk space usage percentage per mountpoint.",
                "# TYPE linuxops_disk_usage_percent gauge",
            ]
        )
        for disk in snapshot.disks:
            lbl = _format_labels({"mountpoint": disk.mountpoint, "fstype": disk.fstype})
            lines.append(f"linuxops_disk_usage_percent{lbl} {disk.usage_percent:.2f}")

        lines.extend(
            [
                "# HELP linuxops_disk_inode_percent Inode usage percentage per mountpoint.",
                "# TYPE linuxops_disk_inode_percent gauge",
            ]
        )
        for disk in snapshot.disks:
            lbl = _format_labels({"mountpoint": disk.mountpoint, "fstype": disk.fstype})
            lines.append(f"linuxops_disk_inode_percent{lbl} {disk.inode_percent:.2f}")

        lines.extend(
            [
                "# HELP linuxops_disk_readonly 1 if mountpoint is read-only, 0 otherwise.",
                "# TYPE linuxops_disk_readonly gauge",
            ]
        )
        for disk in snapshot.disks:
            lbl = _format_labels({"mountpoint": disk.mountpoint, "fstype": disk.fstype})
            lines.append(f"linuxops_disk_readonly{lbl} {1 if disk.read_only else 0}")

    if services:
        lines.extend(
            [
                "# HELP linuxops_service_active 1 if systemd unit is active, 0 otherwise.",
                "# TYPE linuxops_service_active gauge",
            ]
        )
        for svc in services:
            lbl = _format_labels(
                {"unit": svc.name, "watched": "true" if svc.watched else "false"}
            )
            val = 1 if svc.active_state == "active" else 0
            lines.append(f"linuxops_service_active{lbl} {val}")

        lines.extend(
            [
                "# HELP linuxops_service_failed 1 if systemd unit is failed, 0 otherwise.",
                "# TYPE linuxops_service_failed gauge",
            ]
        )
        for svc in services:
            lbl = _format_labels(
                {"unit": svc.name, "watched": "true" if svc.watched else "false"}
            )
            val = 1 if svc.active_state == "failed" else 0
            lines.append(f"linuxops_service_failed{lbl} {val}")

    sched_ok = 1 if scheduler_status.last_error is None else 0
    lines.extend(
        [
            "# HELP linuxops_alerts_open Number of currently OPEN threshold alerts.",
            "# TYPE linuxops_alerts_open gauge",
            f"linuxops_alerts_open {open_alerts}",
            "# HELP linuxops_scheduler_polls_total Total telemetry poll cycles executed.",
            "# TYPE linuxops_scheduler_polls_total counter",
            f"linuxops_scheduler_polls_total {scheduler_status.poll_count}",
            "# HELP linuxops_scheduler_healthy 1 if last scheduler poll had no error, else 0.",
            "# TYPE linuxops_scheduler_healthy gauge",
            f"linuxops_scheduler_healthy {sched_ok}",
            "# HELP linuxops_webhooks_sent_total Total outbound alert webhooks delivered.",
            "# TYPE linuxops_webhooks_sent_total counter",
            f"linuxops_webhooks_sent_total {scheduler_status.webhooks_sent}",
        ]
    )

    return "\n".join(lines) + "\n"


class PrometheusService:
    """Collects current host and daemon state for Prometheus scraping."""

    def __init__(
        self,
        *,
        telemetry: TelemetryService,
        inspector: ServiceInspector,
        alerts: AlertService,
        scheduler: TelemetryScheduler,
        get_config: Callable[[], AppConfig],
    ) -> None:
        self._telemetry = telemetry
        self._inspector = inspector
        self._alerts = alerts
        self._scheduler = scheduler
        self._get_config = get_config

    def render_metrics(self) -> str:
        cfg = self._get_config()
        inventory = self._telemetry.get_inventory()
        snapshot = self._telemetry.get_current_snapshot(top_n=1)
        services_resp = self._inspector.list_services(state="all")
        alerts_resp = self._alerts.list_alerts(status="open", limit=500)
        return render_prometheus_metrics(
            inventory=inventory,
            snapshot=snapshot,
            services=services_resp.units,
            open_alerts=alerts_resp.open_count,
            scheduler_status=self._scheduler.status(),
            collector_mode=cfg.collector_mode,
        )

