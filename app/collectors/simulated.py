from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Literal

from app.collectors.base import ServiceFilter
from app.collectors.models import (
    LOG_LEVEL_TO_PRIORITY,
    DiskUsage,
    LogEntry,
    LogQuery,
    ProcessInfo,
    ResourceSnapshot,
    ServiceAction,
    ServiceActionResult,
    ServiceUnit,
    SystemInventory,
    canonical_service_unit,
    normalize_unit_base,
)

SimulationScenario = Literal["healthy", "degraded"]

SIMULATED_UNIT_NAMES: frozenset[str] = frozenset(
    {
        "ssh.service",
        "cron.service",
        "systemd-journald.service",
        "netwatch.service",
    }
)


class SimulatedCollector:
    """Deterministic collector for WSL2 development, unit tests, and Docker CI."""

    def __init__(
        self,
        scenario: SimulationScenario = "healthy",
        now_fn: Callable[[], datetime] | None = None,
        fail_actions: bool = False,
    ) -> None:
        self.scenario = scenario
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._fail_actions = fail_actions
        self._recovered_units: set[str] = set()

    def get_inventory(self) -> SystemInventory:
        now = self._now_fn()
        uptime_seconds = 5 * 86400 + 3 * 3600 + 420
        return SystemInventory(
            hostname="pi-noc-node01",
            os_name="Debian GNU/Linux",
            os_version="12 (bookworm)",
            kernel="6.6.51+rpt-rpi-v8",
            arch="aarch64",
            cpu_model="ARM Cortex-A72",
            cpu_cores_physical=4,
            cpu_cores_logical=4,
            ram_total_bytes=4 * 1024**3,
            swap_total_bytes=512 * 1024**2,
            boot_time=now - timedelta(seconds=uptime_seconds),
            uptime_seconds=uptime_seconds,
            primary_ip="192.168.1.40",
        )

    def get_resource_snapshot(self, top_n: int = 5) -> ResourceSnapshot:
        now = self._now_fn()
        degraded = self.scenario == "degraded"

        disks = [
            DiskUsage(
                mountpoint="/",
                device="/dev/mmcblk0p2",
                fstype="ext4",
                total_bytes=32 * 1024**3,
                used_bytes=int((29.5 if degraded else 11.2) * 1024**3),
                usage_percent=92.2 if degraded else 35.0,
                inodes_total=2_000_000,
                inodes_used=1_880_000 if degraded else 240_000,
                inode_percent=94.0 if degraded else 12.0,
                read_only=False,
            ),
            DiskUsage(
                mountpoint="/boot/firmware",
                device="/dev/mmcblk0p1",
                fstype="vfat",
                total_bytes=512 * 1024**2,
                used_bytes=128 * 1024**2,
                usage_percent=25.0,
                inodes_total=0,
                inodes_used=0,
                inode_percent=0.0,
                read_only=degraded,
            ),
        ]

        processes = [
            ProcessInfo(
                pid=1042,
                name="python3",
                username="linuxops",
                cpu_percent=78.4 if degraded else 4.2,
                mem_percent=18.5 if degraded else 3.1,
                status="running",
            ),
            ProcessInfo(
                pid=812,
                name="dockerd",
                username="root",
                cpu_percent=14.1 if degraded else 2.0,
                mem_percent=9.4,
                status="sleeping",
            ),
            ProcessInfo(
                pid=420,
                name="systemd-journald",
                username="root",
                cpu_percent=1.8,
                mem_percent=1.5,
                status="sleeping",
            ),
            ProcessInfo(
                pid=501,
                name="sshd",
                username="root",
                cpu_percent=0.4,
                mem_percent=0.8,
                status="sleeping",
            ),
            ProcessInfo(
                pid=611,
                name="cron",
                username="root",
                cpu_percent=0.1,
                mem_percent=0.3,
                status="sleeping",
            ),
            ProcessInfo(
                pid=999,
                name="rsyslogd",
                username="syslog",
                cpu_percent=0.1,
                mem_percent=0.2,
                status="sleeping",
            ),
        ]

        return ResourceSnapshot(
            recorded_at=now,
            cpu_percent=93.5 if degraded else 18.4,
            load_1m=4.65 if degraded else 0.42,
            load_5m=3.80 if degraded else 0.38,
            load_15m=2.95 if degraded else 0.35,
            ram_percent=89.2 if degraded else 41.0,
            ram_used_bytes=int((3.57 if degraded else 1.64) * 1024**3),
            swap_percent=62.0 if degraded else 4.5,
            disks=disks,
            top_processes=processes[: max(top_n, 0)],
            zombie_count=3 if degraded else 0,
        )

    def list_services(
        self,
        watched_services: Sequence[str] = (),
        state: ServiceFilter = "all",
    ) -> list[ServiceUnit]:
        now = self._now_fn()
        cron_failed = self.scenario == "degraded" and "cron.service" not in self._recovered_units
        watched_bases = {normalize_unit_base(name) for name in watched_services}

        raw_units = [
            ServiceUnit(
                name="ssh.service",
                load_state="loaded",
                active_state="active",
                sub_state="running",
                enabled_state="enabled",
                description="OpenBSD Secure Shell server",
                memory_bytes=12 * 1024**2,
                active_since=now - timedelta(days=5),
            ),
            ServiceUnit(
                name="cron.service",
                load_state="loaded",
                active_state="failed" if cron_failed else "active",
                sub_state="failed" if cron_failed else "running",
                enabled_state="enabled",
                description="Regular background program processing daemon",
                memory_bytes=None if cron_failed else 4 * 1024**2,
                active_since=None if cron_failed else now - timedelta(days=5),
            ),
            ServiceUnit(
                name="systemd-journald.service",
                load_state="loaded",
                active_state="active",
                sub_state="running",
                enabled_state="static",
                description="Journal Service",
                memory_bytes=28 * 1024**2,
                active_since=now - timedelta(days=5),
            ),
            ServiceUnit(
                name="netwatch.service",
                load_state="loaded",
                active_state="active",
                sub_state="running",
                enabled_state="enabled",
                description="NetWatch LAN discovery and monitoring daemon",
                memory_bytes=48 * 1024**2,
                active_since=now - timedelta(hours=14),
            ),
        ]

        enriched = [
            unit.model_copy(update={"watched": normalize_unit_base(unit.name) in watched_bases})
            for unit in raw_units
        ]

        if state == "failed":
            return [u for u in enriched if u.active_state == "failed"]
        if state == "watched":
            return [u for u in enriched if u.watched]
        return enriched

    def query_logs(self, query: LogQuery) -> list[LogEntry]:
        now = self._now_fn()
        cutoff = now - timedelta(minutes=query.since_minutes)

        entries = [
            LogEntry(
                timestamp=now - timedelta(minutes=2),
                unit="cron.service",
                pid=611,
                priority=LOG_LEVEL_TO_PRIORITY["err"],
                level="err",
                message="cron.service: Main process exited, code=exited, status=1/FAILURE",
            ),
            LogEntry(
                timestamp=now - timedelta(minutes=8),
                unit="kernel",
                pid=None,
                priority=LOG_LEVEL_TO_PRIORITY["crit"],
                level="crit",
                message="EXT4-fs error (device mmcblk0p2): no space left for inode allocation",
            ),
            LogEntry(
                timestamp=now - timedelta(minutes=15),
                unit="ssh.service",
                pid=501,
                priority=LOG_LEVEL_TO_PRIORITY["warning"],
                level="warning",
                message="Failed password for invalid user admin from 192.168.1.99 port 51234",
            ),
            LogEntry(
                timestamp=now - timedelta(minutes=30),
                unit="netwatch.service",
                pid=902,
                priority=LOG_LEVEL_TO_PRIORITY["info"],
                level="info",
                message="Completed LAN sweep: 14 active hosts discovered",
            ),
            LogEntry(
                timestamp=now - timedelta(minutes=180),
                unit="ssh.service",
                pid=501,
                priority=LOG_LEVEL_TO_PRIORITY["info"],
                level="info",
                message="Server listening on 0.0.0.0 port 22",
            ),
        ]

        filtered: list[LogEntry] = []
        max_priority = LOG_LEVEL_TO_PRIORITY[query.level] if query.level else None
        target_unit = normalize_unit_base(query.unit) if query.unit else None
        search_lower = query.search.lower() if query.search else None

        for entry in entries:
            if entry.timestamp < cutoff:
                continue
            if target_unit and normalize_unit_base(entry.unit) != target_unit:
                continue
            if max_priority is not None and entry.priority > max_priority:
                continue
            if search_lower and search_lower not in entry.message.lower():
                continue
            filtered.append(entry)

        return filtered[: query.limit]

    def execute_service_action(
        self,
        unit: str,
        action: ServiceAction,
    ) -> ServiceActionResult:
        now = self._now_fn()
        canonical = canonical_service_unit(unit)

        if self._fail_actions:
            return ServiceActionResult(
                unit=canonical,
                action=action,
                success=False,
                detail=f"Simulated systemctl failure for {action} {canonical}",
                executed_at=now,
            )

        if canonical not in SIMULATED_UNIT_NAMES:
            return ServiceActionResult(
                unit=canonical,
                action=action,
                success=False,
                detail=f"Unit {canonical} not found.",
                executed_at=now,
            )

        if action == "restart":
            self._recovered_units.add(canonical)

        return ServiceActionResult(
            unit=canonical,
            action=action,
            success=True,
            detail=f"Simulated {action} completed for {canonical}.",
            executed_at=now,
        )

