from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict

from app import __version__
from app.config import AppConfig
from app.scheduler import TelemetryScheduler
from app.services.alerts import AlertService
from app.services.inspector import ServiceInspector
from app.services.telemetry import TelemetryService

HostHealthState = Literal["ok", "degraded", "critical"]


class HostSummary(BaseModel):
    """Compact host-layer health payload designed for Pi-NOC / NetWatch consumption."""

    model_config = ConfigDict(frozen=True)

    service: str = "linuxops"
    version: str
    hostname: str
    primary_ip: str
    collector_mode: str
    status: HostHealthState
    uptime_seconds: int
    cpu_percent: float
    load_1m: float
    ram_percent: float
    max_disk_percent: float
    max_inode_percent: float
    readonly_mounts: list[str]
    failed_watched_services: list[str]
    open_alerts: int
    critical_alerts: int
    recorded_at: datetime


class NetWatchPeerStatus(BaseModel):
    """Health link status for an optional peer NetWatch instance."""

    model_config = ConfigDict(frozen=True)

    configured: bool
    reachable: bool
    status_code: int | None = None
    peer_status: str | None = None
    peer_payload: dict[str, Any] | None = None
    detail: str
    checked_at: datetime


class PiNocInteropService:
    """Exposes host-health summaries and optional NetWatch peer connectivity checks."""

    def __init__(
        self,
        *,
        telemetry: TelemetryService,
        inspector: ServiceInspector,
        alerts: AlertService,
        scheduler: TelemetryScheduler,
        get_config: Callable[[], AppConfig],
        transport: httpx.BaseTransport | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._telemetry = telemetry
        self._inspector = inspector
        self._alerts = alerts
        self._scheduler = scheduler
        self._get_config = get_config
        self._transport = transport
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    def get_host_summary(self) -> HostSummary:
        cfg = self._get_config()
        inv = self._telemetry.get_inventory()
        snap = self._telemetry.get_current_snapshot(top_n=1)
        svcs = self._inspector.list_services(state="watched")
        open_alerts_resp = self._alerts.list_alerts(status="open", limit=500)
        sched = self._scheduler.status()

        max_disk = max((d.usage_percent for d in snap.disks), default=0.0)
        max_inode = max(
            (d.inode_percent for d in snap.disks if d.inodes_total > 0),
            default=0.0,
        )
        readonly_mounts = [d.mountpoint for d in snap.disks if d.read_only]
        failed_watched = [u.name for u in svcs.units if u.active_state == "failed"]
        critical_alerts = sum(
            1 for alert in open_alerts_resp.alerts if alert.severity == "critical"
        )

        if readonly_mounts or failed_watched or critical_alerts > 0:
            status: HostHealthState = "critical"
        elif open_alerts_resp.open_count > 0 or sched.last_error is not None:
            status = "degraded"
        else:
            status = "ok"

        return HostSummary(
            version=__version__,
            hostname=inv.hostname,
            primary_ip=inv.primary_ip,
            collector_mode=cfg.collector_mode,
            status=status,
            uptime_seconds=inv.uptime_seconds,
            cpu_percent=snap.cpu_percent,
            load_1m=snap.load_1m,
            ram_percent=snap.ram_percent,
            max_disk_percent=round(max_disk, 2),
            max_inode_percent=round(max_inode, 2),
            readonly_mounts=readonly_mounts,
            failed_watched_services=failed_watched,
            open_alerts=open_alerts_resp.open_count,
            critical_alerts=critical_alerts,
            recorded_at=snap.recorded_at,
        )

    def check_netwatch_peer(self) -> NetWatchPeerStatus:
        now = self._now_fn()
        cfg = self._get_config()
        if not cfg.netwatch_url:
            return NetWatchPeerStatus(
                configured=False,
                reachable=False,
                detail="NetWatch integration is disabled: LINUXOPS_NETWATCH_URL is not set.",
                checked_at=now,
            )

        base_url = cfg.netwatch_url.rstrip("/")
        candidate_paths = ("/api/health", "/health")
        last_status: int | None = None

        try:
            with httpx.Client(
                timeout=cfg.netwatch_timeout_sec,
                transport=self._transport,
            ) as client:
                for path in candidate_paths:
                    resp = client.get(f"{base_url}{path}")
                    last_status = resp.status_code
                    if resp.status_code == 404:
                        continue
                    if 200 <= resp.status_code < 300:
                        payload: dict[str, Any] | None = None
                        peer_status: str | None = "ok"
                        try:
                            parsed = resp.json()
                            if isinstance(parsed, dict):
                                payload = parsed
                                raw_status = parsed.get("status")
                                if raw_status is not None:
                                    peer_status = str(raw_status)
                        except ValueError:
                            payload = None
                        return NetWatchPeerStatus(
                            configured=True,
                            reachable=True,
                            status_code=resp.status_code,
                            peer_status=peer_status,
                            peer_payload=payload,
                            detail=f"NetWatch peer healthy via {path} ({resp.status_code}).",
                            checked_at=now,
                        )
                    return NetWatchPeerStatus(
                        configured=True,
                        reachable=False,
                        status_code=resp.status_code,
                        detail=f"NetWatch peer returned HTTP {resp.status_code} on {path}.",
                        checked_at=now,
                    )
        except httpx.TimeoutException:
            return NetWatchPeerStatus(
                configured=True,
                reachable=False,
                detail=f"NetWatch peer timed out after {cfg.netwatch_timeout_sec:.1f}s.",
                checked_at=now,
            )
        except httpx.HTTPError as exc:
            return NetWatchPeerStatus(
                configured=True,
                reachable=False,
                detail=f"NetWatch peer unreachable ({type(exc).__name__}).",
                checked_at=now,
            )

        return NetWatchPeerStatus(
            configured=True,
            reachable=False,
            status_code=last_status,
            detail="NetWatch health endpoint not found at /api/health or /health.",
            checked_at=now,
        )

