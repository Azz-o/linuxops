from __future__ import annotations

import io
import json
import re
import tarfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app import __version__
from app.config import AppConfig
from app.scheduler import TelemetryScheduler
from app.services.alerts import AlertService
from app.services.control import ControlService
from app.services.inspector import ServiceInspector
from app.services.logs import LogAnalyzerService
from app.services.telemetry import HistoryWindow, TelemetryService

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SAFE_FILENAME_CHARS = re.compile(r"[^a-zA-Z0-9._-]+")


def sanitize_text(text: str, *, hostname: str | None = None) -> str:
    """Mask IPv4 addresses and optional hostnames for safe external sharing."""
    cleaned = IPV4_PATTERN.sub("<REDACTED_IP>", text)
    if hostname:
        cleaned = cleaned.replace(hostname, "<REDACTED_HOST>")
    return cleaned


class BundleManifest(BaseModel):
    model_config = ConfigDict(frozen=True)

    bundle_version: str = "1"
    linuxops_version: str
    generated_at: datetime
    collector_mode: str
    sanitized: bool
    history_window: HistoryWindow
    log_since: str
    files: list[str]


@dataclass(frozen=True)
class DiagnosticsBundle:
    filename: str
    content: bytes
    manifest: BundleManifest


class DiagnosticsService:
    """Packages a secret-free .tar.gz diagnostic bundle for host troubleshooting."""

    def __init__(
        self,
        *,
        telemetry: TelemetryService,
        inspector: ServiceInspector,
        logs: LogAnalyzerService,
        alerts: AlertService,
        control: ControlService,
        scheduler: TelemetryScheduler,
        get_config: Callable[[], AppConfig],
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._telemetry = telemetry
        self._inspector = inspector
        self._logs = logs
        self._alerts = alerts
        self._control = control
        self._scheduler = scheduler
        self._get_config = get_config
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    def build_bundle(
        self,
        *,
        sanitize: bool = False,
        history_window: HistoryWindow = "24h",
        log_since: str = "6h",
        log_limit: int = 200,
    ) -> DiagnosticsBundle:
        now = self._now_fn().astimezone(UTC)
        cfg = self._get_config()

        inventory = self._telemetry.get_inventory().model_dump(mode="json")
        raw_hostname = str(inventory.get("hostname") or "host")

        snapshot = self._telemetry.get_current_snapshot(top_n=15).model_dump(mode="json")
        history = self._telemetry.get_history(window=history_window).model_dump(mode="json")
        services = self._inspector.list_services(state="all").model_dump(mode="json")
        logs_data = self._logs.query_logs(
            level="warning",
            since=log_since,
            limit=min(max(log_limit, 1), 500),
        ).model_dump(mode="json")
        alerts_data = self._alerts.list_alerts(status="all", limit=200).model_dump(mode="json")
        audit_data = self._control.list_audit_events(limit=200).model_dump(mode="json")
        settings_data = self._alerts.get_settings().model_dump(mode="json")
        health_data: dict[str, Any] = {
            "version": __version__,
            "collector_mode": cfg.collector_mode,
            "scheduler": self._scheduler.status().model_dump(mode="json"),
        }

        if sanitize:
            inventory["hostname"] = "<REDACTED_HOST>"
            inventory["primary_ip"] = "<REDACTED_IP>"
            for entry in logs_data.get("entries", []):
                entry["message"] = sanitize_text(
                    str(entry.get("message", "")), hostname=raw_hostname
                )
            for alert in alerts_data.get("alerts", []):
                alert["message"] = sanitize_text(
                    str(alert.get("message", "")), hostname=raw_hostname
                )
            for ev in audit_data.get("events", []):
                client_ip = str(ev.get("client_ip", ""))
                if client_ip not in {"local", "unknown", ""}:
                    ev["client_ip"] = "<REDACTED_IP>"
                ev["detail"] = sanitize_text(str(ev.get("detail", "")), hostname=raw_hostname)

        payload_map: dict[str, Any] = {
            "health.json": health_data,
            "inventory.json": inventory,
            "metrics_current.json": snapshot,
            "metrics_history.json": history,
            "services.json": services,
            "logs_recent.json": logs_data,
            "alerts.json": alerts_data,
            "audit.json": audit_data,
            "settings_redacted.json": settings_data,
        }

        manifest = BundleManifest(
            linuxops_version=__version__,
            generated_at=now,
            collector_mode=cfg.collector_mode,
            sanitized=sanitize,
            history_window=history_window,
            log_since=log_since,
            files=["manifest.json", *payload_map.keys()],
        )

        safe_host = (
            "redacted"
            if sanitize
            else (SAFE_FILENAME_CHARS.sub("-", raw_hostname).strip("-") or "host")
        )
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        root_dir = f"linuxops-diag-{safe_host}-{stamp}"
        filename = f"{root_dir}.tar.gz"

        all_files: dict[str, Any] = {
            "manifest.json": manifest.model_dump(mode="json"),
            **payload_map,
        }

        buf = io.BytesIO()
        mtime = int(now.timestamp())
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for rel_name, content_obj in all_files.items():
                encoded = (json.dumps(content_obj, indent=2, default=str) + "\n").encode("utf-8")
                info = tarfile.TarInfo(name=f"{root_dir}/{rel_name}")
                info.size = len(encoded)
                info.mtime = mtime
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(encoded))

        return DiagnosticsBundle(
            filename=filename,
            content=buf.getvalue(),
            manifest=manifest,
        )

