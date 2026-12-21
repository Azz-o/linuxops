from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict

from app.alerts.models import AlertEvent
from app.config import AppConfig, WebhookFormat

logger = logging.getLogger(__name__)

DISCORD_COLOR_CRITICAL = 0xE5484D
DISCORD_COLOR_WARNING = 0xF5A524
DISCORD_COLOR_RESOLVED = 0x22C55E
DISCORD_COLOR_INFO = 0x2D7FF9


class WebhookDeliveryResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    sent: bool
    status_code: int | None = None
    detail: str
    attempted_at: datetime


def format_alert_payload(
    fmt: WebhookFormat,
    event: AlertEvent,
    hostname: str,
    *,
    telegram_chat_id: str | None = None,
) -> dict[str, Any]:
    """Build a provider-specific JSON payload for an alert transition event."""
    transition = "alert.opened" if event.status == "OPEN" else "alert.resolved"
    event_time = (
        event.resolved_at
        if event.status == "RESOLVED" and event.resolved_at is not None
        else event.opened_at
    )
    iso_time = event_time.astimezone(UTC).isoformat()

    if fmt == "generic":
        return {
            "source": "linuxops",
            "event": transition,
            "hostname": hostname,
            "timestamp": iso_time,
            "alert": {
                "id": event.id,
                "rule_key": event.rule_key,
                "metric": event.metric,
                "target": event.target,
                "severity": event.severity,
                "status": event.status,
                "threshold": event.threshold,
                "observed_value": event.observed_value,
                "consecutive_hits": event.consecutive_hits,
                "message": event.message,
            },
        }

    if fmt == "discord":
        if event.status == "RESOLVED":
            color = DISCORD_COLOR_RESOLVED
        elif event.severity == "critical":
            color = DISCORD_COLOR_CRITICAL
        else:
            color = DISCORD_COLOR_WARNING

        return {
            "username": "LinuxOps",
            "embeds": [
                {
                    "title": f"[{event.status}] {event.rule_key} on {hostname}",
                    "description": event.message,
                    "color": color,
                    "timestamp": iso_time,
                    "fields": [
                        {"name": "Target", "value": event.target, "inline": True},
                        {"name": "Severity", "value": event.severity.upper(), "inline": True},
                        {
                            "name": "Observed / Threshold",
                            "value": f"{event.observed_value:.1f} / {event.threshold:.1f}",
                            "inline": True,
                        },
                    ],
                }
            ],
        }

    if fmt == "telegram":
        if not telegram_chat_id:
            msg = "LINUXOPS_TELEGRAM_CHAT_ID is required when LINUXOPS_WEBHOOK_FORMAT=telegram."
            raise ValueError(msg)
        text = (
            f"[{event.status}] LinuxOps ({hostname})\n"
            f"Rule: {event.rule_key} ({event.severity.upper()})\n"
            f"Target: {event.target}\n"
            f"Observed: {event.observed_value:.1f} (threshold {event.threshold:.1f})\n"
            f"Detail: {event.message}"
        )
        return {
            "chat_id": telegram_chat_id,
            "text": text,
            "disable_web_page_preview": True,
        }

    msg = f"Unsupported webhook format: {fmt!r}"
    raise ValueError(msg)


def format_test_payload(
    fmt: WebhookFormat,
    hostname: str,
    timestamp: datetime,
    *,
    telegram_chat_id: str | None = None,
) -> dict[str, Any]:
    """Build a synthetic test notification payload."""
    iso_time = timestamp.astimezone(UTC).isoformat()

    if fmt == "generic":
        return {
            "source": "linuxops",
            "event": "webhook.test",
            "hostname": hostname,
            "timestamp": iso_time,
            "message": f"LinuxOps test notification from {hostname}.",
        }

    if fmt == "discord":
        return {
            "username": "LinuxOps",
            "embeds": [
                {
                    "title": f"[TEST] LinuxOps webhook check on {hostname}",
                    "description": "Outbound alert webhook delivery is configured and reachable.",
                    "color": DISCORD_COLOR_INFO,
                    "timestamp": iso_time,
                }
            ],
        }

    if fmt == "telegram":
        if not telegram_chat_id:
            msg = "LINUXOPS_TELEGRAM_CHAT_ID is required when LINUXOPS_WEBHOOK_FORMAT=telegram."
            raise ValueError(msg)
        return {
            "chat_id": telegram_chat_id,
            "text": f"[TEST] LinuxOps ({hostname}): outbound alert webhook is reachable.",
            "disable_web_page_preview": True,
        }

    msg = f"Unsupported webhook format: {fmt!r}"
    raise ValueError(msg)


class WebhookNotifier:
    """Dispatches alert transition webhooks with bounded timeouts and secret-safe errors."""

    def __init__(
        self,
        get_config: Callable[[], AppConfig],
        *,
        transport: httpx.BaseTransport | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._get_config = get_config
        self._transport = transport
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    def is_configured(self) -> bool:
        return bool(self._get_config().webhook_url)

    def _post(self, payload: dict[str, Any]) -> WebhookDeliveryResult:
        now = self._now_fn()
        cfg = self._get_config()
        if not cfg.webhook_url:
            return WebhookDeliveryResult(
                sent=False,
                status_code=None,
                detail="Webhook delivery is disabled: LINUXOPS_WEBHOOK_URL is not set.",
                attempted_at=now,
            )

        try:
            with httpx.Client(
                timeout=cfg.webhook_timeout_sec,
                transport=self._transport,
            ) as client:
                resp = client.post(cfg.webhook_url, json=payload)
        except httpx.TimeoutException:
            detail = f"Webhook timed out after {cfg.webhook_timeout_sec:.1f}s."
            logger.warning(detail)
            return WebhookDeliveryResult(
                sent=False,
                status_code=None,
                detail=detail,
                attempted_at=now,
            )
        except httpx.HTTPError as exc:
            detail = f"Webhook request failed ({type(exc).__name__})."
            logger.warning(detail)
            return WebhookDeliveryResult(
                sent=False,
                status_code=None,
                detail=detail,
                attempted_at=now,
            )

        if 200 <= resp.status_code < 300:
            return WebhookDeliveryResult(
                sent=True,
                status_code=resp.status_code,
                detail=f"Delivered ({resp.status_code}).",
                attempted_at=now,
            )

        detail = f"Webhook endpoint returned HTTP {resp.status_code}."
        logger.warning(detail)
        return WebhookDeliveryResult(
            sent=False,
            status_code=resp.status_code,
            detail=detail,
            attempted_at=now,
        )

    def notify_events(
        self,
        events: Sequence[AlertEvent],
        hostname: str,
    ) -> list[WebhookDeliveryResult]:
        if not events:
            return []

        cfg = self._get_config()
        if not cfg.webhook_url:
            return []

        results: list[WebhookDeliveryResult] = []
        for event in events:
            try:
                payload = format_alert_payload(
                    cfg.webhook_format,
                    event,
                    hostname,
                    telegram_chat_id=cfg.telegram_chat_id,
                )
            except ValueError as exc:
                results.append(
                    WebhookDeliveryResult(
                        sent=False,
                        status_code=None,
                        detail=str(exc),
                        attempted_at=self._now_fn(),
                    )
                )
                continue
            results.append(self._post(payload))
        return results

    def send_test(self, hostname: str) -> WebhookDeliveryResult:
        now = self._now_fn()
        cfg = self._get_config()
        if not cfg.webhook_url:
            return WebhookDeliveryResult(
                sent=False,
                status_code=None,
                detail="Webhook delivery is disabled: LINUXOPS_WEBHOOK_URL is not set.",
                attempted_at=now,
            )

        try:
            payload = format_test_payload(
                cfg.webhook_format,
                hostname,
                now,
                telegram_chat_id=cfg.telegram_chat_id,
            )
        except ValueError as exc:
            return WebhookDeliveryResult(
                sent=False,
                status_code=None,
                detail=str(exc),
                attempted_at=now,
            )

        return self._post(payload)

