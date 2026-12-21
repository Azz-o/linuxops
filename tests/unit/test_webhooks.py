from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from app.alerts.engine import AlertEngine
from app.alerts.models import AlertEvent
from app.alerts.webhooks import (
    DISCORD_COLOR_CRITICAL,
    DISCORD_COLOR_RESOLVED,
    WebhookNotifier,
    format_alert_payload,
)
from app.collectors.simulated import SimulatedCollector
from app.config import AppConfig
from app.database.repository import LinuxOpsRepository
from app.scheduler import TelemetryScheduler

FIXED_NOW = datetime(2026, 12, 21, 15, 0, 0, tzinfo=UTC)


def _sample_event(*, status: str = "OPEN", severity: str = "critical") -> AlertEvent:
    return AlertEvent(
        id=7,
        rule_key="service_failed",
        metric="service_failed",
        target="cron.service",
        severity=severity,  # type: ignore[arg-type]
        status=status,  # type: ignore[arg-type]
        threshold=1.0,
        observed_value=1.0,
        consecutive_hits=1,
        opened_at=FIXED_NOW,
        resolved_at=FIXED_NOW if status == "RESOLVED" else None,
        message="Watched service cron.service is in failed state",
    )


def test_format_payloads_for_generic_discord_and_telegram() -> None:
    open_event = _sample_event(status="OPEN", severity="critical")
    resolved_event = _sample_event(status="RESOLVED", severity="critical")

    generic = format_alert_payload("generic", open_event, "pi-noc-node01")
    assert generic["event"] == "alert.opened"
    assert generic["hostname"] == "pi-noc-node01"
    assert generic["alert"]["target"] == "cron.service"

    discord_open = format_alert_payload("discord", open_event, "pi-noc-node01")
    assert discord_open["embeds"][0]["color"] == DISCORD_COLOR_CRITICAL
    assert "[OPEN]" in discord_open["embeds"][0]["title"]

    discord_res = format_alert_payload("discord", resolved_event, "pi-noc-node01")
    assert discord_res["embeds"][0]["color"] == DISCORD_COLOR_RESOLVED

    tg = format_alert_payload("telegram", open_event, "pi-noc-node01", telegram_chat_id="-10042")
    assert tg["chat_id"] == "-10042"
    assert "cron.service" in tg["text"]

    with pytest.raises(ValueError, match="LINUXOPS_TELEGRAM_CHAT_ID"):
        format_alert_payload("telegram", open_event, "pi-noc-node01")


def test_webhook_notifier_sends_and_redacts_url_on_failure() -> None:
    captured: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(204)

    cfg = AppConfig.from_env(
        environ={
            "LINUXOPS_WEBHOOK_URL": "https://hooks.example.test/secret-token-xyz",
            "LINUXOPS_WEBHOOK_FORMAT": "discord",
        }
    )
    notifier = WebhookNotifier(
        lambda: cfg,
        transport=httpx.MockTransport(handler),
        now_fn=lambda: FIXED_NOW,
    )

    test_res = notifier.send_test("pi-noc-node01")
    assert test_res.sent is True
    assert test_res.status_code == 204
    assert len(captured) == 1

    # Simulate HTTP 500 error and verify secret URL is never leaked in detail
    def fail_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="internal server error")

    failing_notifier = WebhookNotifier(
        lambda: cfg,
        transport=httpx.MockTransport(fail_handler),
        now_fn=lambda: FIXED_NOW,
    )
    fail_res = failing_notifier.send_test("pi-noc-node01")
    assert fail_res.sent is False
    assert fail_res.status_code == 500
    assert "secret-token-xyz" not in fail_res.detail


def test_scheduler_dispatches_webhooks_only_on_transitions(tmp_path: Path) -> None:
    delivered: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        delivered.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200)

    repo = LinuxOpsRepository(tmp_path / "linuxops.db")
    repo.initialize()
    cfg = AppConfig.from_env(
        environ={
            "LINUXOPS_COLLECTOR_MODE": "simulated",
            "LINUXOPS_WATCHED_SERVICES": "ssh,cron",
            "LINUXOPS_WEBHOOK_URL": "https://hooks.example.test/alerts",
            "LINUXOPS_WEBHOOK_FORMAT": "generic",
        }
    )
    collector = SimulatedCollector(scenario="degraded", now_fn=lambda: FIXED_NOW)
    notifier = WebhookNotifier(
        lambda: cfg,
        transport=httpx.MockTransport(handler),
        now_fn=lambda: FIXED_NOW,
    )
    scheduler = TelemetryScheduler(
        collector=collector,
        repository=repo,
        alert_engine=AlertEngine(repo),
        get_config=lambda: cfg,
        notifier=notifier,
        now_fn=lambda: FIXED_NOW,
    )

    # Poll 1: immediate rules (disk_readonly + service_failed) open -> 2 webhooks sent
    scheduler.run_once()
    assert len(delivered) == 2
    assert {item["event"] for item in delivered} == {"alert.opened"}
    assert scheduler.status().webhooks_sent == 2
    assert scheduler.status().last_webhook_error is None

    # Poll 2: still degraded, 3-poll rules not due yet -> ZERO repeat webhooks for already-open
    scheduler.run_once()
    assert len(delivered) == 2

    # Switch to healthy: the 2 open alerts resolve -> 2 RESOLVED webhooks sent
    collector.scenario = "healthy"
    scheduler.run_once()
    assert len(delivered) == 4
    resolved_events = [item for item in delivered if item["event"] == "alert.resolved"]
    assert len(resolved_events) == 2
    assert scheduler.status().webhooks_sent == 4


def test_webhook_failure_does_not_break_scheduler_poll(tmp_path: Path) -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    repo = LinuxOpsRepository(tmp_path / "linuxops.db")
    repo.initialize()
    cfg = AppConfig.from_env(
        environ={
            "LINUXOPS_WATCHED_SERVICES": "cron",
            "LINUXOPS_WEBHOOK_URL": "https://hooks.example.test/super-secret",
        }
    )
    collector = SimulatedCollector(scenario="degraded", now_fn=lambda: FIXED_NOW)
    notifier = WebhookNotifier(
        lambda: cfg,
        transport=httpx.MockTransport(timeout_handler),
        now_fn=lambda: FIXED_NOW,
    )
    scheduler = TelemetryScheduler(
        collector=collector,
        repository=repo,
        alert_engine=AlertEngine(repo),
        get_config=lambda: cfg,
        notifier=notifier,
        now_fn=lambda: FIXED_NOW,
    )

    snap = scheduler.run_once()
    assert snap is not None
    st = scheduler.status()
    assert st.last_error is None
    assert st.last_success_at == FIXED_NOW
    assert st.webhooks_sent == 0
    assert st.last_webhook_error is not None
    assert "super-secret" not in st.last_webhook_error

