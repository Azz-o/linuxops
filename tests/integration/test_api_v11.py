from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.alerts.webhooks import WebhookNotifier
from app.collectors.simulated import SimulatedCollector
from app.config import AppConfig
from app.main import create_app


def _make_client(
    tmp_path: Path,
    *,
    extra_env: dict[str, str] | None = None,
    collector: SimulatedCollector | None = None,
    transport: httpx.BaseTransport | None = None,
) -> TestClient:
    env = {
        "LINUXOPS_COLLECTOR_MODE": "simulated",
        "LINUXOPS_DB_PATH": str(tmp_path / "linuxops.db"),
    }
    if extra_env:
        env.update(extra_env)

    notifier: WebhookNotifier | None = None
    if transport is not None:
        cfg = AppConfig.from_env(environ=env)
        notifier = WebhookNotifier(lambda: cfg, transport=transport)

    app = create_app(
        environ=env,
        collector=collector or SimulatedCollector(scenario="degraded"),
        notifier=notifier,
        start_scheduler=False,
    )
    return TestClient(app)


def test_control_endpoint_fails_closed_when_unconfigured_and_audits(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        resp = client.post("/api/v1/services/cron/restart")
        assert resp.status_code == 503

        audit = client.get("/api/v1/audit?outcome=denied")
        assert audit.status_code == 200
        body = audit.json()
        assert body["count"] == 1
        assert body["events"][0]["unit"] == "cron"
        assert body["events"][0]["outcome"] == "denied"


def test_control_auth_allowlist_recovery_and_audit_flow(tmp_path: Path) -> None:
    env = {
        "LINUXOPS_API_TOKEN": "top-secret-token",
        "LINUXOPS_CONTROL_ALLOWLIST": "cron,netwatch",
    }
    with _make_client(tmp_path, extra_env=env) as client:
        # Missing or wrong token -> 401
        no_tok = client.post("/api/v1/services/cron/restart")
        assert no_tok.status_code == 401

        bad_tok = client.post(
            "/api/v1/services/cron/restart",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert bad_tok.status_code == 401

        # Non-allowlisted unit -> 403
        forbidden = client.post(
            "/api/v1/services/ssh/restart",
            headers={"Authorization": "Bearer top-secret-token"},
        )
        assert forbidden.status_code == 403

        # Non-service unit -> 422
        bad_unit = client.post(
            "/api/v1/services/reboot.target/restart",
            headers={"X-API-Key": "top-secret-token"},
        )
        assert bad_unit.status_code == 422

        # Allowlisted restart via Bearer token -> 200 and cron recovers
        ok = client.post(
            "/api/v1/services/cron/restart",
            headers={"Authorization": "Bearer top-secret-token"},
        )
        assert ok.status_code == 200
        assert ok.json()["unit"] == "cron.service"
        assert ok.json()["success"] is True

        failed_svcs = client.get("/api/v1/services?state=failed").json()
        assert failed_svcs["units"] == []

        # Allowlisted reload via X-API-Key -> 200
        reload_ok = client.post(
            "/api/v1/services/netwatch/reload",
            headers={"X-API-Key": "top-secret-token"},
        )
        assert reload_ok.status_code == 200

        # Audit log captured all 6 attempts (4 denied + 2 success)
        all_audit = client.get("/api/v1/audit").json()
        assert all_audit["count"] == 6
        assert client.get("/api/v1/audit?outcome=denied").json()["count"] == 4
        assert client.get("/api/v1/audit?outcome=success").json()["count"] == 2


def test_control_returns_502_and_audits_when_action_fails(tmp_path: Path) -> None:
    env = {
        "LINUXOPS_API_TOKEN": "tok-1",
        "LINUXOPS_CONTROL_ALLOWLIST": "cron.service",
    }
    collector = SimulatedCollector(scenario="degraded", fail_actions=True)
    with _make_client(tmp_path, extra_env=env, collector=collector) as client:
        resp = client.post(
            "/api/v1/services/cron/restart",
            headers={"Authorization": "Bearer tok-1"},
        )
        assert resp.status_code == 502

        audit = client.get("/api/v1/audit?outcome=failed").json()
        assert audit["count"] == 1
        assert audit["events"][0]["unit"] == "cron.service"


def test_webhook_test_endpoint_and_settings_secret_isolation(tmp_path: Path) -> None:
    # Unconfigured token -> 503
    with _make_client(tmp_path) as client:
        assert client.post("/api/v1/webhooks/test").status_code == 503

    # Configured token + webhook -> 401 without token, 200 with valid token
    env = {
        "LINUXOPS_API_TOKEN": "webhook-auth-secret",
        "LINUXOPS_CONTROL_ALLOWLIST": "cron",
        "LINUXOPS_WEBHOOK_URL": "https://hooks.example.test/very-secret-path",
        "LINUXOPS_WEBHOOK_FORMAT": "discord",
    }
    ok_transport = httpx.MockTransport(lambda _req: httpx.Response(204))
    with _make_client(tmp_path / "ok", extra_env=env, transport=ok_transport) as client:
        assert client.post("/api/v1/webhooks/test").status_code == 401

        sent = client.post(
            "/api/v1/webhooks/test",
            headers={"Authorization": "Bearer webhook-auth-secret"},
        )
        assert sent.status_code == 200
        assert sent.json()["sent"] is True
        assert sent.json()["status_code"] == 204

        # Settings exposes metadata only, never secrets
        settings_resp = client.get("/api/v1/settings")
        assert settings_resp.status_code == 200
        settings_text = settings_resp.text
        assert "webhook-auth-secret" not in settings_text
        assert "very-secret-path" not in settings_text
        body = settings_resp.json()
        assert body["control_enabled"] is True
        assert body["control_allowlist"] == ["cron.service"]
        assert body["webhook_configured"] is True
        assert body["webhook_format"] == "discord"

    # Upstream 500 -> 502 without leaking secret URL
    fail_transport = httpx.MockTransport(lambda _req: httpx.Response(500))
    with _make_client(tmp_path / "fail", extra_env=env, transport=fail_transport) as client:
        failed = client.post(
            "/api/v1/webhooks/test",
            headers={"Authorization": "Bearer webhook-auth-secret"},
        )
        assert failed.status_code == 502
        assert "very-secret-path" not in failed.text

