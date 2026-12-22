from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.collectors.simulated import SimulatedCollector
from app.main import create_app


def _make_client(
    tmp_path: Path,
    *,
    scenario: str = "healthy",
    extra_env: dict[str, str] | None = None,
    netwatch_transport: httpx.BaseTransport | None = None,
) -> TestClient:
    env = {
        "LINUXOPS_COLLECTOR_MODE": "simulated",
        "LINUXOPS_DB_PATH": str(tmp_path / "linuxops.db"),
    }
    if extra_env:
        env.update(extra_env)

    app = create_app(
        environ=env,
        collector=SimulatedCollector(scenario=scenario),  # type: ignore[arg-type]
        netwatch_transport=netwatch_transport,
        start_scheduler=False,
    )
    return TestClient(app)


def test_prometheus_metrics_endpoint_enabled_and_disabled(tmp_path: Path) -> None:
    with _make_client(tmp_path / "enabled", scenario="degraded") as client:
        client.app.state.runtime.scheduler.run_once()
        resp = client.get("/metrics")
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/plain; version=0.0.4")
        assert "linuxops_cpu_usage_percent 93.50" in resp.text
        assert "linuxops_alerts_open 2" in resp.text
        assert "linuxops_scheduler_polls_total 1" in resp.text

    with _make_client(
        tmp_path / "disabled",
        extra_env={"LINUXOPS_METRICS_ENABLED": "false"},
    ) as client:
        resp = client.get("/metrics")
        assert resp.status_code == 404


def test_diagnostics_bundle_download_and_sanitization(tmp_path: Path) -> None:
    env = {
        "LINUXOPS_API_TOKEN": "do-not-leak-token",
        "LINUXOPS_WEBHOOK_URL": "https://hooks.example.test/do-not-leak-hook",
        "LINUXOPS_NETWATCH_URL": "http://192.168.1.40:8000",
    }
    with _make_client(tmp_path, scenario="degraded", extra_env=env) as client:
        client.app.state.runtime.scheduler.run_once()

        bad = client.get("/api/v1/diagnostics/bundle?log_since=bad")
        assert bad.status_code == 422

        resp = client.get("/api/v1/diagnostics/bundle?sanitize=true&window=24h&log_since=6h")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/gzip"
        assert resp.headers["x-linuxops-sanitized"] == "true"
        assert "linuxops-diag-redacted-" in resp.headers["content-disposition"]

        with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
            names = {member.name.split("/", 1)[1] for member in tar.getmembers()}
            assert "manifest.json" in names
            assert "inventory.json" in names
            assert "settings_redacted.json" in names

            inv_member = next(m for m in tar.getmembers() if m.name.endswith("/inventory.json"))
            inv_file = tar.extractfile(inv_member)
            assert inv_file is not None
            inv_data = json.loads(inv_file.read().decode("utf-8"))
            assert inv_data["hostname"] == "<REDACTED_HOST>"
            assert inv_data["primary_ip"] == "<REDACTED_IP>"

            all_text = ""
            for member in tar.getmembers():
                fobj = tar.extractfile(member)
                assert fobj is not None
                all_text += fobj.read().decode("utf-8")
            assert "do-not-leak-token" not in all_text
            assert "do-not-leak-hook" not in all_text


def test_host_summary_reflects_healthy_and_critical_states(tmp_path: Path) -> None:
    with _make_client(tmp_path / "ok", scenario="healthy") as client:
        resp = client.get("/api/v1/host-summary")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["readonly_mounts"] == []
        assert body["failed_watched_services"] == []

    with _make_client(tmp_path / "crit", scenario="degraded") as client:
        client.app.state.runtime.scheduler.run_once()
        resp = client.get("/api/v1/host-summary")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "critical"
        assert body["readonly_mounts"] == ["/boot/firmware"]
        assert body["failed_watched_services"] == ["cron.service"]
        assert body["critical_alerts"] == 2


def test_netwatch_peer_integration_states(tmp_path: Path) -> None:
    # Unconfigured
    with _make_client(tmp_path / "unconfigured") as client:
        resp = client.get("/api/v1/integrations/netwatch")
        assert resp.status_code == 200
        assert resp.json()["configured"] is False
        assert resp.json()["reachable"] is False

    # Configured and healthy via /health fallback after 404 on /api/health
    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/health":
            return httpx.Response(404)
        return httpx.Response(200, json={"status": "ok", "devices_online": 14})

    with _make_client(
        tmp_path / "reachable",
        extra_env={"LINUXOPS_NETWATCH_URL": "http://192.168.1.40:8000"},
        netwatch_transport=httpx.MockTransport(ok_handler),
    ) as client:
        resp = client.get("/api/v1/integrations/netwatch")
        assert resp.status_code == 200
        body = resp.json()
        assert body["configured"] is True
        assert body["reachable"] is True
        assert body["peer_status"] == "ok"
        assert body["peer_payload"]["devices_online"] == 14

        settings = client.get("/api/v1/settings").json()
        assert settings["metrics_enabled"] is True
        assert settings["netwatch_configured"] is True

    # Configured but unreachable (timeout) without leaking peer URL
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    with _make_client(
        tmp_path / "timeout",
        extra_env={"LINUXOPS_NETWATCH_URL": "http://10.99.99.5:8000"},
        netwatch_transport=httpx.MockTransport(timeout_handler),
    ) as client:
        resp = client.get("/api/v1/integrations/netwatch")
        assert resp.status_code == 200
        body = resp.json()
        assert body["configured"] is True
        assert body["reachable"] is False
        assert "10.99.99.5" not in body["detail"]

