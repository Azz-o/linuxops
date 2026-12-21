from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from app.collectors.models import LogEntry, LogQuery, ResourceSnapshot, ServiceUnit, SystemInventory
from app.collectors.simulated import SimulatedCollector
from app.main import create_app


class _FailingCollector:
    """Test double that raises on snapshot collection to verify scheduler error reporting."""

    def get_inventory(self) -> SystemInventory:
        return SimulatedCollector().get_inventory()

    def get_resource_snapshot(self, top_n: int = 5) -> ResourceSnapshot:
        msg = "simulated /proc read failure"
        raise RuntimeError(msg)

    def list_services(
        self, watched_services: tuple[str, ...] = (), state: str = "all"
    ) -> list[ServiceUnit]:
        return []

    def query_logs(self, query: LogQuery) -> list[LogEntry]:
        return []


def _build_client(
    tmp_path: Path,
    *,
    extra_env: dict[str, str] | None = None,
    collector: object | None = None,
    start_scheduler: bool = False,
) -> TestClient:
    env = {
        "LINUXOPS_COLLECTOR_MODE": "simulated",
        "LINUXOPS_DB_PATH": str(tmp_path / "linuxops.db"),
    }
    if extra_env:
        env.update(extra_env)
    app = create_app(
        environ=env,
        collector=collector,  # type: ignore[arg-type]
        start_scheduler=start_scheduler,
    )
    return TestClient(app)


def test_health_inventory_and_metrics_history_flow(tmp_path: Path) -> None:
    fixed = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)
    collector = SimulatedCollector(scenario="healthy", now_fn=lambda: fixed)

    with _build_client(tmp_path, collector=collector) as client:
        client.app.state.runtime.scheduler.run_once()

        health = client.get("/api/v1/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "ok"
        assert body["database"] == "ok"
        assert body["scheduler"]["poll_count"] == 1
        assert body["scheduler"]["last_error"] is None

        inv = client.get("/api/v1/system/inventory")
        assert inv.status_code == 200
        assert inv.json()["hostname"] == "pi-noc-node01"

        current = client.get("/api/v1/metrics/current?top_n=3")
        assert current.status_code == 200
        assert len(current.json()["top_processes"]) == 3

        history = client.get("/api/v1/metrics/history?window=72h")
        assert history.status_code == 200
        assert len(history.json()["samples"]) == 1
        assert len(history.json()["disks"]) == 2


def test_scheduler_error_surfaces_in_health_endpoint(tmp_path: Path) -> None:
    with _build_client(tmp_path, collector=_FailingCollector()) as client:
        result = client.app.state.runtime.scheduler.run_once()
        assert result is None

        health = client.get("/api/v1/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "degraded"
        assert "RuntimeError: simulated /proc read failure" in body["scheduler"]["last_error"]


def test_services_logs_and_alerts_endpoints(tmp_path: Path) -> None:
    collector = SimulatedCollector(scenario="degraded")

    with _build_client(tmp_path, collector=collector) as client:
        # Run 1 poll: immediate rules (disk_readonly, service_failed) open
        client.app.state.runtime.scheduler.run_once()

        services = client.get("/api/v1/services?state=failed")
        assert services.status_code == 200
        svc_body = services.json()
        assert svc_body["summary"]["failed"] == 1
        assert [u["name"] for u in svc_body["units"]] == ["cron.service"]

        logs = client.get("/api/v1/logs?level=err&since=1h&search=inode")
        assert logs.status_code == 200
        assert logs.json()["count"] == 1
        assert logs.json()["entries"][0]["unit"] == "kernel"

        bad_unit = client.get("/api/v1/logs?unit=--system")
        assert bad_unit.status_code == 422

        bad_since = client.get("/api/v1/logs?since=invalid")
        assert bad_since.status_code == 422

        alerts = client.get("/api/v1/alerts?status=open")
        assert alerts.status_code == 200
        alert_body = alerts.json()
        assert alert_body["open_count"] == 2
        assert {a["rule_key"] for a in alert_body["alerts"]} == {
            "disk_readonly",
            "service_failed",
        }


def test_settings_patch_persists_and_enforces_env_locks(tmp_path: Path) -> None:
    with _build_client(
        tmp_path,
        extra_env={"LINUXOPS_POLL_INTERVAL_SEC": "10"},
    ) as client:
        initial = client.get("/api/v1/settings")
        assert initial.status_code == 200
        initial_body = initial.json()
        assert initial_body["poll_interval_sec"] == 10
        assert initial_body["locked_by_env"]["poll_interval_sec"] is True
        assert initial_body["locked_by_env"]["watched_services"] is False

        # Env-locked field must return 409 Conflict
        conflict = client.patch("/api/v1/settings", json={"poll_interval_sec": 30})
        assert conflict.status_code == 409

        # Unknown rule key must return 404 Not Found
        missing_rule = client.patch(
            "/api/v1/settings",
            json={"alert_rules": [{"rule_key": "nonexistent", "threshold": 50.0}]},
        )
        assert missing_rule.status_code == 404

        # Valid patch updates watched_services and alert rule
        updated = client.patch(
            "/api/v1/settings",
            json={
                "retention_hours": 48,
                "watched_services": ["ssh", "netwatch"],
                "alert_rules": [{"rule_key": "cpu_high", "threshold": 90.0, "sustained_polls": 4}],
            },
        )
        assert updated.status_code == 200
        upd_body = updated.json()
        assert upd_body["retention_hours"] == 48
        assert upd_body["watched_services"] == ["ssh", "netwatch"]
        cpu_rule = next(r for r in upd_body["alert_rules"] if r["rule_key"] == "cpu_high")
        assert cpu_rule["threshold"] == 90.0
        assert cpu_rule["sustained_polls"] == 4

        # Service inspector immediately reflects updated watched_services
        watched_resp = client.get("/api/v1/services?state=watched")
        assert watched_resp.status_code == 200
        assert {u["name"] for u in watched_resp.json()["units"]} == {
            "ssh.service",
            "netwatch.service",
        }

