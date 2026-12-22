from __future__ import annotations

import json
import tarfile
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from app.cli.main import app as cli_app
from app.collectors.simulated import SimulatedCollector
from app.main import create_app

runner = CliRunner()


def _sim_env(tmp_path: Path) -> dict[str, str]:
    return {
        "LINUXOPS_COLLECTOR_MODE": "simulated",
        "LINUXOPS_DB_PATH": str(tmp_path / "linuxops.db"),
    }


def test_cli_direct_status_services_logs_and_alerts_json(
    tmp_path: Path, monkeypatch: object
) -> None:
    for key, val in _sim_env(tmp_path).items():
        monkeypatch.setenv(key, val)  # type: ignore[attr-defined]

    status_res = runner.invoke(cli_app, ["status", "--direct", "--json"])
    assert status_res.exit_code == 0, status_res.output
    status_data = json.loads(status_res.output)
    assert status_data["inventory"]["hostname"] == "pi-noc-node01"
    assert status_data["open_alerts"] == 0

    svc_res = runner.invoke(cli_app, ["services", "--direct", "--watched", "--json"])
    assert svc_res.exit_code == 0, svc_res.output
    svc_data = json.loads(svc_res.output)
    assert svc_data["state_filter"] == "watched"
    assert len(svc_data["units"]) == 3

    logs_res = runner.invoke(
        cli_app, ["logs", "--direct", "--level", "err", "--since", "1h", "--json"]
    )
    assert logs_res.exit_code == 0, logs_res.output
    logs_data = json.loads(logs_res.output)
    assert logs_data["count"] == 2

    alerts_res = runner.invoke(cli_app, ["alerts", "--direct", "--open", "--json"])
    assert alerts_res.exit_code == 0, alerts_res.output
    alerts_data = json.loads(alerts_res.output)
    assert alerts_data["open_count"] == 0


def test_cli_direct_restart_reload_and_audit(tmp_path: Path, monkeypatch: object) -> None:
    for key, val in _sim_env(tmp_path).items():
        monkeypatch.setenv(key, val)  # type: ignore[attr-defined]
    monkeypatch.setenv("LINUXOPS_CONTROL_ALLOWLIST", "cron,netwatch")  # type: ignore[attr-defined]

    denied = runner.invoke(cli_app, ["restart", "ssh", "--direct"])
    assert denied.exit_code == 1

    ok_restart = runner.invoke(cli_app, ["restart", "cron", "--direct", "--json"])
    assert ok_restart.exit_code == 0, ok_restart.output
    assert json.loads(ok_restart.output)["unit"] == "cron.service"

    ok_reload = runner.invoke(cli_app, ["reload", "netwatch", "--direct", "--json"])
    assert ok_reload.exit_code == 0, ok_reload.output
    assert json.loads(ok_reload.output)["action"] == "reload"

    audit_res = runner.invoke(cli_app, ["audit", "--direct", "--json"])
    assert audit_res.exit_code == 0, audit_res.output
    audit_data = json.loads(audit_res.output)
    assert audit_data["count"] == 3


def test_cli_direct_diag_bundle_and_metrics(tmp_path: Path, monkeypatch: object) -> None:
    for key, val in _sim_env(tmp_path).items():
        monkeypatch.setenv(key, val)  # type: ignore[attr-defined]

    out_path = tmp_path / "support-bundle.tar.gz"
    bundle_res = runner.invoke(
        cli_app,
        [
            "diag-bundle",
            "--direct",
            "--sanitize",
            "--output",
            str(out_path),
            "--json",
        ],
    )
    assert bundle_res.exit_code == 0, bundle_res.output
    summary = json.loads(bundle_res.output)
    assert summary["sanitized"] is True
    assert out_path.is_file()

    with tarfile.open(out_path, mode="r:gz") as tar:
        inv_member = next(m for m in tar.getmembers() if m.name.endswith("/inventory.json"))
        extracted = tar.extractfile(inv_member)
        assert extracted is not None
        inv_data = json.loads(extracted.read().decode("utf-8"))
        assert inv_data["hostname"] == "<REDACTED_HOST>"
        assert inv_data["primary_ip"] == "<REDACTED_IP>"

    metrics_res = runner.invoke(cli_app, ["metrics", "--direct"])
    assert metrics_res.exit_code == 0, metrics_res.output
    assert "linuxops_cpu_usage_percent" in metrics_res.output

    monkeypatch.setenv("LINUXOPS_METRICS_ENABLED", "false")  # type: ignore[attr-defined]
    disabled_res = runner.invoke(cli_app, ["metrics", "--direct"])
    assert disabled_res.exit_code == 1


def test_cli_rejects_conflicting_flags_and_invalid_unit(
    tmp_path: Path, monkeypatch: object
) -> None:
    for key, val in _sim_env(tmp_path).items():
        monkeypatch.setenv(key, val)  # type: ignore[attr-defined]

    conflict_svc = runner.invoke(cli_app, ["services", "--failed", "--watched"])
    assert conflict_svc.exit_code == 2

    conflict_alert = runner.invoke(cli_app, ["alerts", "--open", "--resolved"])
    assert conflict_alert.exit_code == 2

    bad_unit = runner.invoke(cli_app, ["logs", "--direct", "--unit", "--system"])
    assert bad_unit.exit_code == 2


def test_dashboard_and_static_assets_are_served(tmp_path: Path) -> None:
    app = create_app(
        environ=_sim_env(tmp_path),
        collector=SimulatedCollector(scenario="healthy"),
        start_scheduler=False,
    )
    with TestClient(app) as client:
        index = client.get("/")
        assert index.status_code == 200
        assert "LinuxOps" in index.text
        assert 'data-tab="audit"' in index.text
        assert 'id="diag-bundle-btn"' in index.text

        css = client.get("/static/styles.css")
        assert css.status_code == 200
        assert "--cobalt" in css.text

        js = client.get("/static/app.js")
        assert js.status_code == 200
        assert "/api/v1/audit" in js.text
        assert "/api/v1/diagnostics/bundle" in js.text
        assert "/api/v1/integrations/netwatch" in js.text

