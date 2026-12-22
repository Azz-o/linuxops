from __future__ import annotations

import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path

from app.collectors.simulated import SimulatedCollector
from app.runtime import LinuxOpsRuntime
from app.services.diagnostics import DiagnosticsService

FIXED_NOW = datetime(2026, 12, 22, 12, 30, 0, tzinfo=UTC)


def _build_runtime(tmp_path: Path) -> LinuxOpsRuntime:
    env = {
        "LINUXOPS_COLLECTOR_MODE": "simulated",
        "LINUXOPS_DB_PATH": str(tmp_path / "linuxops.db"),
        "LINUXOPS_API_TOKEN": "ultra-secret-api-token",
        "LINUXOPS_CONTROL_ALLOWLIST": "cron",
        "LINUXOPS_WEBHOOK_URL": "https://hooks.example.test/ultra-secret-webhook",
    }
    collector = SimulatedCollector(scenario="degraded", now_fn=lambda: FIXED_NOW)
    runtime = LinuxOpsRuntime(environ=env, collector=collector)
    runtime.scheduler.run_once()
    runtime.control.record_denied(
        unit="ssh.service",
        action="restart",
        source="api",
        client_ip="192.168.1.77",
        detail="Rejected client 192.168.1.77 on pi-noc-node01",
    )
    return runtime


def _read_tar_json(content: bytes) -> dict[str, dict[str, object]]:
    files: dict[str, dict[str, object]] = {}
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as tar:
        for member in tar.getmembers():
            extracted = tar.extractfile(member)
            assert extracted is not None
            short_name = member.name.split("/", 1)[1]
            files[short_name] = json.loads(extracted.read().decode("utf-8"))
    return files


def test_diagnostics_bundle_packages_all_sections_without_secrets(tmp_path: Path) -> None:
    runtime = _build_runtime(tmp_path)
    svc = DiagnosticsService(
        telemetry=runtime.telemetry,
        inspector=runtime.inspector,
        logs=runtime.logs,
        alerts=runtime.alerts,
        control=runtime.control,
        scheduler=runtime.scheduler,
        get_config=runtime.get_config,
        now_fn=lambda: FIXED_NOW,
    )

    bundle = svc.build_bundle(sanitize=False)
    assert bundle.filename == "linuxops-diag-pi-noc-node01-20261222T123000Z.tar.gz"

    files = _read_tar_json(bundle.content)
    expected = {
        "manifest.json",
        "health.json",
        "inventory.json",
        "metrics_current.json",
        "metrics_history.json",
        "services.json",
        "logs_recent.json",
        "alerts.json",
        "audit.json",
        "settings_redacted.json",
    }
    assert set(files.keys()) == expected
    assert files["inventory.json"]["hostname"] == "pi-noc-node01"
    assert files["inventory.json"]["primary_ip"] == "192.168.1.40"

    # Secrets must never appear anywhere inside the bundle
    serialized_all = json.dumps(files)
    assert "ultra-secret-api-token" not in serialized_all
    assert "ultra-secret-webhook" not in serialized_all


def test_diagnostics_bundle_sanitizes_ips_and_hostnames(tmp_path: Path) -> None:
    runtime = _build_runtime(tmp_path)
    svc = DiagnosticsService(
        telemetry=runtime.telemetry,
        inspector=runtime.inspector,
        logs=runtime.logs,
        alerts=runtime.alerts,
        control=runtime.control,
        scheduler=runtime.scheduler,
        get_config=runtime.get_config,
        now_fn=lambda: FIXED_NOW,
    )

    bundle = svc.build_bundle(sanitize=True)
    assert bundle.filename == "linuxops-diag-redacted-20261222T123000Z.tar.gz"
    assert bundle.manifest.sanitized is True

    files = _read_tar_json(bundle.content)
    assert files["inventory.json"]["hostname"] == "<REDACTED_HOST>"
    assert files["inventory.json"]["primary_ip"] == "<REDACTED_IP>"

    # Verify log messages and audit events have IPs and hostname scrubbed
    logs_blob = json.dumps(files["logs_recent.json"])
    assert "192.168.1.99" not in logs_blob
    assert "<REDACTED_IP>" in logs_blob

    audit_blob = json.dumps(files["audit.json"])
    assert "192.168.1.77" not in audit_blob
    assert "pi-noc-node01" not in audit_blob
    assert "<REDACTED_IP>" in audit_blob
    assert "<REDACTED_HOST>" in audit_blob

