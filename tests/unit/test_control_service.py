from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.collectors.simulated import SimulatedCollector
from app.config import AppConfig
from app.database.repository import LinuxOpsRepository
from app.services.control import (
    ControlDisabledError,
    ControlService,
    ServiceActionFailedError,
    UnitNotAllowedError,
)

FIXED_NOW = datetime(2026, 12, 21, 14, 0, 0, tzinfo=UTC)


def _make_service(
    tmp_path: Path,
    *,
    env: dict[str, str],
    scenario: str = "degraded",
    fail_actions: bool = False,
) -> tuple[ControlService, SimulatedCollector, LinuxOpsRepository]:
    repo = LinuxOpsRepository(tmp_path / "linuxops.db")
    repo.initialize()
    cfg = AppConfig.from_env(environ=env)
    collector = SimulatedCollector(
        scenario=scenario,  # type: ignore[arg-type]
        now_fn=lambda: FIXED_NOW,
        fail_actions=fail_actions,
    )
    svc = ControlService(
        collector=collector,
        repository=repo,
        get_config=lambda: cfg,
        now_fn=lambda: FIXED_NOW,
    )
    return svc, collector, repo


def test_control_fails_closed_when_token_or_allowlist_missing(tmp_path: Path) -> None:
    svc, _, repo = _make_service(tmp_path, env={})

    assert svc.verify_api_token("anything") is False
    with pytest.raises(ControlDisabledError):
        svc.execute_action(unit="cron", action="restart", source="api", client_ip="127.0.0.1")

    events = repo.list_audit_events()
    assert len(events) == 1
    assert events[0].outcome == "denied"
    assert events[0].client_ip == "127.0.0.1"


def test_control_blocks_non_allowlisted_and_non_service_units(tmp_path: Path) -> None:
    svc, _, repo = _make_service(
        tmp_path,
        env={
            "LINUXOPS_API_TOKEN": "tok-123",
            "LINUXOPS_CONTROL_ALLOWLIST": "cron",
        },
    )

    assert svc.verify_api_token("tok-123") is True
    assert svc.verify_api_token("wrong") is False

    with pytest.raises(UnitNotAllowedError):
        svc.execute_action(unit="ssh", action="restart", source="api", client_ip="192.168.1.50")

    with pytest.raises(ValueError, match=r"Only \.service units"):
        svc.execute_action(unit="reboot.target", action="restart", source="api")

    denied = repo.list_audit_events(outcome="denied")
    assert len(denied) == 2
    assert {e.unit for e in denied} == {"ssh.service", "reboot.target"}


def test_allowlisted_restart_recovers_simulated_unit_and_audits_success(tmp_path: Path) -> None:
    svc, collector, _ = _make_service(
        tmp_path,
        env={
            "LINUXOPS_API_TOKEN": "tok-123",
            "LINUXOPS_CONTROL_ALLOWLIST": "cron,netwatch",
        },
        scenario="degraded",
    )

    assert [u.name for u in collector.list_services(state="failed")] == ["cron.service"]

    result = svc.execute_action(
        unit="cron",
        action="restart",
        source="api",
        client_ip="127.0.0.1",
    )
    assert result.success is True
    assert result.unit == "cron.service"
    assert collector.list_services(state="failed") == []

    audit = svc.list_audit_events(outcome="success")
    assert audit.count == 1
    assert audit.events[0].unit == "cron.service"
    assert audit.events[0].action == "restart"


def test_failed_execution_is_audited_and_raises(tmp_path: Path) -> None:
    svc, _, repo = _make_service(
        tmp_path,
        env={
            "LINUXOPS_API_TOKEN": "tok-123",
            "LINUXOPS_CONTROL_ALLOWLIST": "cron.service",
        },
        fail_actions=True,
    )

    with pytest.raises(ServiceActionFailedError):
        svc.execute_action(unit="cron.service", action="reload", source="cli")

    failed = repo.list_audit_events(outcome="failed")
    assert len(failed) == 1
    assert failed[0].action == "reload"
    assert failed[0].source == "cli"

