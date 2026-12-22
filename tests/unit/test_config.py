from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import AppConfig


def test_defaults_when_no_env_or_db_overrides() -> None:
    cfg = AppConfig.from_env(environ={})

    assert cfg.collector_mode == "linux"
    assert cfg.db_path == Path("./data/linuxops.db")
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8080
    assert cfg.poll_interval_sec == 15
    assert cfg.retention_hours == 72
    assert cfg.watched_services == ("ssh", "cron", "systemd-journald")
    assert cfg.api_token is None
    assert cfg.control_allowlist == ()
    assert cfg.control_enabled is False
    assert cfg.webhook_url is None
    assert cfg.webhook_format == "generic"
    assert cfg.metrics_enabled is True
    assert cfg.netwatch_url is None
    assert cfg.netwatch_timeout_sec == 3.0
    assert cfg.env_locked_fields == frozenset()


def test_db_overrides_apply_without_locking_and_cannot_inject_security_fields() -> None:
    cfg = AppConfig.from_env(
        environ={},
        db_overrides={
            "poll_interval_sec": 30,
            "retention_hours": 24,
            "watched_services": "ssh,netwatch",
            "host": "0.0.0.0",
            "api_token": "injected-secret",
            "control_allowlist": "ssh.service",
            "webhook_url": "https://evil.example/hook",
            "metrics_enabled": False,
            "netwatch_url": "http://192.168.1.99:8000",
        },
    )

    assert cfg.poll_interval_sec == 30
    assert cfg.retention_hours == 24
    assert cfg.watched_services == ("ssh", "netwatch")
    assert cfg.host == "127.0.0.1"
    assert cfg.api_token is None
    assert cfg.control_allowlist == ()
    assert cfg.webhook_url is None
    assert cfg.metrics_enabled is True
    assert cfg.netwatch_url is None
    assert not cfg.is_locked("poll_interval_sec")
    assert not cfg.is_locked("watched_services")


def test_env_precedence_overrides_db_and_marks_locked() -> None:
    cfg = AppConfig.from_env(
        environ={
            "LINUXOPS_COLLECTOR_MODE": "simulated",
            "LINUXOPS_POLL_INTERVAL_SEC": "10",
            "LINUXOPS_WATCHED_SERVICES": "ssh,docker",
        },
        db_overrides={
            "poll_interval_sec": 45,
            "retention_hours": 48,
            "watched_services": "cron",
        },
    )

    assert cfg.collector_mode == "simulated"
    assert cfg.poll_interval_sec == 10
    assert cfg.retention_hours == 48
    assert cfg.watched_services == ("ssh", "docker")
    assert cfg.is_locked("poll_interval_sec")
    assert cfg.is_locked("watched_services")
    assert not cfg.is_locked("retention_hours")


def test_control_allowlist_normalizes_and_redacts_secrets_in_repr() -> None:
    cfg = AppConfig.from_env(
        environ={
            "LINUXOPS_API_TOKEN": "super-secret-token",
            "LINUXOPS_CONTROL_ALLOWLIST": "cron, netwatch.service, cron.service",
            "LINUXOPS_WEBHOOK_URL": "https://discord.com/api/webhooks/123/secret",
            "LINUXOPS_WEBHOOK_FORMAT": "discord",
            "LINUXOPS_METRICS_ENABLED": "false",
            "LINUXOPS_NETWATCH_URL": "http://127.0.0.1:8000/",
            "LINUXOPS_NETWATCH_TIMEOUT_SEC": "4.5",
        }
    )

    assert cfg.control_allowlist == ("cron.service", "netwatch.service")
    assert cfg.control_enabled is True
    assert cfg.webhook_format == "discord"
    assert cfg.metrics_enabled is False
    assert cfg.netwatch_url == "http://127.0.0.1:8000"
    assert cfg.netwatch_timeout_sec == 4.5
    assert "super-secret-token" not in repr(cfg)
    assert "discord.com/api/webhooks" not in repr(cfg)
    assert "127.0.0.1:8000" not in repr(cfg)


@pytest.mark.parametrize(
    "bad_env",
    [
        {"LINUXOPS_POLL_INTERVAL_SEC": "2"},
        {"LINUXOPS_COLLECTOR_MODE": "docker"},
        {"LINUXOPS_PORT": "99999"},
        {"LINUXOPS_WATCHED_SERVICES": "ssh,--inject"},
        {"LINUXOPS_CONTROL_ALLOWLIST": "reboot.target"},
        {"LINUXOPS_CONTROL_ALLOWLIST": "--system"},
        {"LINUXOPS_WEBHOOK_URL": "ftp://invalid.example/hook"},
        {"LINUXOPS_WEBHOOK_FORMAT": "slack"},
        {"LINUXOPS_NETWATCH_URL": "ws://invalid.example:8000"},
        {"LINUXOPS_NETWATCH_TIMEOUT_SEC": "0.2"},
    ],
)
def test_invalid_config_raises_validation_error(bad_env: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        AppConfig.from_env(environ=bad_env)

