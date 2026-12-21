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
    assert cfg.env_locked_fields == frozenset()


def test_db_overrides_apply_without_locking() -> None:
    cfg = AppConfig.from_env(
        environ={},
        db_overrides={
            "poll_interval_sec": 30,
            "retention_hours": 24,
            "watched_services": "ssh,netwatch",
            "host": "0.0.0.0",  # Ignored: infrastructure setting cannot come from DB
        },
    )

    assert cfg.poll_interval_sec == 30
    assert cfg.retention_hours == 24
    assert cfg.watched_services == ("ssh", "netwatch")
    assert cfg.host == "127.0.0.1"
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


@pytest.mark.parametrize(
    "bad_env",
    [
        {"LINUXOPS_POLL_INTERVAL_SEC": "2"},
        {"LINUXOPS_COLLECTOR_MODE": "docker"},
        {"LINUXOPS_PORT": "99999"},
        {"LINUXOPS_WATCHED_SERVICES": "ssh,--inject"},
    ],
)
def test_invalid_config_raises_validation_error(bad_env: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        AppConfig.from_env(environ=bad_env)

