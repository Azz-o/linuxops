from __future__ import annotations

import json

from app.collectors.linux import (
    parse_cpu_model,
    parse_journal_lines,
    parse_os_release,
    parse_proc_mounts,
    parse_systemctl_unit_files,
    parse_systemctl_units,
)


def test_parse_os_release_and_cpu_model_for_x86_and_arm() -> None:
    os_name, os_version = parse_os_release(
        'NAME="Ubuntu"\nVERSION="24.04.1 LTS (Noble Numbat)"\nID=ubuntu\n'
    )
    assert os_name == "Ubuntu"
    assert os_version == "24.04.1 LTS (Noble Numbat)"

    x86_cpu = parse_cpu_model("processor\t: 0\nmodel name\t: AMD Ryzen 5 5600X\n")
    arm_cpu = parse_cpu_model("Hardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B Rev 1.5\n")
    assert x86_cpu == "AMD Ryzen 5 5600X"
    assert arm_cpu == "Raspberry Pi 4 Model B Rev 1.5"


def test_parse_proc_mounts_detects_readonly_and_escaped_spaces() -> None:
    content = (
        "/dev/mmcblk0p2 / ext4 rw,noatime 0 1\n"
        "/dev/mmcblk0p1 /boot/firmware vfat ro,relatime 0 2\n"
        "/dev/sda1 /mnt/backup\\040drive ext4 ro,nosuid 0 0\n"
    )
    mounts = parse_proc_mounts(content)
    assert "rw" in mounts["/"]
    assert "ro" in mounts["/boot/firmware"]
    assert "ro" in mounts["/mnt/backup drive"]


def test_parse_systemctl_json_combines_enabled_and_watched_flags() -> None:
    unit_files_json = json.dumps(
        [
            {"unit_file": "ssh.service", "state": "enabled"},
            {"unit_file": "cron.service", "state": "enabled"},
        ]
    )
    units_json = json.dumps(
        [
            {
                "unit": "ssh.service",
                "load": "loaded",
                "active": "active",
                "sub": "running",
                "description": "OpenBSD Secure Shell server",
            },
            {
                "unit": "cron.service",
                "load": "loaded",
                "active": "failed",
                "sub": "failed",
                "description": "Background cron daemon",
            },
        ]
    )

    enabled_map = parse_systemctl_unit_files(unit_files_json)
    units = parse_systemctl_units(units_json, enabled_map, watched_bases={"ssh"})

    assert len(units) == 2
    assert units[0].name == "ssh.service"
    assert units[0].enabled_state == "enabled"
    assert units[0].watched is True
    assert units[1].active_state == "failed"
    assert units[1].watched is False


def test_parse_journal_lines_handles_byte_array_messages_and_bad_lines() -> None:
    raw = "\n".join(
        [
            json.dumps(
                {
                    "__REALTIME_TIMESTAMP": "1734782400000000",
                    "_SYSTEMD_UNIT": "ssh.service",
                    "_PID": "512",
                    "PRIORITY": "3",
                    "MESSAGE": "Authentication failure",
                }
            ),
            json.dumps(
                {
                    "__REALTIME_TIMESTAMP": "1734782460000000",
                    "SYSLOG_IDENTIFIER": "kernel",
                    "PRIORITY": "2",
                    "MESSAGE": [73, 47, 79, 32, 101, 114, 114, 111, 114],
                }
            ),
            "not valid json line",
        ]
    )

    entries = parse_journal_lines(raw)
    assert len(entries) == 2
    assert entries[0].unit == "ssh.service"
    assert entries[0].pid == 512
    assert entries[0].level == "err"
    assert entries[1].unit == "kernel"
    assert entries[1].level == "crit"
    assert entries[1].message == "I/O error"

