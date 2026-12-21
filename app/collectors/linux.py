from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil

from app.collectors.base import ServiceFilter
from app.collectors.models import (
    LOG_LEVEL_TO_PRIORITY,
    DiskUsage,
    LogEntry,
    LogLevel,
    LogQuery,
    ProcessInfo,
    ResourceSnapshot,
    ServiceAction,
    ServiceActionResult,
    ServiceUnit,
    SystemInventory,
    canonical_service_unit,
    normalize_unit_base,
)

PRIORITY_TO_LOG_LEVEL: dict[int, LogLevel] = {
    priority: level for level, priority in LOG_LEVEL_TO_PRIORITY.items()
}

IGNORED_FSTYPES: frozenset[str] = frozenset(
    {
        "autofs",
        "cgroup",
        "cgroup2",
        "debugfs",
        "devpts",
        "devtmpfs",
        "fuse.lxcfs",
        "mqueue",
        "nsfs",
        "overlay",
        "proc",
        "pstore",
        "securityfs",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
    }
)


def parse_os_release(content: str) -> tuple[str, str]:
    """Extract OS name and version from /etc/os-release content."""
    values: dict[str, str] = {}
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, raw_val = stripped.split("=", 1)
        values[key.strip()] = raw_val.strip().strip('"').strip("'")
    os_name = values.get("NAME") or platform.system()
    os_version = values.get("VERSION") or values.get("VERSION_ID") or platform.release()
    return os_name, os_version


def parse_cpu_model(content: str) -> str:
    """Extract CPU model from /proc/cpuinfo across x86_64 and ARM/Raspberry Pi."""
    candidates: dict[str, str] = {}
    for line in content.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        cleaned_key = key.strip().lower()
        cleaned_val = val.strip()
        if cleaned_key in {"model name", "model", "hardware"} and cleaned_key not in candidates:
            candidates[cleaned_key] = cleaned_val
    for preferred in ("model name", "model", "hardware"):
        if candidates.get(preferred):
            return candidates[preferred]
    return platform.processor() or platform.machine()


def parse_proc_mounts(content: str) -> dict[str, set[str]]:
    """Parse /proc/mounts into a mapping of mountpoint -> mount option set."""
    mounts: dict[str, set[str]] = {}
    for line in content.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        mountpoint = parts[1].replace("\\040", " ")
        options = {opt.strip() for opt in parts[3].split(",") if opt.strip()}
        mounts[mountpoint] = options
    return mounts


def parse_systemctl_unit_files(raw_json: str) -> dict[str, str]:
    """Parse `systemctl list-unit-files --output=json` into unit -> enabled_state."""
    if not raw_json.strip():
        return {}
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return {}
    if not isinstance(payload, list):
        return {}
    result: dict[str, str] = {}
    for item in payload:
        if not isinstance(item, dict):
            continue
        unit_name = item.get("unit_file")
        state = item.get("state")
        if isinstance(unit_name, str) and isinstance(state, str):
            result[unit_name] = state
    return result


def parse_systemctl_units(
    raw_json: str,
    enabled_map: dict[str, str],
    watched_bases: set[str],
) -> list[ServiceUnit]:
    """Parse `systemctl list-units --type=service --all --output=json`."""
    if not raw_json.strip():
        return []
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, list):
        return []

    units: list[ServiceUnit] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        name = str(item.get("unit") or "").strip()
        if not name:
            continue
        units.append(
            ServiceUnit(
                name=name,
                load_state=str(item.get("load") or "unknown"),
                active_state=str(item.get("active") or "unknown"),
                sub_state=str(item.get("sub") or "unknown"),
                enabled_state=enabled_map.get(name, "unknown"),
                description=str(item.get("description") or ""),
                memory_bytes=None,
                active_since=None,
                watched=normalize_unit_base(name) in watched_bases,
            )
        )
    return units


def _decode_journal_message(raw_message: Any) -> str:
    if isinstance(raw_message, str):
        return raw_message
    if isinstance(raw_message, list):
        byte_vals = bytes(b for b in raw_message if isinstance(b, int) and 0 <= b <= 255)
        return byte_vals.decode("utf-8", errors="replace")
    return "" if raw_message is None else str(raw_message)


def parse_journal_lines(raw_text: str) -> list[LogEntry]:
    """Parse newline-delimited JSON output from `journalctl --output=json`."""
    entries: list[LogEntry] = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue

        ts_raw = record.get("__REALTIME_TIMESTAMP")
        try:
            timestamp = datetime.fromtimestamp(int(ts_raw) / 1_000_000, tz=UTC)
        except (TypeError, ValueError, OSError):
            timestamp = datetime.now(UTC)

        raw_priority = record.get("PRIORITY")
        try:
            priority = int(raw_priority)
        except (TypeError, ValueError):
            priority = 6
        priority = min(max(priority, 0), 7)
        level = PRIORITY_TO_LOG_LEVEL.get(priority, "info")

        raw_pid = record.get("_PID")
        pid: int | None
        try:
            parsed_pid = int(raw_pid)
            pid = parsed_pid if parsed_pid >= 1 else None
        except (TypeError, ValueError):
            pid = None

        unit = (
            record.get("_SYSTEMD_UNIT")
            or record.get("SYSLOG_IDENTIFIER")
            or record.get("_COMM")
            or "kernel"
        )
        message = _decode_journal_message(record.get("MESSAGE"))

        entries.append(
            LogEntry(
                timestamp=timestamp,
                unit=str(unit),
                pid=pid,
                priority=priority,
                level=level,
                message=message,
            )
        )
    return entries


class LinuxCollector:
    """Linux collector using psutil, /proc, statvfs, systemctl, and journalctl."""

    def __init__(
        self,
        command_timeout_sec: float = 5.0,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._timeout = command_timeout_sec
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    def _run_cmd(
        self, args: list[str], timeout: float | None = None
    ) -> subprocess.CompletedProcess[str] | None:
        try:
            return subprocess.run(
                args,
                capture_output=True,
                text=True,
                check=False,
                shell=False,
                timeout=self._timeout if timeout is None else timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _detect_primary_ip(self) -> str:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("192.0.2.1", 80))
            ip_addr = str(sock.getsockname()[0])
            return ip_addr or "127.0.0.1"
        except OSError:
            return "127.0.0.1"
        finally:
            sock.close()

    def get_inventory(self) -> SystemInventory:
        now = self._now_fn()
        os_release_path = Path("/etc/os-release")
        os_content = os_release_path.read_text(encoding="utf-8") if os_release_path.exists() else ""
        os_name, os_version = parse_os_release(os_content)

        cpuinfo_path = Path("/proc/cpuinfo")
        cpu_content = cpuinfo_path.read_text(encoding="utf-8") if cpuinfo_path.exists() else ""
        cpu_model = parse_cpu_model(cpu_content)

        boot_time = datetime.fromtimestamp(psutil.boot_time(), tz=UTC)
        uptime_seconds = max(int((now - boot_time).total_seconds()), 0)
        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()

        logical_cores = psutil.cpu_count(logical=True) or 1
        physical_cores = psutil.cpu_count(logical=False) or logical_cores

        return SystemInventory(
            hostname=socket.gethostname(),
            os_name=os_name,
            os_version=os_version,
            kernel=platform.release(),
            arch=platform.machine(),
            cpu_model=cpu_model,
            cpu_cores_physical=physical_cores,
            cpu_cores_logical=logical_cores,
            ram_total_bytes=int(vm.total),
            swap_total_bytes=int(swap.total),
            boot_time=boot_time,
            uptime_seconds=uptime_seconds,
            primary_ip=self._detect_primary_ip(),
        )

    def _collect_disks(self) -> list[DiskUsage]:
        mounts_path = Path("/proc/mounts")
        mounts_content = mounts_path.read_text(encoding="utf-8") if mounts_path.exists() else ""
        mount_opts = parse_proc_mounts(mounts_content)

        disks: list[DiskUsage] = []
        seen_mounts: set[str] = set()

        for part in psutil.disk_partitions(all=False):
            if part.fstype in IGNORED_FSTYPES:
                continue
            if part.mountpoint.startswith("/snap/") or part.mountpoint in seen_mounts:
                continue
            seen_mounts.add(part.mountpoint)

            try:
                usage = psutil.disk_usage(part.mountpoint)
                vfs = os.statvfs(part.mountpoint)
            except OSError:
                continue

            inodes_total = int(vfs.f_files)
            inodes_used = max(inodes_total - int(vfs.f_ffree), 0) if inodes_total > 0 else 0
            inode_percent = (
                round((inodes_used / inodes_total) * 100.0, 2) if inodes_total > 0 else 0.0
            )
            opts = mount_opts.get(part.mountpoint) or {
                opt.strip() for opt in part.opts.split(",") if opt.strip()
            }

            disks.append(
                DiskUsage(
                    mountpoint=part.mountpoint,
                    device=part.device,
                    fstype=part.fstype,
                    total_bytes=int(usage.total),
                    used_bytes=int(usage.used),
                    usage_percent=min(max(float(usage.percent), 0.0), 100.0),
                    inodes_total=inodes_total,
                    inodes_used=inodes_used,
                    inode_percent=min(max(inode_percent, 0.0), 100.0),
                    read_only="ro" in opts,
                )
            )
        return disks

    def _collect_processes(self, top_n: int) -> tuple[list[ProcessInfo], int]:
        collected: list[ProcessInfo] = []
        zombie_count = 0

        for proc in psutil.process_iter(
            ["pid", "name", "username", "cpu_percent", "memory_percent", "status"]
        ):
            try:
                info = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

            status = str(info.get("status") or "unknown")
            if status == psutil.STATUS_ZOMBIE:
                zombie_count += 1

            pid = info.get("pid")
            if not isinstance(pid, int) or pid < 1:
                continue

            cpu_val = max(float(info.get("cpu_percent") or 0.0), 0.0)
            mem_val = min(max(float(info.get("memory_percent") or 0.0), 0.0), 100.0)
            collected.append(
                ProcessInfo(
                    pid=pid,
                    name=str(info.get("name") or "unknown"),
                    username=str(info.get("username") or "unknown"),
                    cpu_percent=round(cpu_val, 2),
                    mem_percent=round(mem_val, 2),
                    status=status,
                )
            )

        collected.sort(key=lambda p: (p.cpu_percent, p.mem_percent), reverse=True)
        return collected[: max(top_n, 0)], zombie_count

    def get_resource_snapshot(self, top_n: int = 5) -> ResourceSnapshot:
        now = self._now_fn()
        cpu_percent = min(max(float(psutil.cpu_percent(interval=0.1)), 0.0), 100.0)
        try:
            load_1m, load_5m, load_15m = os.getloadavg()
        except OSError:
            load_1m, load_5m, load_15m = 0.0, 0.0, 0.0

        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()
        disks = self._collect_disks()
        top_processes, zombie_count = self._collect_processes(top_n=top_n)

        return ResourceSnapshot(
            recorded_at=now,
            cpu_percent=round(cpu_percent, 2),
            load_1m=round(max(load_1m, 0.0), 2),
            load_5m=round(max(load_5m, 0.0), 2),
            load_15m=round(max(load_15m, 0.0), 2),
            ram_percent=min(max(float(vm.percent), 0.0), 100.0),
            ram_used_bytes=int(vm.used),
            swap_percent=min(max(float(swap.percent), 0.0), 100.0),
            disks=disks,
            top_processes=top_processes,
            zombie_count=zombie_count,
        )

    def list_services(
        self,
        watched_services: Sequence[str] = (),
        state: ServiceFilter = "all",
    ) -> list[ServiceUnit]:
        watched_bases = {normalize_unit_base(name) for name in watched_services}

        files_proc = self._run_cmd(
            ["systemctl", "list-unit-files", "--type=service", "--output=json", "--no-pager"]
        )
        enabled_map = (
            parse_systemctl_unit_files(files_proc.stdout)
            if files_proc and files_proc.returncode == 0
            else {}
        )

        units_proc = self._run_cmd(
            ["systemctl", "list-units", "--type=service", "--all", "--output=json", "--no-pager"]
        )
        if not units_proc or units_proc.returncode != 0:
            return []

        units = parse_systemctl_units(units_proc.stdout, enabled_map, watched_bases)
        if state == "failed":
            return [u for u in units if u.active_state == "failed"]
        if state == "watched":
            return [u for u in units if u.watched]
        return units

    def query_logs(self, query: LogQuery) -> list[LogEntry]:
        since_dt = self._now_fn() - timedelta(minutes=query.since_minutes)
        since_arg = since_dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
        fetch_limit = min(query.limit * 5, 2000) if query.search else query.limit

        cmd = [
            "journalctl",
            "--no-pager",
            "--utc",
            "--output=json",
            "--reverse",
            "--since",
            since_arg,
            "-n",
            str(fetch_limit),
        ]
        if query.unit:
            cmd.extend(["-u", query.unit])
        if query.level:
            cmd.extend(["-p", f"0..{LOG_LEVEL_TO_PRIORITY[query.level]}"])

        proc = self._run_cmd(cmd)
        if not proc or proc.returncode != 0:
            return []

        entries = parse_journal_lines(proc.stdout)
        if query.search:
            needle = query.search.lower()
            entries = [e for e in entries if needle in e.message.lower()]
        return entries[: query.limit]

    def execute_service_action(
        self,
        unit: str,
        action: ServiceAction,
    ) -> ServiceActionResult:
        now = self._now_fn()
        canonical = canonical_service_unit(unit)
        if action not in ("restart", "reload"):
            msg = f"Unsupported service action: {action!r}"
            raise ValueError(msg)

        proc = self._run_cmd(
            ["systemctl", "--no-ask-password", action, canonical],
            timeout=15.0,
        )
        if proc is None:
            return ServiceActionResult(
                unit=canonical,
                action=action,
                success=False,
                detail="systemctl failed to execute or timed out.",
                executed_at=now,
            )

        if proc.returncode == 0:
            return ServiceActionResult(
                unit=canonical,
                action=action,
                success=True,
                detail=f"systemctl {action} {canonical} succeeded.",
                executed_at=now,
            )

        err = proc.stderr.strip() or proc.stdout.strip() or f"exit status {proc.returncode}"
        return ServiceActionResult(
            unit=canonical,
            action=action,
            success=False,
            detail=err,
            executed_at=now,
        )

