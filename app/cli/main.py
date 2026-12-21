from __future__ import annotations

import json
import os
from typing import Annotated, Any

import httpx
import typer
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from app.collectors.base import ServiceFilter
from app.collectors.models import LogLevel
from app.database.repository import AlertFilter
from app.runtime import LinuxOpsRuntime

app = typer.Typer(
    name="linuxops",
    help="Linux-first read-only system observability and diagnostics CLI.",
    no_args_is_help=True,
)
console = Console()

DEFAULT_API_URL = "http://127.0.0.1:8080"


def _emit_json(payload: Any) -> None:
    typer.echo(json.dumps(payload, indent=2, default=str))


def _format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _format_uptime(seconds: int) -> str:
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    if hours > 0:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _api_get(api_url: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    clean_params = {k: v for k, v in (params or {}).items() if v is not None}
    try:
        with httpx.Client(base_url=api_url.rstrip("/"), timeout=5.0) as client:
            resp = client.get(path, params=clean_params)
    except httpx.HTTPError as exc:
        console.print(
            f"[red]Cannot reach LinuxOps API at {api_url}[/red] ({exc}). "
            "Start the daemon or re-run with [bold]--direct[/bold]."
        )
        raise typer.Exit(code=1) from exc

    if resp.status_code >= 400:
        detail = resp.text
        try:
            detail = str(resp.json().get("detail", detail))
        except ValueError:
            pass
        console.print(f"[red]API error ({resp.status_code}):[/red] {detail}")
        raise typer.Exit(code=1)

    return dict(resp.json())


def _direct_runtime() -> LinuxOpsRuntime:
    return LinuxOpsRuntime(environ=os.environ)


@app.command()
def status(
    as_json: Annotated[bool, typer.Option("--json", help="Emit machine-readable JSON.")] = False,
    direct: Annotated[
        bool, typer.Option("--direct", help="Read host directly without calling the API.")
    ] = False,
    api_url: Annotated[
        str,
        typer.Option("--api-url", envvar="LINUXOPS_API_URL", help="LinuxOps API base URL."),
    ] = DEFAULT_API_URL,
    top_n: Annotated[int, typer.Option("--top", min=1, max=20, help="Top processes count.")] = 5,
) -> None:
    """Show host inventory, CPU/RAM/disk/inode health, top processes, and open alerts."""
    if direct:
        rt = _direct_runtime()
        inventory = rt.telemetry.get_inventory().model_dump(mode="json")
        snapshot = rt.telemetry.get_current_snapshot(top_n=top_n).model_dump(mode="json")
        alerts = rt.alerts.list_alerts(status="open", limit=100).model_dump(mode="json")
    else:
        inventory = _api_get(api_url, "/api/v1/system/inventory")
        snapshot = _api_get(api_url, "/api/v1/metrics/current", params={"top_n": top_n})
        alerts = _api_get(api_url, "/api/v1/alerts", params={"status": "open"})

    payload = {
        "inventory": inventory,
        "snapshot": snapshot,
        "open_alerts": alerts["open_count"],
    }
    if as_json:
        _emit_json(payload)
        return

    open_count = int(alerts["open_count"])
    alert_badge = f"[bold red]{open_count} OPEN[/bold red]" if open_count else "[green]0[/green]"
    load_str = (
        f"{snapshot['load_1m']:.2f} / {snapshot['load_5m']:.2f} / {snapshot['load_15m']:.2f}"
    )

    header_lines = [
        f"[bold]{inventory['hostname']}[/bold] ({inventory['primary_ip']})  |  "
        f"{inventory['os_name']} {inventory['os_version']}  |  Kernel {inventory['kernel']}",
        f"CPU: [bold]{snapshot['cpu_percent']:.1f}%[/bold] (Load {load_str})  "
        f"|  RAM: [bold]{snapshot['ram_percent']:.1f}%[/bold] "
        f"({_format_bytes(snapshot['ram_used_bytes'])} / "
        f"{_format_bytes(inventory['ram_total_bytes'])})  "
        f"|  Swap: {snapshot['swap_percent']:.1f}%",
        f"Uptime: {_format_uptime(inventory['uptime_seconds'])}  |  "
        f"Zombies: {snapshot['zombie_count']}  |  Alerts: {alert_badge}",
    ]
    console.print(Panel("\n".join(header_lines), title="LinuxOps Status", border_style="blue"))

    disk_table = Table(title="Storage & Inodes")
    disk_table.add_column("Mount", style="bold")
    disk_table.add_column("FS")
    disk_table.add_column("Used %", justify="right")
    disk_table.add_column("Inodes %", justify="right")
    disk_table.add_column("Mode", justify="center")
    for disk in snapshot["disks"]:
        mode = "[bold red]RO[/bold red]" if disk["read_only"] else "[green]RW[/green]"
        disk_table.add_row(
            str(disk["mountpoint"]),
            str(disk["fstype"]),
            f"{disk['usage_percent']:.1f}%",
            f"{disk['inode_percent']:.1f}%" if disk["inodes_total"] > 0 else "n/a",
            mode,
        )
    console.print(disk_table)

    proc_table = Table(title=f"Top {len(snapshot['top_processes'])} Processes")
    proc_table.add_column("PID", justify="right")
    proc_table.add_column("Name", style="bold")
    proc_table.add_column("User")
    proc_table.add_column("CPU %", justify="right")
    proc_table.add_column("MEM %", justify="right")
    proc_table.add_column("State")
    for proc in snapshot["top_processes"]:
        proc_table.add_row(
            str(proc["pid"]),
            str(proc["name"]),
            str(proc["username"]),
            f"{proc['cpu_percent']:.1f}%",
            f"{proc['mem_percent']:.1f}%",
            str(proc["status"]),
        )
    console.print(proc_table)


@app.command()
def services(
    failed: Annotated[bool, typer.Option("--failed", help="Show only failed units.")] = False,
    watched: Annotated[bool, typer.Option("--watched", help="Show only watched units.")] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Emit machine-readable JSON.")] = False,
    direct: Annotated[
        bool, typer.Option("--direct", help="Read host directly without calling the API.")
    ] = False,
    api_url: Annotated[
        str,
        typer.Option("--api-url", envvar="LINUXOPS_API_URL", help="LinuxOps API base URL."),
    ] = DEFAULT_API_URL,
) -> None:
    """Inspect systemd services and highlight failed or watched units."""
    if failed and watched:
        console.print("[red]Choose either --failed or --watched, not both.[/red]")
        raise typer.Exit(code=2)

    state: ServiceFilter = "failed" if failed else ("watched" if watched else "all")
    if direct:
        data = _direct_runtime().inspector.list_services(state=state).model_dump(mode="json")
    else:
        data = _api_get(api_url, "/api/v1/services", params={"state": state})

    if as_json:
        _emit_json(data)
        return

    summary = data["summary"]
    table = Table(
        title=(
            f"Systemd Services ({state}) — "
            f"total={summary['total']} active={summary['active']} "
            f"failed={summary['failed']} watched={summary['watched']}"
        )
    )
    table.add_column("Unit", style="bold")
    table.add_column("Active")
    table.add_column("Sub")
    table.add_column("Enabled")
    table.add_column("Watched", justify="center")
    table.add_column("Description")

    for unit in data["units"]:
        active_val = str(unit["active_state"])
        if active_val == "failed":
            active_fmt = "[bold red]failed[/bold red]"
        elif active_val == "active":
            active_fmt = "[green]active[/green]"
        else:
            active_fmt = f"[yellow]{active_val}[/yellow]"
        table.add_row(
            str(unit["name"]),
            active_fmt,
            str(unit["sub_state"]),
            str(unit["enabled_state"]),
            "yes" if unit["watched"] else "",
            str(unit["description"]),
        )
    console.print(table)


@app.command()
def logs(
    unit: Annotated[
        str | None, typer.Option("--unit", "-u", help="Filter by systemd unit.")
    ] = None,
    level: Annotated[
        LogLevel | None, typer.Option("--level", "-l", help="Max syslog severity level.")
    ] = None,
    since: Annotated[
        str, typer.Option("--since", help="Lookback window (e.g., 15m, 1h, 24h, 7d).")
    ] = "1h",
    search: Annotated[
        str | None, typer.Option("--search", "-s", help="Case-insensitive keyword filter.")
    ] = None,
    limit: Annotated[
        int, typer.Option("--limit", "-n", min=1, max=500, help="Maximum log entries.")
    ] = 50,
    as_json: Annotated[bool, typer.Option("--json", help="Emit machine-readable JSON.")] = False,
    direct: Annotated[
        bool, typer.Option("--direct", help="Read host directly without calling the API.")
    ] = False,
    api_url: Annotated[
        str,
        typer.Option("--api-url", envvar="LINUXOPS_API_URL", help="LinuxOps API base URL."),
    ] = DEFAULT_API_URL,
) -> None:
    """Query structured journald entries by unit, priority, window, and keyword."""
    if direct:
        try:
            data = (
                _direct_runtime()
                .logs.query_logs(
                    unit=unit,
                    level=level,
                    since=since,
                    search=search,
                    limit=limit,
                )
                .model_dump(mode="json")
            )
        except (ValueError, ValidationError) as exc:
            console.print(f"[red]Invalid log query:[/red] {exc}")
            raise typer.Exit(code=2) from exc
    else:
        data = _api_get(
            api_url,
            "/api/v1/logs",
            params={
                "unit": unit,
                "level": level,
                "since": since,
                "search": search,
                "limit": limit,
            },
        )

    if as_json:
        _emit_json(data)
        return

    table = Table(title=f"Journal Logs ({data['count']} entries)")
    table.add_column("Timestamp", no_wrap=True)
    table.add_column("Level", no_wrap=True)
    table.add_column("Unit", style="bold")
    table.add_column("Message")

    for entry in data["entries"]:
        lvl = str(entry["level"])
        if lvl in {"emerg", "alert", "crit", "err"}:
            lvl_fmt = f"[bold red]{lvl}[/bold red]"
        elif lvl == "warning":
            lvl_fmt = f"[yellow]{lvl}[/yellow]"
        else:
            lvl_fmt = f"[dim]{lvl}[/dim]"
        table.add_row(
            str(entry["timestamp"])[:19].replace("T", " "),
            lvl_fmt,
            str(entry["unit"]),
            str(entry["message"]),
        )
    console.print(table)


@app.command()
def alerts(
    open_only: Annotated[bool, typer.Option("--open", help="Show only OPEN alerts.")] = False,
    resolved_only: Annotated[
        bool, typer.Option("--resolved", help="Show only RESOLVED alerts.")
    ] = False,
    limit: Annotated[
        int, typer.Option("--limit", "-n", min=1, max=500, help="Maximum alerts to return.")
    ] = 50,
    as_json: Annotated[bool, typer.Option("--json", help="Emit machine-readable JSON.")] = False,
    direct: Annotated[
        bool, typer.Option("--direct", help="Read SQLite directly without calling the API.")
    ] = False,
    api_url: Annotated[
        str,
        typer.Option("--api-url", envvar="LINUXOPS_API_URL", help="LinuxOps API base URL."),
    ] = DEFAULT_API_URL,
) -> None:
    """List active and recently resolved threshold alerts."""
    if open_only and resolved_only:
        console.print("[red]Choose either --open or --resolved, not both.[/red]")
        raise typer.Exit(code=2)

    status_filter: AlertFilter = (
        "open" if open_only else ("resolved" if resolved_only else "all")
    )
    if direct:
        data = (
            _direct_runtime()
            .alerts.list_alerts(status=status_filter, limit=limit)
            .model_dump(mode="json")
        )
    else:
        data = _api_get(
            api_url,
            "/api/v1/alerts",
            params={"status": status_filter, "limit": limit},
        )

    if as_json:
        _emit_json(data)
        return

    table = Table(
        title=f"Alerts ({status_filter}) — open={data['open_count']} shown={data['count']}"
    )
    table.add_column("Status", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", style="bold")
    table.add_column("Target")
    table.add_column("Observed", justify="right")
    table.add_column("Hits", justify="right")
    table.add_column("Message")

    for alert in data["alerts"]:
        st = str(alert["status"])
        st_fmt = "[bold red]OPEN[/bold red]" if st == "OPEN" else "[green]RESOLVED[/green]"
        sev = str(alert["severity"])
        sev_fmt = f"[red]{sev}[/red]" if sev == "critical" else f"[yellow]{sev}[/yellow]"
        table.add_row(
            st_fmt,
            sev_fmt,
            str(alert["rule_key"]),
            str(alert["target"]),
            f"{alert['observed_value']:.1f}",
            str(alert["consecutive_hits"]),
            str(alert["message"]),
        )
    console.print(table)

