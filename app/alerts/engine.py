from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from app.alerts.models import AlertEvent, AlertRule, EvaluationResult
from app.collectors.models import ResourceSnapshot, ServiceUnit

if TYPE_CHECKING:
    from app.database.repository import LinuxOpsRepository

_Observation = tuple[str, float, bool, str]


class AlertEngine:
    """Evaluates snapshots against sustained-poll rules and persists OPEN/RESOLVED transitions."""

    def __init__(self, repository: LinuxOpsRepository) -> None:
        self._repo = repository
        self._streaks: dict[tuple[str, str], int] = {}

    def _observe_rule(
        self,
        rule: AlertRule,
        snapshot: ResourceSnapshot,
        services: Sequence[ServiceUnit],
    ) -> list[_Observation]:
        if rule.metric == "cpu_percent":
            val = snapshot.cpu_percent
            return [("host", val, val >= rule.threshold, f"CPU usage at {val:.1f}%")]

        if rule.metric == "ram_percent":
            val = snapshot.ram_percent
            return [("host", val, val >= rule.threshold, f"RAM usage at {val:.1f}%")]

        if rule.metric == "zombie_count":
            val = float(snapshot.zombie_count)
            return [
                (
                    "host",
                    val,
                    val >= rule.threshold,
                    f"{snapshot.zombie_count} zombie process(es) detected",
                )
            ]

        if rule.metric == "disk_percent":
            return [
                (
                    disk.mountpoint,
                    disk.usage_percent,
                    disk.usage_percent >= rule.threshold,
                    f"Disk {disk.mountpoint} at {disk.usage_percent:.1f}%",
                )
                for disk in snapshot.disks
            ]

        if rule.metric == "inode_percent":
            return [
                (
                    disk.mountpoint,
                    disk.inode_percent,
                    disk.inode_percent >= rule.threshold,
                    f"Inodes on {disk.mountpoint} at {disk.inode_percent:.1f}%",
                )
                for disk in snapshot.disks
                if disk.inodes_total > 0
            ]

        if rule.metric == "disk_readonly":
            return [
                (
                    disk.mountpoint,
                    1.0 if disk.read_only else 0.0,
                    disk.read_only,
                    f"Filesystem {disk.mountpoint} mounted read-only",
                )
                for disk in snapshot.disks
            ]

        if rule.metric == "service_failed":
            return [
                (
                    svc.name,
                    1.0 if svc.active_state == "failed" else 0.0,
                    svc.active_state == "failed",
                    f"Watched service {svc.name} is in failed state",
                )
                for svc in services
                if svc.watched
            ]

        return []

    def evaluate(
        self,
        snapshot: ResourceSnapshot,
        services: Sequence[ServiceUnit] = (),
    ) -> EvaluationResult:
        rules = self._repo.list_alert_rules()
        open_alerts = self._repo.list_alerts(status="open", limit=500)
        open_by_key = {(a.rule_key, a.target): a for a in open_alerts}

        opened: list[AlertEvent] = []
        resolved: list[AlertEvent] = []
        currently_breached: set[tuple[str, str]] = set()

        for rule in rules:
            if not rule.enabled:
                continue

            for target, observed, breached, message in self._observe_rule(rule, snapshot, services):
                key = (rule.rule_key, target)
                if not breached:
                    self._streaks.pop(key, None)
                    continue

                currently_breached.add(key)
                existing = open_by_key.get(key)

                if existing is not None and existing.id is not None:
                    next_hits = existing.consecutive_hits + 1
                    self._streaks[key] = next_hits
                    self._repo.update_open_alert(
                        alert_id=existing.id,
                        observed_value=observed,
                        consecutive_hits=next_hits,
                        message=message,
                    )
                    continue

                hits = self._streaks.get(key, 0) + 1
                self._streaks[key] = hits
                if hits >= rule.sustained_polls:
                    created = self._repo.open_alert(
                        AlertEvent(
                            rule_key=rule.rule_key,
                            metric=rule.metric,
                            target=target,
                            severity=rule.severity,
                            status="OPEN",
                            threshold=rule.threshold,
                            observed_value=observed,
                            consecutive_hits=hits,
                            opened_at=snapshot.recorded_at,
                            message=message,
                        )
                    )
                    opened.append(created)
                    open_by_key[key] = created

        for key, alert in list(open_by_key.items()):
            if key not in currently_breached and alert.id is not None:
                self._streaks.pop(key, None)
                self._repo.resolve_alert(alert.id, resolved_at=snapshot.recorded_at)
                resolved.append(
                    alert.model_copy(
                        update={"status": "RESOLVED", "resolved_at": snapshot.recorded_at}
                    )
                )
                del open_by_key[key]

        return EvaluationResult(
            opened=opened,
            resolved=resolved,
            active_count=len(open_by_key),
        )

