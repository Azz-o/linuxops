from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict

from app.collectors.base import SystemCollector
from app.collectors.models import LogEntry, LogLevel, LogQuery

SINCE_PATTERN = re.compile(r"^(\d+)([mhd])$")


def parse_since_to_minutes(since: str) -> int:
    """Convert compact duration strings (15m, 1h, 24h, 7d) into minutes."""
    match = SINCE_PATTERN.match(since.strip().lower())
    if not match:
        msg = f"Invalid duration {since!r}. Expected format like '15m', '1h', or '7d'."
        raise ValueError(msg)

    amount = int(match.group(1))
    unit = match.group(2)
    multiplier = {"m": 1, "h": 60, "d": 1440}[unit]
    minutes = amount * multiplier
    if minutes < 1 or minutes > 10080:
        msg = "Duration must be between 1m and 7d (10080 minutes)."
        raise ValueError(msg)
    return minutes


class LogsResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    query: LogQuery
    count: int
    entries: list[LogEntry]


class LogAnalyzerService:
    """Queries structured journald entries with validated filter criteria."""

    def __init__(self, collector: SystemCollector) -> None:
        self._collector = collector

    def query_logs(
        self,
        *,
        unit: str | None = None,
        level: LogLevel | None = None,
        since: str = "1h",
        search: str | None = None,
        limit: int = 100,
    ) -> LogsResponse:
        since_minutes = parse_since_to_minutes(since)
        log_query = LogQuery(
            unit=unit,
            level=level,
            since_minutes=since_minutes,
            search=search,
            limit=limit,
        )
        entries = self._collector.query_logs(log_query)
        return LogsResponse(query=log_query, count=len(entries), entries=entries)

