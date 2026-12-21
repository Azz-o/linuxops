from __future__ import annotations

import hmac
from collections.abc import Callable
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict

from app.collectors.base import SystemCollector
from app.collectors.models import ServiceAction, ServiceActionResult, canonical_service_unit
from app.config import AppConfig
from app.database.models import AuditEvent, AuditOutcome, AuditSource
from app.database.repository import LinuxOpsRepository


class ControlDisabledError(Exception):
    """Raised when control actions are disabled (missing token or allowlist)."""


class UnitNotAllowedError(Exception):
    """Raised when a control action targets a unit outside the allowlist."""

    def __init__(self, unit: str) -> None:
        self.unit = unit
        super().__init__(f"Unit '{unit}' is not in LINUXOPS_CONTROL_ALLOWLIST.")


class ServiceActionFailedError(Exception):
    """Raised when the underlying systemd action returns an error."""

    def __init__(self, result: ServiceActionResult) -> None:
        self.result = result
        super().__init__(result.detail)


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    count: int
    events: list[AuditEvent]


class ControlService:
    """Executes allowlisted service actions with fail-closed auth and audit logging."""

    def __init__(
        self,
        collector: SystemCollector,
        repository: LinuxOpsRepository,
        get_config: Callable[[], AppConfig],
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._collector = collector
        self._repo = repository
        self._get_config = get_config
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    def verify_api_token(self, presented_token: str | None) -> bool:
        """Constant-time token check; returns False whenever control is unconfigured."""
        expected = self._get_config().api_token
        if not expected or not presented_token:
            return False
        return hmac.compare_digest(presented_token, expected)

    def record_denied(
        self,
        *,
        unit: str,
        action: str,
        source: AuditSource,
        client_ip: str,
        detail: str,
    ) -> AuditEvent:
        return self._repo.record_audit_event(
            AuditEvent(
                recorded_at=self._now_fn(),
                source=source,
                client_ip=client_ip,
                unit=unit,
                action=action,
                outcome="denied",
                detail=detail,
            )
        )

    def execute_action(
        self,
        *,
        unit: str,
        action: ServiceAction,
        source: AuditSource,
        client_ip: str = "local",
        require_api_token: bool = True,
    ) -> ServiceActionResult:
        cfg = self._get_config()

        if require_api_token and not cfg.control_enabled:
            detail = (
                "Service control is disabled: set LINUXOPS_API_TOKEN and "
                "LINUXOPS_CONTROL_ALLOWLIST."
            )
            self.record_denied(
                unit=unit,
                action=action,
                source=source,
                client_ip=client_ip,
                detail=detail,
            )
            raise ControlDisabledError(detail)

        if not cfg.control_allowlist:
            detail = "Service control is disabled: LINUXOPS_CONTROL_ALLOWLIST is empty."
            self.record_denied(
                unit=unit,
                action=action,
                source=source,
                client_ip=client_ip,
                detail=detail,
            )
            raise ControlDisabledError(detail)

        try:
            canonical = canonical_service_unit(unit)
        except ValueError as exc:
            self.record_denied(
                unit=unit,
                action=action,
                source=source,
                client_ip=client_ip,
                detail=str(exc),
            )
            raise

        if canonical not in cfg.control_allowlist:
            detail = f"Unit '{canonical}' is not in LINUXOPS_CONTROL_ALLOWLIST."
            self.record_denied(
                unit=canonical,
                action=action,
                source=source,
                client_ip=client_ip,
                detail=detail,
            )
            raise UnitNotAllowedError(canonical)

        result = self._collector.execute_service_action(canonical, action)
        outcome: AuditOutcome = "success" if result.success else "failed"
        self._repo.record_audit_event(
            AuditEvent(
                recorded_at=result.executed_at,
                source=source,
                client_ip=client_ip,
                unit=canonical,
                action=action,
                outcome=outcome,
                detail=result.detail,
            )
        )
        if not result.success:
            raise ServiceActionFailedError(result)
        return result

    def list_audit_events(
        self,
        outcome: AuditOutcome | None = None,
        limit: int = 100,
    ) -> AuditLogResponse:
        bounded = min(max(limit, 1), 500)
        events = self._repo.list_audit_events(outcome=outcome, limit=bounded)
        return AuditLogResponse(count=len(events), events=events)

