from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_runtime
from app.database.models import AuditOutcome
from app.runtime import LinuxOpsRuntime
from app.services.control import AuditLogResponse

router = APIRouter(tags=["audit"])


@router.get("/audit", response_model=AuditLogResponse)
def list_audit_events(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    outcome: Annotated[AuditOutcome | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> AuditLogResponse:
    return runtime.control.list_audit_events(outcome=outcome, limit=limit)

