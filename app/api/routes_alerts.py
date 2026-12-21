from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_runtime
from app.database.repository import AlertFilter
from app.runtime import LinuxOpsRuntime
from app.services.alerts import AlertsResponse

router = APIRouter(tags=["alerts"])


@router.get("/alerts", response_model=AlertsResponse)
def list_alerts(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    status: Annotated[AlertFilter, Query()] = "all",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> AlertsResponse:
    return runtime.alerts.list_alerts(status=status, limit=limit)

