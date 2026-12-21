from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import ValidationError

from app.api.dependencies import get_runtime
from app.collectors.models import LogLevel
from app.runtime import LinuxOpsRuntime
from app.services.logs import LogsResponse

router = APIRouter(tags=["logs"])


@router.get("/logs", response_model=LogsResponse)
def query_logs(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    unit: Annotated[str | None, Query()] = None,
    level: Annotated[LogLevel | None, Query()] = None,
    since: Annotated[str, Query()] = "1h",
    search: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> LogsResponse:
    try:
        return runtime.logs.query_logs(
            unit=unit,
            level=level,
            since=since,
            search=search,
            limit=limit,
        )
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

