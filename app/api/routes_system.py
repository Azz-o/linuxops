from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict

from app import __version__
from app.api.dependencies import get_runtime
from app.collectors.models import ResourceSnapshot, SystemInventory
from app.database.session import connect_sqlite
from app.runtime import LinuxOpsRuntime
from app.scheduler import SchedulerStatus
from app.services.telemetry import HistoryResponse, HistoryWindow

router = APIRouter(tags=["system"])


class HealthResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: str
    version: str
    collector_mode: str
    database: str
    scheduler: SchedulerStatus


@router.get("/health", response_model=HealthResponse)
def get_health(runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)]) -> HealthResponse:
    cfg = runtime.get_config()
    try:
        with connect_sqlite(runtime.repository.db_path) as conn:
            conn.execute("SELECT 1").fetchone()
        db_status = "ok"
    except Exception as exc:
        db_status = f"error: {type(exc).__name__}"

    sched = runtime.scheduler.status()
    overall = "ok" if db_status == "ok" and sched.last_error is None else "degraded"
    return HealthResponse(
        status=overall,
        version=__version__,
        collector_mode=cfg.collector_mode,
        database=db_status,
        scheduler=sched,
    )


@router.get("/system/inventory", response_model=SystemInventory)
def get_inventory(runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)]) -> SystemInventory:
    return runtime.telemetry.get_inventory()


@router.get("/metrics/current", response_model=ResourceSnapshot)
def get_current_metrics(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    top_n: Annotated[int, Query(ge=1, le=50)] = 5,
) -> ResourceSnapshot:
    return runtime.telemetry.get_current_snapshot(top_n=top_n)


@router.get("/metrics/history", response_model=HistoryResponse)
def get_metric_history(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    window: Annotated[HistoryWindow, Query()] = "1h",
    mountpoint: Annotated[str | None, Query()] = None,
) -> HistoryResponse:
    return runtime.telemetry.get_history(window=window, mountpoint=mountpoint)

