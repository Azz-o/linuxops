from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_runtime
from app.collectors.base import ServiceFilter
from app.runtime import LinuxOpsRuntime
from app.services.inspector import ServicesResponse

router = APIRouter(tags=["services"])


@router.get("/services", response_model=ServicesResponse)
def list_services(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    state: Annotated[ServiceFilter, Query()] = "all",
) -> ServicesResponse:
    return runtime.inspector.list_services(state=state)

