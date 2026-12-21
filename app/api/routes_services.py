from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.api.dependencies import extract_api_token, get_client_ip, get_runtime
from app.collectors.base import ServiceFilter
from app.collectors.models import ServiceAction, ServiceActionResult
from app.runtime import LinuxOpsRuntime
from app.services.control import (
    ControlDisabledError,
    ServiceActionFailedError,
    UnitNotAllowedError,
)
from app.services.inspector import ServicesResponse

router = APIRouter(tags=["services"])


@router.get("/services", response_model=ServicesResponse)
def list_services(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    state: Annotated[ServiceFilter, Query()] = "all",
) -> ServicesResponse:
    return runtime.inspector.list_services(state=state)


@router.post("/services/{unit}/{action}", response_model=ServiceActionResult)
def execute_service_action(
    unit: str,
    action: ServiceAction,
    request: Request,
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
) -> ServiceActionResult:
    client_ip = get_client_ip(request)
    cfg = runtime.get_config()

    if not cfg.control_enabled:
        detail = (
            "Service control is disabled: set LINUXOPS_API_TOKEN and "
            "LINUXOPS_CONTROL_ALLOWLIST."
        )
        runtime.control.record_denied(
            unit=unit,
            action=action,
            source="api",
            client_ip=client_ip,
            detail=detail,
        )
        raise HTTPException(status_code=503, detail=detail)

    token = extract_api_token(request)
    if not runtime.control.verify_api_token(token):
        detail = "Invalid or missing API token."
        runtime.control.record_denied(
            unit=unit,
            action=action,
            source="api",
            client_ip=client_ip,
            detail=detail,
        )
        raise HTTPException(
            status_code=401,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        return runtime.control.execute_action(
            unit=unit,
            action=action,
            source="api",
            client_ip=client_ip,
            require_api_token=True,
        )
    except ControlDisabledError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except UnitNotAllowedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ServiceActionFailedError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

