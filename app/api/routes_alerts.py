from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.alerts.webhooks import WebhookDeliveryResult
from app.api.dependencies import extract_api_token, get_client_ip, get_runtime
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


@router.post("/webhooks/test", response_model=WebhookDeliveryResult)
def test_webhook(
    request: Request,
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
) -> WebhookDeliveryResult:
    client_ip = get_client_ip(request)
    cfg = runtime.get_config()

    if not cfg.api_token:
        detail = "Webhook test requires LINUXOPS_API_TOKEN to be configured."
        runtime.control.record_denied(
            unit="webhook",
            action="test",
            source="api",
            client_ip=client_ip,
            detail=detail,
        )
        raise HTTPException(status_code=503, detail=detail)

    token = extract_api_token(request)
    if not runtime.control.verify_api_token(token):
        detail = "Invalid or missing API token."
        runtime.control.record_denied(
            unit="webhook",
            action="test",
            source="api",
            client_ip=client_ip,
            detail=detail,
        )
        raise HTTPException(
            status_code=401,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not runtime.notifier.is_configured():
        raise HTTPException(
            status_code=503,
            detail="Webhook delivery is disabled: LINUXOPS_WEBHOOK_URL is not set.",
        )

    hostname = runtime.telemetry.get_inventory().hostname
    result = runtime.notifier.send_test(hostname=hostname)
    if not result.sent:
        raise HTTPException(status_code=502, detail=result.detail)
    return result

