from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response

from app.api.dependencies import get_runtime
from app.runtime import LinuxOpsRuntime
from app.services.interop import HostSummary, NetWatchPeerStatus
from app.services.telemetry import HistoryWindow

router = APIRouter(tags=["interop"])


@router.get("/host-summary", response_model=HostSummary)
def get_host_summary(runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)]) -> HostSummary:
    return runtime.interop.get_host_summary()


@router.get("/integrations/netwatch", response_model=NetWatchPeerStatus)
def get_netwatch_peer_status(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
) -> NetWatchPeerStatus:
    return runtime.interop.check_netwatch_peer()


@router.get("/diagnostics/bundle")
def download_diagnostics_bundle(
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
    sanitize: Annotated[bool, Query()] = False,
    window: Annotated[HistoryWindow, Query()] = "24h",
    log_since: Annotated[str, Query()] = "6h",
    log_limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> Response:
    try:
        bundle = runtime.diagnostics.build_bundle(
            sanitize=sanitize,
            history_window=window,
            log_since=log_since,
            log_limit=log_limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return Response(
        content=bundle.content,
        media_type="application/gzip",
        headers={
            "Content-Disposition": f'attachment; filename="{bundle.filename}"',
            "X-LinuxOps-Sanitized": "true" if sanitize else "false",
        },
    )

