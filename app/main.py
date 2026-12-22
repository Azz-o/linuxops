from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.alerts.webhooks import WebhookNotifier
from app.api.router import api_router
from app.collectors.base import SystemCollector
from app.runtime import LinuxOpsRuntime
from app.services.prometheus import PROMETHEUS_CONTENT_TYPE

WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC_DIR = WEB_DIR / "static"
INDEX_HTML = WEB_DIR / "templates" / "index.html"


def create_app(
    *,
    environ: Mapping[str, str] | None = None,
    collector: SystemCollector | None = None,
    notifier: WebhookNotifier | None = None,
    netwatch_transport: httpx.BaseTransport | None = None,
    start_scheduler: bool = True,
) -> FastAPI:
    """Create and wire the FastAPI application, /metrics exporter, and dark-mode dashboard."""
    runtime = LinuxOpsRuntime(
        environ=environ,
        collector=collector,
        notifier=notifier,
        netwatch_transport=netwatch_transport,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if start_scheduler:
            await runtime.scheduler.start()
        try:
            yield
        finally:
            if start_scheduler:
                await runtime.scheduler.stop()

    app = FastAPI(
        title="LinuxOps",
        version=__version__,
        description="Linux-first system observability, diagnostics, and safe operations API.",
        lifespan=lifespan,
    )
    app.state.runtime = runtime
    app.include_router(api_router)

    @app.get("/metrics", tags=["interop"], response_class=PlainTextResponse)
    def prometheus_metrics() -> PlainTextResponse:
        if not runtime.get_config().metrics_enabled:
            raise HTTPException(status_code=404, detail="Prometheus metrics endpoint is disabled.")
        body = runtime.prometheus.render_metrics()
        return PlainTextResponse(content=body, media_type=PROMETHEUS_CONTENT_TYPE)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_dashboard() -> FileResponse:
        return FileResponse(INDEX_HTML)

    return app

