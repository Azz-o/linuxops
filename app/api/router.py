from fastapi import APIRouter

from app.api.routes_alerts import router as alerts_router
from app.api.routes_audit import router as audit_router
from app.api.routes_interop import router as interop_router
from app.api.routes_logs import router as logs_router
from app.api.routes_services import router as services_router
from app.api.routes_settings import router as settings_router
from app.api.routes_system import router as system_router

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(system_router)
api_router.include_router(services_router)
api_router.include_router(logs_router)
api_router.include_router(alerts_router)
api_router.include_router(audit_router)
api_router.include_router(interop_router)
api_router.include_router(settings_router)

