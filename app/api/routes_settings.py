from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError

from app.api.dependencies import get_runtime
from app.runtime import LinuxOpsRuntime
from app.services.alerts import (
    RuleNotFoundError,
    SettingLockedError,
    SettingsPatch,
    SettingsView,
)

router = APIRouter(tags=["settings"])


@router.get("/settings", response_model=SettingsView)
def get_settings(runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)]) -> SettingsView:
    return runtime.alerts.get_settings()


@router.patch("/settings", response_model=SettingsView)
def patch_settings(
    patch: SettingsPatch,
    runtime: Annotated[LinuxOpsRuntime, Depends(get_runtime)],
) -> SettingsView:
    try:
        return runtime.alerts.update_settings(patch)
    except SettingLockedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

