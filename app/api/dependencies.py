from fastapi import Request

from app.runtime import LinuxOpsRuntime


def get_runtime(request: Request) -> LinuxOpsRuntime:
    return request.app.state.runtime

