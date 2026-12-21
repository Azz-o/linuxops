from fastapi import Request

from app.runtime import LinuxOpsRuntime


def get_runtime(request: Request) -> LinuxOpsRuntime:
    return request.app.state.runtime


def extract_api_token(request: Request) -> str | None:
    """Extract token from Authorization: Bearer <token> or X-API-Key header."""
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        return token or None
    api_key = request.headers.get("x-api-key", "").strip()
    return api_key or None


def get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"

