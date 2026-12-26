"""HTTP-level protections: request size limits, access rules by role, response headers."""

import ipaddress
from typing import Any, Dict, Optional

from starlette.requests import Request
from starlette.responses import JSONResponse

MB = 1024 * 1024
ROLES = ("admin", "analyst", "viewer")
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}

SPA_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; "
    "img-src 'self' data: blob:; connect-src 'self'; frame-src 'self' blob:; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox"


def max_body_size(path: str) -> int:
    if path.startswith("/api/auth/"):
        return 16 * 1024
    if path == "/api/wordlists/upload" or path == "/api/internal/analyze-upload":
        return 64 * MB
    if path.startswith("/api/agent/"):
        return 64 * MB if path.endswith("/results") else 4 * MB
    return 8 * MB


class BodySizeLimitMiddleware:
    """Reject oversized bodies while they arrive, before anything buffers or parses them."""

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            return await self.app(scope, receive, send)

        limit = max_body_size(scope["path"])
        length = dict(scope["headers"]).get(b"content-length", b"")
        if length.isdigit() and int(length) > limit:
            return await JSONResponse({"detail": "Request body too large."}, status_code=413)(scope, receive, send)

        received = 0
        exceeded = started = False

        async def limited_receive():
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message):
            nonlocal started
            if exceeded and not started:
                return  # replaced by the 413 below
            started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            if not exceeded:
                raise
        if exceeded and not started:
            await JSONResponse({"detail": "Request body too large."}, status_code=413)(scope, receive, send)


def client_ip(request: Request) -> str:
    """Peer address. Behind the tunnel uvicorn already replaces it with the one forwarded by the local proxy."""
    return request.client.host if request.client else "unknown"


def is_local_request(request: Request) -> bool:
    """True only for a browser on the server itself, not for traffic relayed by a local proxy or tunnel."""
    if any(h in request.headers for h in ("x-forwarded-for", "x-forwarded-host", "forwarded", "cf-ray", "cf-connecting-ip", "x-real-ip")):
        return False
    host = client_ip(request)
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# Any method
_ADMIN_PREFIXES = ("/api/users", "/api/audit-log")
# Only when they change something
_ADMIN_WRITE_PREFIXES = (
    "/api/settings", "/api/system/", "/api/agents", "/api/internal/install/", "/api/cloud/profiles", "/api/ai/test",
)


def is_allowed(role: str, method: str, path: str) -> bool:
    if role == "admin":
        return True
    if any(path == p or path.startswith(p.rstrip("/") + "/") for p in _ADMIN_PREFIXES):
        return False
    if method in _READ_METHODS or path.startswith("/api/auth/"):
        return True
    if role != "analyst":
        return False
    if method == "DELETE" and path.startswith("/api/organizations/"):
        return False
    return not any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") for p in _ADMIN_WRITE_PREFIXES)


def apply_security_headers(request: Request, headers: Any, status: int) -> None:
    path = request.url.path
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "no-referrer")
    headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.scheme == "https":
        headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if path.startswith("/api/"):
        headers.setdefault("Cache-Control", "no-store")
        if path.startswith("/api/reports/") and headers.get("content-type", "").startswith("text/html"):
            headers["Content-Security-Policy"] = REPORT_CSP
    elif path not in ("/docs", "/redoc"):
        headers["Content-Security-Policy"] = SPA_CSP


def redact_url_credentials(url: Optional[str]) -> str:
    """socks5h://user:pass@host -> socks5h://***@host"""
    val = str(url or "")
    scheme, sep, rest = val.partition("://")
    if not sep or "@" not in rest:
        return val
    return f"{scheme}://***@{rest.rsplit('@', 1)[1]}"


def public_scan(scan: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Copy of a scan safe to return to the browser: proxy credentials never leave the server."""
    if not scan:
        return scan
    from backend.crypto import open_value

    cfg = dict(scan.get("config") or {})
    if cfg.get("proxy_url"):
        cfg["proxy_url"] = redact_url_credentials(open_value(cfg["proxy_url"]))
    return {**scan, "config": cfg}
