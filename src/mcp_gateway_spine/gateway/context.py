"""Per-request correlation, client identity, and trace context propagation."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Awaitable, Callable
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class RequestContext:
    """Identity and correlation metadata for an inbound MCP request."""

    client_id: str = "anonymous"
    correlation_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    traceparent: str | None = None
    transport: str = "streamable_http"
    remote_addr: str | None = None


_REQUEST_CONTEXT: ContextVar[RequestContext | None] = ContextVar(
    "mcp_gateway_request_context", default=None
)


def get_request_context() -> RequestContext:
    """Return the active RequestContext or a default context if unset."""
    ctx = _REQUEST_CONTEXT.get()
    if ctx is not None:
        return ctx
    return RequestContext()


def set_request_context(ctx: RequestContext) -> Token[RequestContext | None]:
    """Bind a RequestContext to the current async execution context."""
    return _REQUEST_CONTEXT.set(ctx)


def reset_request_context(token: Token[RequestContext | None]) -> None:
    """Restore previous RequestContext binding."""
    _REQUEST_CONTEXT.reset(token)


class GatewayHTTPContextMiddleware:
    """ASGI wrapper around StreamableHTTPASGIApp that populates RequestContext from headers."""

    def __init__(self, inner_app: Callable[[Any, Any, Any], Awaitable[None]]) -> None:
        self._inner_app = inner_app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._inner_app(scope, receive, send)
            return

        headers: dict[str, str] = {}
        for raw_key, raw_val in scope.get("headers", ()):
            headers[raw_key.decode("latin-1").lower()] = raw_val.decode("latin-1")

        client_tuple = scope.get("client")
        remote_addr = f"{client_tuple[0]}:{client_tuple[1]}" if client_tuple else None

        client_id = headers.get("x-client-id", "").strip()
        if not client_id:
            api_key = headers.get("x-api-key", "").strip()
            if api_key:
                digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:8]
                client_id = f"key-{digest}"
        if not client_id:
            auth = headers.get("authorization", "").strip()
            if auth.lower().startswith("bearer "):
                token_val = auth[7:].strip()
                if token_val:
                    digest = hashlib.sha256(token_val.encode("utf-8")).hexdigest()[:8]
                    client_id = f"bearer-{digest}"
        if not client_id:
            client_id = client_tuple[0] if client_tuple else "anonymous"

        correlation_id = headers.get("x-request-id", "").strip() or uuid.uuid4().hex[:16]
        traceparent = headers.get("traceparent", "").strip() or None

        ctx = RequestContext(
            client_id=client_id,
            correlation_id=correlation_id,
            traceparent=traceparent,
            transport="streamable_http",
            remote_addr=remote_addr,
        )
        token = set_request_context(ctx)
        try:
            await self._inner_app(scope, receive, send)
        finally:
            reset_request_context(token)
