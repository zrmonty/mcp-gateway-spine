"""FastAPI application assembly: MCP Streamable HTTP spine + Control Plane API & UI."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from mcp.server.streamable_http_manager import (
    StreamableHTTPASGIApp,
    StreamableHTTPSessionManager,
)
from mcp.server.transport_security import TransportSecuritySettings
from starlette.routing import Route

from ..config import GatewayConfig
from ..gateway.context import GatewayHTTPContextMiddleware
from ..gateway.pipeline import GatewayPipeline
from ..gateway.server import create_mcp_server
from ..hot_reload import ConfigReloader
from ..models import ServerStatus
from .routes import build_control_plane_router

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    config: GatewayConfig,
    *,
    config_path: Path | None = None,
    enable_hot_reload: bool = True,
) -> FastAPI:
    """Create the unified ASGI application hosting MCP /mcp, /api/*, /metrics, and the Web UI."""
    resolved_path = config_path.resolve() if config_path is not None else None
    pipeline = GatewayPipeline.from_config(
        config,
        config_path=str(resolved_path) if resolved_path else None,
    )
    mcp_server = create_mcp_server(pipeline)

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=config.server.dns_rebinding_protection,
        allowed_hosts=list(config.server.allowed_hosts),
        allowed_origins=list(config.server.allowed_origins),
    )
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        stateless=False,
        json_response=False,
        security_settings=transport_security,
    )
    gateway_asgi_app = GatewayHTTPContextMiddleware(StreamableHTTPASGIApp(session_manager))

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await pipeline.registry.start_all(pipeline.config.upstreams)
        reloader: ConfigReloader | None = None
        if resolved_path is not None and enable_hot_reload:
            reloader = ConfigReloader(resolved_path, pipeline.apply_config)
            pipeline.reloader = reloader
            await reloader.start()

        try:
            async with session_manager.run():
                yield
        finally:
            if reloader is not None:
                await reloader.stop()
            await pipeline.registry.stop_all()
            pipeline.telemetry.shutdown()

    app = FastAPI(
        title=config.server.name,
        version=config.server.version,
        description="AI Gateway Spine for Federated MCP Connections",
        lifespan=lifespan,
    )
    app.state.pipeline = pipeline

    # Register MCP Streamable HTTP endpoint before static routes
    mcp_path = config.server.mcp_path if config.server.mcp_path.startswith("/") else f"/{config.server.mcp_path}"
    app.router.routes.append(
        Route(mcp_path, endpoint=gateway_asgi_app, name="mcp_streamable_http")
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "gateway": pipeline.config.server.name,
            "version": pipeline.config.server.version,
        }

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        upstreams = pipeline.registry.snapshots()
        enabled = [u for u in upstreams if u.enabled]
        connected = [u for u in enabled if u.status == ServerStatus.CONNECTED]
        is_ready = len(enabled) == 0 or len(connected) > 0
        payload = {
            "ready": is_ready,
            "enabled_upstreams": len(enabled),
            "connected_upstreams": len(connected),
        }
        return JSONResponse(payload, status_code=200 if is_ready else 503)

    @app.get("/metrics")
    async def prometheus_metrics() -> PlainTextResponse:
        body = pipeline.metrics.render_prometheus(pipeline.registry.snapshots())
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8")

    app.include_router(build_control_plane_router(pipeline))

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="control-plane-static")

        @app.get("/", include_in_schema=False)
        async def serve_ui_index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app
