"""Shared test fixtures: ephemeral ports, background ASGI server runner, and advisory demo servers."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest
import uvicorn

from mcp_gateway_spine.config import (
    CircuitBreakerConfig,
    GatewayConfig,
    RateLimitBucketConfig,
    RateLimitConfig,
    ResilienceConfig,
    ServerConfig,
    UpstreamServerConfig,
)
from mcp_gateway_spine.demo_servers.orion_http_server import create_orion_app
from mcp_gateway_spine.demo_servers.zocks_http_server import create_zocks_app
from mcp_gateway_spine.models import TransportType


def find_free_port() -> int:
    """Bind an ephemeral localhost port and return it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class BackgroundUvicornServer:
    """Runs an ASGI app inside an isolated thread + event loop for real HTTP E2E tests."""

    def __init__(self, app: Any, host: str = "127.0.0.1", port: int | None = None) -> None:
        self.host = host
        self.port = port or find_free_port()
        self._config = uvicorn.Config(app, host=self.host, port=self.port, log_level="warning")
        self._server = uvicorn.Server(self._config)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        asyncio.run(self._server.serve())

    def start(self, timeout: float = 12.0) -> None:
        self._thread.start()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._server.started:
                return
            if not self._thread.is_alive():
                raise RuntimeError("Background uvicorn server exited prematurely")
            time.sleep(0.05)
        raise TimeoutError(f"Uvicorn did not start on {self.host}:{self.port} within {timeout}s")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=8.0)

    def __enter__(self) -> BackgroundUvicornServer:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()


@pytest.fixture
def orion_http_url() -> Iterator[str]:
    """Start the bundled Orion Streamable HTTP demo server on a free port."""
    app = create_orion_app()
    with BackgroundUvicornServer(app) as srv:
        yield f"http://{srv.host}:{srv.port}/mcp"


@pytest.fixture
def zocks_http_url() -> Iterator[str]:
    """Start the bundled Zocks Streamable HTTP demo server on a free port."""
    app = create_zocks_app()
    with BackgroundUvicornServer(app) as srv:
        yield f"http://{srv.host}:{srv.port}/mcp"


def make_test_gateway_config(
    *,
    orion_url: str | None = None,
    zocks_url: str | None = None,
    port: int = 8080,
    client_rpm: float = 300.0,
    client_burst: int = 50,
    failure_threshold: int = 3,
    recovery_timeout_seconds: float = 15.0,
) -> GatewayConfig:
    """Build a deterministic GatewayConfig pointing at Salesforce, Orion, and Zocks servers."""
    upstreams: list[UpstreamServerConfig] = [
        UpstreamServerConfig(
            name="salesforce",
            namespace="salesforce",
            transport=TransportType.STDIO,
            enabled=True,
            command=sys.executable,
            args=["-m", "mcp_gateway_spine.demo_servers.salesforce_stdio_server"],
            timeout_seconds=10.0,
            health_check_interval_seconds=60.0,
        )
    ]
    if orion_url is not None:
        upstreams.append(
            UpstreamServerConfig(
                name="orion",
                namespace="orion",
                transport=TransportType.STREAMABLE_HTTP,
                enabled=True,
                url=orion_url,
                timeout_seconds=10.0,
                health_check_interval_seconds=60.0,
            )
        )
    if zocks_url is not None:
        upstreams.append(
            UpstreamServerConfig(
                name="zocks",
                namespace="zocks",
                transport=TransportType.STREAMABLE_HTTP,
                enabled=True,
                url=zocks_url,
                timeout_seconds=10.0,
                health_check_interval_seconds=60.0,
            )
        )
    return GatewayConfig(
        server=ServerConfig(port=port, dns_rebinding_protection=False),
        upstreams=upstreams,
        resilience=ResilienceConfig(
            rate_limits=RateLimitConfig(
                enabled=True,
                global_limit=RateLimitBucketConfig(requests_per_minute=1000.0, burst=200),
                per_client=RateLimitBucketConfig(
                    requests_per_minute=client_rpm, burst=client_burst
                ),
                per_server=RateLimitBucketConfig(requests_per_minute=1000.0, burst=200),
            ),
            circuit_breaker=CircuitBreakerConfig(
                enabled=True,
                failure_threshold=failure_threshold,
                recovery_timeout_seconds=recovery_timeout_seconds,
                half_open_max_calls=1,
                trip_on_tool_error=True,
            ),
        ),
    )


def wait_until_connected(client: Any, names: list[str], timeout: float = 12.0) -> None:
    """Poll /api/servers until all specified upstreams report 'connected'."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get("/api/servers")
        if resp.status_code == 200:
            by_name = {s["name"]: s["status"] for s in resp.json()}
            if all(by_name.get(n) == "connected" for n in names):
                return
        time.sleep(0.1)
    with contextlib.suppress(Exception):
        detail = client.get("/api/servers").json()
        raise TimeoutError(f"Upstreams {names} not connected within {timeout}s: {detail}")
    raise TimeoutError(f"Upstreams {names} not connected within {timeout}s")
