"""Single-task supervised upstream MCP client connections."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import tempfile
import time
from collections import deque
from datetime import datetime
from typing import Any

import mcp.types as types
from mcp.client.session import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from ..config import UpstreamServerConfig
from ..models import ServerStatus, TransportType, UpstreamSnapshot, utc_now
from ..resilience.circuit_breaker import CircuitBreaker

logger = logging.getLogger(__name__)


class UpstreamNotReadyError(RuntimeError):
    """Raised when an upstream connection is disabled or not currently connected."""


class ManagedUpstreamConnection:
    """Manages a persistent MCP client connection inside a dedicated AnyIO-safe task."""

    def __init__(self, config: UpstreamServerConfig, circuit_breaker: CircuitBreaker) -> None:
        self.config = config
        self.circuit_breaker = circuit_breaker

        self._status: ServerStatus = (
            ServerStatus.STARTING if config.enabled else ServerStatus.DISABLED
        )
        self._session: ClientSession | None = None
        self._runner_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._ready_event = asyncio.Event()

        self._tools: list[types.Tool] = []
        self._resources: list[types.Resource] = []
        self._resource_templates: list[types.ResourceTemplate] = []
        self._prompts: list[types.Prompt] = []

        self._last_ping_ms: float | None = None
        self._restart_count: int = 0
        self._consecutive_failures: int = 0
        self._last_error: str | None = None
        self._connected_at: datetime | None = None
        self._stderr_lines: deque[str] = deque(maxlen=40)
        self._errlog_file: Any = None
        self._errlog_read_pos: int = 0

    @property
    def name(self) -> str:
        return self.config.name

    @property
    def namespace(self) -> str:
        return self.config.effective_namespace()

    @property
    def status(self) -> ServerStatus:
        return self._status

    @property
    def tools(self) -> list[types.Tool]:
        return list(self._tools)

    @property
    def resources(self) -> list[types.Resource]:
        return list(self._resources)

    @property
    def resource_templates(self) -> list[types.ResourceTemplate]:
        return list(self._resource_templates)

    @property
    def prompts(self) -> list[types.Prompt]:
        return list(self._prompts)

    async def start(self, wait_ready_timeout: float = 10.0) -> None:
        """Start the dedicated supervision task if enabled."""
        if not self.config.enabled:
            self._status = ServerStatus.DISABLED
            return
        if self._runner_task is not None and not self._runner_task.done():
            return
        self._stop_event.clear()
        self._ready_event.clear()
        self._status = ServerStatus.STARTING
        self._runner_task = asyncio.create_task(
            self._supervise_loop(),
            name=f"upstream-{self.config.name}",
        )
        if wait_ready_timeout > 0:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._ready_event.wait(), timeout=wait_ready_timeout)

    async def stop(self) -> None:
        """Signal the supervision loop to wind down and await clean exit."""
        self._stop_event.set()
        if self._runner_task is not None:
            try:
                await asyncio.wait_for(self._runner_task, timeout=6.0)
            except TimeoutError:
                self._runner_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await self._runner_task
            finally:
                self._runner_task = None
        self._session = None
        self._status = ServerStatus.DISABLED if not self.config.enabled else ServerStatus.DISCONNECTED

    async def reconnect(self, wait_ready_timeout: float = 10.0) -> None:
        """Restart the upstream connection cleanly."""
        await self.stop()
        self._last_error = None
        self._consecutive_failures = 0
        await self.start(wait_ready_timeout=wait_ready_timeout)

    def _drain_errlog(self) -> None:
        if self._errlog_file is None:
            return
        try:
            self._errlog_file.flush()
            self._errlog_file.seek(self._errlog_read_pos)
            chunk = self._errlog_file.read()
            self._errlog_read_pos = self._errlog_file.tell()
            if chunk:
                for line in chunk.splitlines():
                    stripped = line.strip()
                    if stripped:
                        self._stderr_lines.append(stripped)
        except Exception:
            pass

    async def _supervise_loop(self) -> None:
        backoff = self.config.restart_backoff_initial_seconds
        first_attempt = True
        while not self._stop_event.is_set() and self.config.enabled:
            if not first_attempt:
                self._restart_count += 1
            first_attempt = False

            try:
                await self._run_session()
                backoff = self.config.restart_backoff_initial_seconds
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._consecutive_failures += 1
                self._last_error = f"{type(exc).__name__}: {exc}"
                self._status = ServerStatus.DISCONNECTED
                logger.warning(
                    "Upstream '%s' disconnected (%s): %s",
                    self.config.name,
                    self.config.transport.value,
                    self._last_error,
                )
            finally:
                self._drain_errlog()
                if self._errlog_file is not None:
                    with contextlib.suppress(Exception):
                        self._errlog_file.close()
                    self._errlog_file = None
                    self._errlog_read_pos = 0
                self._session = None

            if self._stop_event.is_set() or not self.config.enabled:
                break

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                break
            except TimeoutError:
                backoff = min(self.config.restart_backoff_max_seconds, backoff * 2.0)

        self._status = ServerStatus.DISABLED if not self.config.enabled else ServerStatus.DISCONNECTED

    async def _run_session(self) -> None:
        self._status = ServerStatus.STARTING
        transport = self.config.transport

        if transport == TransportType.STDIO:
            assert self.config.command is not None
            merged_env = {**os.environ, **self.config.env}
            params = StdioServerParameters(
                command=self.config.command,
                args=self.config.args,
                env=merged_env,
                cwd=self.config.cwd,
            )
            self._errlog_file = tempfile.TemporaryFile(
                mode="w+", encoding="utf-8", errors="replace"
            )
            self._errlog_read_pos = 0
            async with stdio_client(params, errlog=self._errlog_file) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await self._drive_connected_session(session)

        elif transport == TransportType.STREAMABLE_HTTP:
            assert self.config.url is not None
            async with create_mcp_http_client(
                headers=self.config.headers or None
            ) as http_client:
                async with streamable_http_client(
                    self.config.url, http_client=http_client
                ) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await self._drive_connected_session(session)

        elif transport == TransportType.SSE:
            assert self.config.url is not None
            async with sse_client(
                self.config.url,
                headers=self.config.headers or None,
            ) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await self._drive_connected_session(session)

        else:
            raise ValueError(f"Unsupported transport: {transport}")

    async def _drive_connected_session(self, session: ClientSession) -> None:
        init_result = await asyncio.wait_for(
            session.initialize(), timeout=self.config.timeout_seconds
        )
        self._session = session
        await self._discover_capabilities(session, init_result)
        self._status = ServerStatus.CONNECTED
        self._connected_at = utc_now()
        self._consecutive_failures = 0
        self._last_error = None
        self._ready_event.set()
        self._drain_errlog()
        logger.info(
            "Connected upstream '%s' (%s): %d tools, %d resources, %d prompts",
            self.config.name,
            self.config.transport.value,
            len(self._tools),
            len(self._resources) + len(self._resource_templates),
            len(self._prompts),
        )

        while not self._stop_event.is_set() and self.config.enabled:
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self.config.health_check_interval_seconds,
                )
                break
            except TimeoutError:
                await self._health_ping(session)
                self._drain_errlog()

    async def _discover_capabilities(
        self, session: ClientSession, init_result: types.InitializeResult
    ) -> None:
        caps = init_result.capabilities

        if caps is None or caps.tools is not None:
            try:
                tools_res = await asyncio.wait_for(
                    session.list_tools(), timeout=self.config.timeout_seconds
                )
                self._tools = list(tools_res.tools)
            except Exception as exc:
                logger.debug("Upstream '%s' list_tools failed: %s", self.config.name, exc)
                self._tools = []
        else:
            self._tools = []

        if caps is None or caps.resources is not None:
            try:
                res_list = await asyncio.wait_for(
                    session.list_resources(), timeout=self.config.timeout_seconds
                )
                self._resources = list(res_list.resources)
            except Exception as exc:
                logger.debug("Upstream '%s' list_resources failed: %s", self.config.name, exc)
                self._resources = []
            try:
                tpl_list = await asyncio.wait_for(
                    session.list_resource_templates(), timeout=self.config.timeout_seconds
                )
                self._resource_templates = list(tpl_list.resource_templates)
            except Exception:
                self._resource_templates = []
        else:
            self._resources = []
            self._resource_templates = []

        if caps is None or caps.prompts is not None:
            try:
                prompts_res = await asyncio.wait_for(
                    session.list_prompts(), timeout=self.config.timeout_seconds
                )
                self._prompts = list(prompts_res.prompts)
            except Exception as exc:
                logger.debug("Upstream '%s' list_prompts failed: %s", self.config.name, exc)
                self._prompts = []
        else:
            self._prompts = []

    async def _health_ping(self, session: ClientSession) -> None:
        started = time.perf_counter()
        try:
            await asyncio.wait_for(
                session.send_ping(),
                timeout=min(5.0, self.config.timeout_seconds),
            )
            self._last_ping_ms = round((time.perf_counter() - started) * 1000.0, 2)
            self._status = ServerStatus.CONNECTED
            self._consecutive_failures = 0
        except Exception as exc:
            self._consecutive_failures += 1
            self._last_error = f"Health ping failed: {exc}"
            self._status = ServerStatus.DEGRADED
            if self._consecutive_failures >= 3:
                raise RuntimeError(self._last_error) from exc

    def _require_session(self) -> ClientSession:
        if not self.config.enabled:
            raise UpstreamNotReadyError(f"Upstream '{self.config.name}' is disabled")
        if self._session is None or self._status == ServerStatus.DISCONNECTED:
            raise UpstreamNotReadyError(
                f"Upstream '{self.config.name}' is not connected (status={self._status.value})"
            )
        return self._session

    async def refresh_capabilities(self) -> None:
        session = self._require_session()
        tools_res = await asyncio.wait_for(
            session.list_tools(), timeout=self.config.timeout_seconds
        )
        self._tools = list(tools_res.tools)

    async def call_tool(
        self, tool_name: str, arguments: dict[str, Any] | None = None
    ) -> types.CallToolResult:
        session = self._require_session()
        result = await asyncio.wait_for(
            session.call_tool(tool_name, arguments=arguments or {}),
            timeout=self.config.timeout_seconds,
        )
        if not isinstance(result, types.CallToolResult):
            raise RuntimeError(f"Unexpected tool result type from '{self.config.name}'")
        return result

    async def read_resource(self, uri: str) -> types.ReadResourceResult:
        session = self._require_session()
        result = await asyncio.wait_for(
            session.read_resource(uri),
            timeout=self.config.timeout_seconds,
        )
        if not isinstance(result, types.ReadResourceResult):
            raise RuntimeError(f"Unexpected resource result type from '{self.config.name}'")
        return result

    async def get_prompt(
        self, name: str, arguments: dict[str, str] | None = None
    ) -> types.GetPromptResult:
        session = self._require_session()
        result = await asyncio.wait_for(
            session.get_prompt(name, arguments=arguments),
            timeout=self.config.timeout_seconds,
        )
        if not isinstance(result, types.GetPromptResult):
            raise RuntimeError(f"Unexpected prompt result type from '{self.config.name}'")
        return result

    def snapshot(self) -> UpstreamSnapshot:
        """Build a live telemetry snapshot of this upstream server."""
        self._drain_errlog()
        return UpstreamSnapshot(
            name=self.config.name,
            namespace=self.namespace,
            transport=self.config.transport,
            enabled=self.config.enabled,
            status=self._status,
            description=self.config.description,
            target=self.config.target_summary(),
            tags=list(self.config.tags),
            tool_count=len(self._tools),
            resource_count=len(self._resources) + len(self._resource_templates),
            prompt_count=len(self._prompts),
            last_ping_ms=self._last_ping_ms,
            restart_count=self._restart_count,
            consecutive_failures=self._consecutive_failures,
            last_error=self._last_error,
            connected_at=self._connected_at,
            stderr_tail=list(self._stderr_lines),
            circuit=self.circuit_breaker.snapshot(),
        )
