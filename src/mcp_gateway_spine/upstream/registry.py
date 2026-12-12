"""Federated upstream MCP server registry and deterministic namespacing."""

from __future__ import annotations

import asyncio
from urllib.parse import unquote

import mcp.types as types

from ..config import UpstreamServerConfig
from ..models import PromptSummary, ResourceSummary, ToolSummary, UpstreamSnapshot
from ..resilience.circuit_breaker import CircuitBreakerRegistry
from .connection import ManagedUpstreamConnection


class UpstreamRegistry:
    """Tracks upstream connections, namespaced tools/resources/prompts, and live diff reloads."""

    def __init__(
        self,
        circuit_breakers: CircuitBreakerRegistry,
        namespace_separator: str = "__",
    ) -> None:
        self._circuit_breakers = circuit_breakers
        self._separator = namespace_separator
        self._connections: dict[str, ManagedUpstreamConnection] = {}
        self._lock = asyncio.Lock()

    @property
    def separator(self) -> str:
        return self._separator

    def set_separator(self, separator: str) -> None:
        self._separator = separator

    async def start_all(self, configs: list[UpstreamServerConfig]) -> None:
        async with self._lock:
            for cfg in configs:
                breaker = self._circuit_breakers.get(cfg.name)
                conn = ManagedUpstreamConnection(cfg, breaker)
                self._connections[cfg.name] = conn
            conns = list(self._connections.values())

        await asyncio.gather(*(c.start(wait_ready_timeout=8.0) for c in conns))

    async def stop_all(self) -> None:
        async with self._lock:
            conns = list(self._connections.values())
        await asyncio.gather(*(c.stop() for c in conns))

    def get(self, name: str) -> ManagedUpstreamConnection | None:
        return self._connections.get(name)

    def get_by_namespace(self, namespace: str) -> ManagedUpstreamConnection | None:
        for conn in self._connections.values():
            if conn.namespace == namespace:
                return conn
        return None

    async def add_or_update(self, cfg: UpstreamServerConfig) -> ManagedUpstreamConnection:
        async with self._lock:
            existing = self._connections.get(cfg.name)
            if existing is not None:
                if existing.config == cfg:
                    return existing
                await existing.stop()

            breaker = self._circuit_breakers.get(cfg.name)
            conn = ManagedUpstreamConnection(cfg, breaker)
            self._connections[cfg.name] = conn

        await conn.start(wait_ready_timeout=8.0)
        return conn

    async def remove(self, name: str) -> bool:
        async with self._lock:
            conn = self._connections.pop(name, None)
        if conn is None:
            return False
        await conn.stop()
        self._circuit_breakers.remove(name)
        return True

    async def set_enabled(self, name: str, enabled: bool) -> UpstreamSnapshot | None:
        conn = self._connections.get(name)
        if conn is None:
            return None
        updated_cfg = conn.config.model_copy(update={"enabled": enabled})
        updated_conn = await self.add_or_update(updated_cfg)
        return updated_conn.snapshot()

    async def reconnect(self, name: str) -> UpstreamSnapshot | None:
        conn = self._connections.get(name)
        if conn is None:
            return None
        await conn.reconnect(wait_ready_timeout=8.0)
        return conn.snapshot()

    async def reconcile(self, configs: list[UpstreamServerConfig]) -> None:
        """Apply declarative upstream config diffs cleanly during hot-reload."""
        desired_by_name = {cfg.name: cfg for cfg in configs}
        existing_names = set(self._connections.keys())

        for removed in existing_names - set(desired_by_name.keys()):
            await self.remove(removed)

        for cfg in configs:
            await self.add_or_update(cfg)

    def snapshots(self) -> list[UpstreamSnapshot]:
        return [conn.snapshot() for conn in self._connections.values()]

    def list_configs(self) -> list[UpstreamServerConfig]:
        return [conn.config.model_copy(deep=True) for conn in self._connections.values()]

    def parse_namespaced_name(self, namespaced: str) -> tuple[ManagedUpstreamConnection, str] | None:
        """Resolve '{namespace}{sep}{original_name}' -> (connection, original_name)."""
        if self._separator in namespaced:
            namespace, original = namespaced.split(self._separator, 1)
            conn = self.get_by_namespace(namespace)
            if conn is not None:
                return conn, original
        return None

    def format_resource_uri(self, namespace: str, original_uri: str) -> str:
        return f"gateway://{namespace}/{original_uri}"

    def parse_resource_uri(self, uri: str) -> tuple[ManagedUpstreamConnection, str] | None:
        """Resolve 'gateway://{namespace}/{original_uri}' -> (connection, original_uri)."""
        prefix = "gateway://"
        if not uri.startswith(prefix):
            return None
        rest = uri[len(prefix) :]
        if "/" not in rest:
            return None
        namespace, original_uri = rest.split("/", 1)
        conn = self.get_by_namespace(unquote(namespace))
        if conn is None:
            return None
        return conn, original_uri

    def federated_tools(self) -> list[tuple[ManagedUpstreamConnection, types.Tool, types.Tool]]:
        """Return tuples of (connection, raw_tool, gateway_namespaced_tool)."""
        results: list[tuple[ManagedUpstreamConnection, types.Tool, types.Tool]] = []
        for conn in self._connections.values():
            if not conn.config.enabled:
                continue
            ns = conn.namespace
            for raw_tool in conn.tools:
                namespaced_name = f"{ns}{self._separator}{raw_tool.name}"
                desc_prefix = f"[{ns}] "
                desc = raw_tool.description or ""
                if not desc.startswith(desc_prefix):
                    desc = f"{desc_prefix}{desc}".strip()
                gw_tool = types.Tool(
                    name=namespaced_name,
                    title=raw_tool.title,
                    description=desc,
                    input_schema=raw_tool.input_schema,
                    execution=raw_tool.execution,
                    output_schema=raw_tool.output_schema,
                    icons=raw_tool.icons,
                    annotations=raw_tool.annotations,
                    meta={
                        **(raw_tool.meta or {}),
                        "gateway_server": conn.name,
                        "gateway_namespace": ns,
                        "original_name": raw_tool.name,
                    },
                )
                results.append((conn, raw_tool, gw_tool))
        return results

    def find_tool(self, namespaced_name: str) -> tuple[ManagedUpstreamConnection, types.Tool] | None:
        parsed = self.parse_namespaced_name(namespaced_name)
        if parsed is None:
            return None
        conn, original_name = parsed
        for raw_tool in conn.tools:
            if raw_tool.name == original_name:
                return conn, raw_tool
        return None

    def tool_summaries(self) -> list[ToolSummary]:
        summaries: list[ToolSummary] = []
        for conn, raw_tool, gw_tool in self.federated_tools():
            ann = raw_tool.annotations
            summaries.append(
                ToolSummary(
                    name=gw_tool.name,
                    original_name=raw_tool.name,
                    server=conn.name,
                    title=raw_tool.title,
                    description=raw_tool.description,
                    input_schema=dict(raw_tool.input_schema),
                    read_only=bool(ann and ann.read_only_hint),
                    destructive=bool(ann and ann.destructive_hint),
                    idempotent=bool(ann and ann.idempotent_hint),
                    open_world=bool(ann and ann.open_world_hint),
                )
            )
        return summaries

    def federated_resources(self) -> list[types.Resource]:
        resources: list[types.Resource] = []
        for conn in self._connections.values():
            if not conn.config.enabled:
                continue
            ns = conn.namespace
            for raw in conn.resources:
                resources.append(
                    types.Resource(
                        name=f"{ns}{self._separator}{raw.name}",
                        title=raw.title,
                        uri=self.format_resource_uri(ns, str(raw.uri)),
                        description=f"[{ns}] {raw.description or ''}".strip(),
                        mime_type=raw.mime_type,
                        size=raw.size,
                        icons=raw.icons,
                        annotations=raw.annotations,
                        meta={
                            **(raw.meta or {}),
                            "gateway_server": conn.name,
                            "original_uri": str(raw.uri),
                        },
                    )
                )
        return resources

    def federated_resource_templates(self) -> list[types.ResourceTemplate]:
        templates: list[types.ResourceTemplate] = []
        for conn in self._connections.values():
            if not conn.config.enabled:
                continue
            ns = conn.namespace
            for raw in conn.resource_templates:
                templates.append(
                    types.ResourceTemplate(
                        name=f"{ns}{self._separator}{raw.name}",
                        title=raw.title,
                        uri_template=self.format_resource_uri(ns, raw.uri_template),
                        description=f"[{ns}] {raw.description or ''}".strip(),
                        mime_type=raw.mime_type,
                        icons=raw.icons,
                        annotations=raw.annotations,
                        meta={
                            **(raw.meta or {}),
                            "gateway_server": conn.name,
                            "original_uri_template": raw.uri_template,
                        },
                    )
                )
        return templates

    def resource_summaries(self) -> list[ResourceSummary]:
        items: list[ResourceSummary] = []
        for conn in self._connections.values():
            if not conn.config.enabled:
                continue
            ns = conn.namespace
            for raw in conn.resources:
                items.append(
                    ResourceSummary(
                        uri=self.format_resource_uri(ns, str(raw.uri)),
                        original_uri=str(raw.uri),
                        server=conn.name,
                        name=raw.name,
                        title=raw.title,
                        description=raw.description,
                        mime_type=raw.mime_type,
                        is_template=False,
                    )
                )
            for tpl in conn.resource_templates:
                items.append(
                    ResourceSummary(
                        uri=self.format_resource_uri(ns, tpl.uri_template),
                        original_uri=tpl.uri_template,
                        server=conn.name,
                        name=tpl.name,
                        title=tpl.title,
                        description=tpl.description,
                        mime_type=tpl.mime_type,
                        is_template=True,
                    )
                )
        return items

    def federated_prompts(self) -> list[types.Prompt]:
        prompts: list[types.Prompt] = []
        for conn in self._connections.values():
            if not conn.config.enabled:
                continue
            ns = conn.namespace
            for raw in conn.prompts:
                prompts.append(
                    types.Prompt(
                        name=f"{ns}{self._separator}{raw.name}",
                        title=raw.title,
                        description=f"[{ns}] {raw.description or ''}".strip(),
                        arguments=raw.arguments,
                        icons=raw.icons,
                        meta={
                            **(raw.meta or {}),
                            "gateway_server": conn.name,
                            "original_name": raw.name,
                        },
                    )
                )
        return prompts

    def prompt_summaries(self) -> list[PromptSummary]:
        items: list[PromptSummary] = []
        for conn in self._connections.values():
            if not conn.config.enabled:
                continue
            ns = conn.namespace
            for raw in conn.prompts:
                items.append(
                    PromptSummary(
                        name=f"{ns}{self._separator}{raw.name}",
                        original_name=raw.name,
                        server=conn.name,
                        title=raw.title,
                        description=raw.description,
                        arguments=[
                            arg.model_dump(exclude_none=True) for arg in (raw.arguments or [])
                        ],
                    )
                )
        return items
