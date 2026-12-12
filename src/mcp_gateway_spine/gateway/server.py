"""MCP SDK v2 low-level Server wiring and optional stdio bridge."""

from __future__ import annotations

from typing import Any

import mcp.types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from .context import RequestContext, reset_request_context, set_request_context
from .pipeline import GatewayPipeline


def create_mcp_server(pipeline: GatewayPipeline) -> Server[Any]:
    """Create the federated MCP v2 low-level Server backed by GatewayPipeline."""

    async def on_list_tools(
        ctx: ServerRequestContext[Any],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return await pipeline.list_tools()

    async def on_call_tool(
        ctx: ServerRequestContext[Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        result, _ = await pipeline.call_tool_with_audit(
            params.name,
            dict(params.arguments) if params.arguments is not None else None,
        )
        return result

    async def on_list_resources(
        ctx: ServerRequestContext[Any],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListResourcesResult:
        return await pipeline.list_resources()

    async def on_list_resource_templates(
        ctx: ServerRequestContext[Any],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListResourceTemplatesResult:
        return await pipeline.list_resource_templates()

    async def on_read_resource(
        ctx: ServerRequestContext[Any],
        params: types.ReadResourceRequestParams,
    ) -> types.ReadResourceResult:
        return await pipeline.read_resource(str(params.uri))

    async def on_list_prompts(
        ctx: ServerRequestContext[Any],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListPromptsResult:
        return await pipeline.list_prompts()

    async def on_get_prompt(
        ctx: ServerRequestContext[Any],
        params: types.GetPromptRequestParams,
    ) -> types.GetPromptResult:
        return await pipeline.get_prompt(
            params.name,
            dict(params.arguments) if params.arguments is not None else None,
        )

    def get_tool_input_schema(name: str) -> dict[str, Any] | None:
        found = pipeline.registry.find_tool(name)
        if found is None:
            return None
        return dict(found[1].input_schema)

    return Server(
        pipeline.config.server.name,
        version=pipeline.config.server.version,
        description="Federated AI Gateway Spine for MCP Connections",
        get_tool_input_schema=get_tool_input_schema,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        on_list_resources=on_list_resources,
        on_list_resource_templates=on_list_resource_templates,
        on_read_resource=on_read_resource,
        on_list_prompts=on_list_prompts,
        on_get_prompt=on_get_prompt,
    )


async def run_stdio_gateway(pipeline: GatewayPipeline) -> None:
    """Expose the Gateway Spine over stdio for local stdio-only MCP clients."""
    mcp_server = create_mcp_server(pipeline)
    await pipeline.registry.start_all(pipeline.config.upstreams)
    token = set_request_context(RequestContext(client_id="stdio-local", transport="stdio"))
    try:
        async with stdio_server() as (read_stream, write_stream):
            await mcp_server.run(
                read_stream,
                write_stream,
                mcp_server.create_initialization_options(),
            )
    finally:
        reset_request_context(token)
        await pipeline.registry.stop_all()
        pipeline.telemetry.shutdown()
