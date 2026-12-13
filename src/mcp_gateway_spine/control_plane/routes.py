"""Control Plane REST and SSE endpoints for managing the MCP Gateway Spine."""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Annotated, Any

import mcp.types as types
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from ..config import (
    GuardrailsConfig,
    ManifestLockConfig,
    OPAConfig,
    PolicyConfig,
    PresidioConfig,
    PromptGuardConfig,
    ResilienceConfig,
    UpstreamServerConfig,
    load_config,
    save_config,
)
from ..gateway.context import RequestContext
from ..gateway.pipeline import GatewayPipeline
from ..guardrails.opa import OPAEvaluationResult
from ..guardrails.presidio import ALL_PRESIDIO_ENTITIES
from ..models import (
    AuditChainVerification,
    AuditEvent,
    AuditStatus,
    CircuitBreakerSnapshot,
    GatewayMetricsSnapshot,
    IPIScanSummary,
    ManifestSnapshot,
    PolicyDecision,
    RedactionFinding,
    SpanSnapshot,
    TopologySnapshot,
    UpstreamSnapshot,
)


class PlaygroundInvokeRequest(BaseModel):
    """Payload to invoke a federated tool through the live gateway spine."""

    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    client_id: str = "control-plane-ui"


class PlaygroundInvokeResponse(BaseModel):
    """Tool execution response paired with the generated audit event."""

    tool_name: str
    is_error: bool
    content: list[dict[str, Any]]
    structured_content: dict[str, Any] | None = None
    audit_event: AuditEvent


class PolicySimulateRequest(BaseModel):
    """Dry-run policy evaluation request."""

    method: str = "tools/call"
    client_id: str = "advisor-copilot"
    server: str = "orion"
    tool_name: str
    arguments: dict[str, Any] | None = None
    destructive_hint: bool | None = None


class GuardrailsTestRequest(BaseModel):
    """Test payload redaction against current guardrail rules."""

    text: str | None = None
    payload: Any = None
    direction: str = "output"


class GuardrailsTestResponse(BaseModel):
    """Redaction sandbox response."""

    redacted: Any
    findings: list[RedactionFinding]
    redaction_count: int


class TripCircuitRequest(BaseModel):
    """Optional reason when manually tripping a circuit breaker."""

    reason: str = "Manually tripped via Control Plane"


class OPAUpdateRequest(BaseModel):
    """Request to update OPA Rego configuration and optionally persist policy file."""

    config: OPAConfig
    persist_file: bool = False


class OPAEvaluateRequest(BaseModel):
    """Direct OPA Rego policy evaluation request for sandbox testing."""

    input: dict[str, Any] = Field(default_factory=dict)
    rego_source: str | None = None
    data: dict[str, Any] | None = None


class ManifestPinRequest(BaseModel):
    """Request to compute and pin SHA-256 digests for all active tools."""

    enforce: bool = False
    write_lockfile: bool = False


class IPITestRequest(BaseModel):
    """Test payload against deterministic Indirect Prompt Injection guardrails."""

    text: str
    source: str = "zocks"
    apply_framing: bool = True


class IPITestResponse(BaseModel):
    """Sanitized IPI output and detection metadata."""

    sanitized: str
    summary: IPIScanSummary


def build_control_plane_router(pipeline: GatewayPipeline) -> APIRouter:
    """Create the /api router bound to a GatewayPipeline instance."""
    router = APIRouter(prefix="/api", tags=["control-plane"])

    @router.get("/topology", response_model=TopologySnapshot)
    async def get_topology() -> TopologySnapshot:
        return pipeline.topology_snapshot()

    @router.get("/servers", response_model=list[UpstreamSnapshot])
    async def list_servers() -> list[UpstreamSnapshot]:
        return pipeline.registry.snapshots()

    @router.post("/servers", response_model=UpstreamSnapshot, status_code=201)
    async def create_or_register_server(cfg: UpstreamServerConfig) -> UpstreamSnapshot:
        if pipeline.registry.get(cfg.name) is not None:
            raise HTTPException(
                status_code=409,
                detail=f"Upstream server '{cfg.name}' already exists; use PUT to update.",
            )
        conn = await pipeline.registry.add_or_update(cfg)
        return conn.snapshot()

    @router.put("/servers/{name}", response_model=UpstreamSnapshot)
    async def update_server(name: str, cfg: UpstreamServerConfig) -> UpstreamSnapshot:
        if cfg.name != name:
            cfg = cfg.model_copy(update={"name": name})
        conn = await pipeline.registry.add_or_update(cfg)
        return conn.snapshot()

    @router.delete("/servers/{name}")
    async def delete_server(name: str) -> dict[str, Any]:
        removed = await pipeline.registry.remove(name)
        if not removed:
            raise HTTPException(status_code=404, detail=f"Upstream '{name}' not found")
        return {"deleted": name}

    @router.post("/servers/{name}/enable", response_model=UpstreamSnapshot)
    async def enable_server(name: str) -> UpstreamSnapshot:
        snap = await pipeline.registry.set_enabled(name, True)
        if snap is None:
            raise HTTPException(status_code=404, detail=f"Upstream '{name}' not found")
        return snap

    @router.post("/servers/{name}/disable", response_model=UpstreamSnapshot)
    async def disable_server(name: str) -> UpstreamSnapshot:
        snap = await pipeline.registry.set_enabled(name, False)
        if snap is None:
            raise HTTPException(status_code=404, detail=f"Upstream '{name}' not found")
        return snap

    @router.post("/servers/{name}/reconnect", response_model=UpstreamSnapshot)
    async def reconnect_server(name: str) -> UpstreamSnapshot:
        snap = await pipeline.registry.reconnect(name)
        if snap is None:
            raise HTTPException(status_code=404, detail=f"Upstream '{name}' not found")
        return snap

    @router.post("/servers/{name}/circuit/reset", response_model=CircuitBreakerSnapshot)
    async def reset_circuit(name: str) -> CircuitBreakerSnapshot:
        if pipeline.registry.get(name) is None:
            raise HTTPException(status_code=404, detail=f"Upstream '{name}' not found")
        breaker = pipeline.circuit_breakers.get(name)
        breaker.reset()
        return breaker.snapshot()

    @router.post("/servers/{name}/circuit/trip", response_model=CircuitBreakerSnapshot)
    async def trip_circuit(
        name: str, body: TripCircuitRequest | None = None
    ) -> CircuitBreakerSnapshot:
        if pipeline.registry.get(name) is None:
            raise HTTPException(status_code=404, detail=f"Upstream '{name}' not found")
        breaker = pipeline.circuit_breakers.get(name)
        breaker.force_open(body.reason if body else "Manually tripped via Control Plane")
        return breaker.snapshot()

    @router.get("/catalog")
    async def get_catalog() -> dict[str, Any]:
        return {
            "tools": [t.model_dump(mode="json") for t in pipeline.tool_summaries()],
            "resources": [r.model_dump(mode="json") for r in pipeline.registry.resource_summaries()],
            "prompts": [p.model_dump(mode="json") for p in pipeline.registry.prompt_summaries()],
        }

    @router.get("/manifest", response_model=ManifestSnapshot)
    async def get_manifest() -> ManifestSnapshot:
        return pipeline.manifest_snapshot()

    @router.post("/manifest/pin", response_model=ManifestSnapshot)
    async def pin_manifest(req: ManifestPinRequest | None = None) -> ManifestSnapshot:
        payload = req or ManifestPinRequest()
        return pipeline.pin_manifest(enforce=payload.enforce, write_lockfile=payload.write_lockfile)

    @router.put("/manifest/config", response_model=ManifestSnapshot)
    async def update_manifest_config(cfg: ManifestLockConfig) -> ManifestSnapshot:
        return pipeline.update_manifest_config(cfg)

    @router.post("/playground/invoke", response_model=PlaygroundInvokeResponse)
    async def invoke_playground(req: PlaygroundInvokeRequest) -> PlaygroundInvokeResponse:
        ctx = RequestContext(client_id=req.client_id.strip() or "control-plane-ui", transport="playground")
        result, event = await pipeline.call_tool_with_audit(
            req.tool_name,
            req.arguments,
            ctx=ctx,
        )
        serialized_content = [
            block.model_dump(by_alias=True, exclude_none=True) for block in result.content
        ]
        return PlaygroundInvokeResponse(
            tool_name=req.tool_name,
            is_error=bool(result.is_error),
            content=serialized_content,
            structured_content=result.structured_content,
            audit_event=event,
        )

    @router.get("/policies", response_model=PolicyConfig)
    async def get_policies() -> PolicyConfig:
        return pipeline.policy_engine.config

    @router.put("/policies", response_model=PolicyConfig)
    async def update_policies(cfg: PolicyConfig) -> PolicyConfig:
        try:
            pipeline.policy_engine.update_config(cfg)
            pipeline.manifest_guard.update_config(cfg.manifest_lock)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return pipeline.policy_engine.config

    @router.post("/policies/simulate", response_model=PolicyDecision)
    async def simulate_policy(req: PolicySimulateRequest) -> PolicyDecision:
        annotations: types.ToolAnnotations | None = None
        namespaced = f"{req.server}{pipeline.registry.separator}{req.tool_name}"
        gw_tool: types.Tool | None = None
        comp = pipeline.composite_tools.find_tool(namespaced) or pipeline.composite_tools.find_tool(
            req.tool_name
        )
        if comp is not None:
            _, gw_tool, spec = comp
            annotations = gw_tool.annotations
            namespaced = gw_tool.name
            orig_name = spec.name
        else:
            found = pipeline.registry.find_tool(namespaced) or pipeline.registry.find_tool(
                req.tool_name
            )
            if found is not None:
                conn, raw_tool = found
                annotations = raw_tool.annotations
                namespaced = f"{conn.namespace}{pipeline.registry.separator}{raw_tool.name}"
                orig_name = raw_tool.name
                gw_tool = next(
                    (
                        fed
                        for _, raw_c, fed in pipeline.registry.federated_tools()
                        if raw_c.name == raw_tool.name and fed.name == namespaced
                    ),
                    raw_tool.model_copy(update={"name": namespaced}),
                )
            else:
                orig_name = req.tool_name

        if req.destructive_hint is not None:
            annotations = types.ToolAnnotations(destructive_hint=req.destructive_hint)

        verif = (
            pipeline.manifest_guard.verify_tool(gw_tool, server=req.server)
            if gw_tool is not None
            else None
        )
        return await pipeline.policy_engine.evaluate_async(
            method=req.method,
            client_id=req.client_id,
            server=req.server,
            target_name=orig_name,
            namespaced_name=namespaced,
            arguments=req.arguments,
            tool_annotations=annotations,
            manifest_validated=verif.validated if verif else True,
            manifest_status=verif.status if verif else "unpinned",
            manifest_digest=verif.digest if verif else None,
            manifest_findings=verif.findings if verif else None,
        )

    @router.get("/opa")
    async def get_opa() -> dict[str, Any]:
        return {
            "config": pipeline.policy_engine.opa.config.model_dump(mode="json"),
            "rego_source": pipeline.policy_engine.opa.rego_source,
            "status": pipeline.policy_engine.opa.status(),
        }

    @router.put("/opa")
    async def update_opa(req: OPAUpdateRequest) -> dict[str, Any]:
        pol_cfg = pipeline.policy_engine.config
        updated_pol = pol_cfg.model_copy(update={"opa": req.config})
        try:
            pipeline.policy_engine.update_config(updated_pol)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if req.persist_file and req.config.policy_path and req.config.inline_rego:
            target = Path(req.config.policy_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(req.config.inline_rego, encoding="utf-8")

        return {
            "config": pipeline.policy_engine.opa.config.model_dump(mode="json"),
            "rego_source": pipeline.policy_engine.opa.rego_source,
            "status": pipeline.policy_engine.opa.status(),
        }

    @router.post("/opa/evaluate", response_model=OPAEvaluationResult)
    async def evaluate_opa(req: OPAEvaluateRequest) -> OPAEvaluationResult:
        return await pipeline.policy_engine.opa.evaluate(
            req.input,
            rego_override=req.rego_source,
            data_override=req.data,
        )

    @router.get("/guardrails", response_model=GuardrailsConfig)
    async def get_guardrails() -> GuardrailsConfig:
        return pipeline.redactor.config

    @router.put("/guardrails", response_model=GuardrailsConfig)
    async def update_guardrails(cfg: GuardrailsConfig) -> GuardrailsConfig:
        pipeline.redactor.update_config(cfg)
        pipeline.prompt_guard.update_config(cfg.prompt_guard)
        return pipeline.redactor.config

    @router.get("/guardrails/ipi", response_model=PromptGuardConfig)
    async def get_ipi_config() -> PromptGuardConfig:
        return pipeline.prompt_guard.config

    @router.put("/guardrails/ipi", response_model=PromptGuardConfig)
    async def update_ipi_config(cfg: PromptGuardConfig) -> PromptGuardConfig:
        return pipeline.update_prompt_guard_config(cfg)

    @router.post("/guardrails/ipi/test", response_model=IPITestResponse)
    async def test_ipi_guard(req: IPITestRequest) -> IPITestResponse:
        sanitized, summary = pipeline.prompt_guard.scan_text(
            req.text,
            source=req.source,
            apply_framing=req.apply_framing,
        )
        return IPITestResponse(sanitized=sanitized, summary=summary)

    @router.post("/guardrails/test", response_model=GuardrailsTestResponse)
    async def test_guardrails(req: GuardrailsTestRequest) -> GuardrailsTestResponse:
        try:
            if req.payload is not None:
                redacted, findings = await pipeline.redactor.redact_value_async(
                    req.payload, direction=req.direction, path="$.payload"
                )
            else:
                redacted, findings = await pipeline.redactor.redact_text_async(
                    req.text or "", direction=req.direction, path="$.text"
                )
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return GuardrailsTestResponse(
            redacted=redacted,
            findings=findings,
            redaction_count=sum(f.count for f in findings),
        )

    @router.get("/presidio")
    async def get_presidio() -> dict[str, Any]:
        return {
            "config": pipeline.redactor.presidio.config.model_dump(mode="json"),
            "status": pipeline.redactor.presidio.status(),
            "available_entities": ALL_PRESIDIO_ENTITIES,
        }

    @router.put("/presidio")
    async def update_presidio(cfg: PresidioConfig) -> dict[str, Any]:
        gr_cfg = pipeline.redactor.config
        pipeline.redactor.update_config(gr_cfg.model_copy(update={"presidio": cfg}))
        return {
            "config": pipeline.redactor.presidio.config.model_dump(mode="json"),
            "status": pipeline.redactor.presidio.status(),
            "available_entities": ALL_PRESIDIO_ENTITIES,
        }

    @router.get("/resilience", response_model=ResilienceConfig)
    async def get_resilience() -> ResilienceConfig:
        return ResilienceConfig(
            rate_limits=pipeline.rate_limiter.config,
            circuit_breaker=pipeline.circuit_breakers.config,
            distinct_resource_budget=pipeline.distinct_budget.config,
            bulkhead=pipeline.bulkheads.config,
        )

    @router.put("/resilience", response_model=ResilienceConfig)
    async def update_resilience(cfg: ResilienceConfig) -> ResilienceConfig:
        pipeline.rate_limiter.update_config(cfg.rate_limits)
        pipeline.circuit_breakers.update_config(cfg.circuit_breaker)
        pipeline.distinct_budget.update_config(cfg.distinct_resource_budget)
        pipeline.bulkheads.update_config(cfg.bulkhead)
        return ResilienceConfig(
            rate_limits=pipeline.rate_limiter.config,
            circuit_breaker=pipeline.circuit_breakers.config,
            distinct_resource_budget=pipeline.distinct_budget.config,
            bulkhead=pipeline.bulkheads.config,
        )

    @router.get("/resilience/status")
    async def get_resilience_status() -> dict[str, Any]:
        return {
            "distinct_resource_budget": pipeline.distinct_budget.config.model_dump(mode="json"),
            "bulkhead": pipeline.bulkheads.config.model_dump(mode="json"),
            "bulkhead_servers": [s.model_dump(mode="json") for s in pipeline.bulkheads.snapshots()],
        }

    @router.get("/audit/verify", response_model=AuditChainVerification)
    async def verify_audit_chain_endpoint() -> AuditChainVerification:
        return pipeline.audit.verify_chain()

    @router.get("/audit", response_model=list[AuditEvent])
    async def query_audit(
        status: Annotated[AuditStatus | None, Query()] = None,
        server: Annotated[str | None, Query()] = None,
        client_id: Annotated[str | None, Query()] = None,
        method: Annotated[str | None, Query()] = None,
        search: Annotated[str | None, Query()] = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    ) -> list[AuditEvent]:
        return pipeline.audit.query(
            status=status,
            server=server,
            client_id=client_id,
            method=method,
            search=search,
            limit=limit,
        )

    @router.get("/audit/stream")
    async def stream_audit(
        request: Request,
        backfill: Annotated[int, Query(ge=0, le=200)] = 25,
    ) -> StreamingResponse:
        async def _event_generator():
            yield ": connected\n\n"
            sub_iter = pipeline.audit.subscribe(backfill=backfill, keepalive_seconds=15.0)
            try:
                async for event in sub_iter:
                    if await request.is_disconnected():
                        break
                    if event is None:
                        yield f": keepalive {json.dumps({'ts': True})}\n\n"
                    else:
                        yield f"event: audit\ndata: {event.model_dump_json()}\n\n"
            except asyncio.CancelledError:
                return
            finally:
                with contextlib.suppress(Exception):
                    await sub_iter.aclose()  # type: ignore[attr-defined]

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @router.get("/traces", response_model=list[SpanSnapshot])
    async def get_traces(limit: Annotated[int, Query(ge=1, le=500)] = 100) -> list[SpanSnapshot]:
        return pipeline.telemetry.recent_spans(limit=limit)

    @router.get("/metrics", response_model=GatewayMetricsSnapshot)
    async def get_metrics_json() -> GatewayMetricsSnapshot:
        return pipeline.metrics.snapshot(pipeline.registry.snapshots())

    @router.post("/config/reload")
    async def reload_config() -> dict[str, Any]:
        if pipeline.reloader is not None:
            ok, err = await pipeline.reloader.reload_now()
            if not ok:
                raise HTTPException(status_code=400, detail=err or "Config reload failed")
            return {"ok": True, "reload_count": pipeline.reloader.reload_count}

        if not pipeline.config_path:
            raise HTTPException(status_code=400, detail="No config_path associated with running gateway")
        try:
            new_cfg = load_config(Path(pipeline.config_path))
            await pipeline.apply_config(new_cfg)
            return {"ok": True}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/config/save")
    async def persist_config() -> dict[str, Any]:
        if not pipeline.config_path:
            raise HTTPException(status_code=400, detail="No config_path associated with running gateway")
        target_path = Path(pipeline.config_path)
        save_config(pipeline.current_config(), target_path)
        if pipeline.reloader is not None:
            pipeline.reloader.mark_current_saved()
        return {"ok": True, "path": str(target_path)}

    return router
