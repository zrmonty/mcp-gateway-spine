"""Central Gateway Spine orchestration pipeline for federated MCP requests."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime
from typing import Any

import mcp.types as types
from mcp.shared.exceptions import MCPError

from ..config import GatewayConfig
from ..guardrails.manifest import ToolManifestGuard
from ..guardrails.policy import PolicyEngine
from ..guardrails.prompt_guard import PromptGuardEngine
from ..guardrails.redactor import RedactionEngine
from ..hot_reload import ConfigReloader
from ..models import (
    AuditEvent,
    AuditStatus,
    ManifestSnapshot,
    PolicyDecision,
    RedactionFinding,
    ServerStatus,
    SpineStageSummary,
    ToolSummary,
    TopologySnapshot,
)
from ..observability.audit import AuditLogger
from ..observability.metrics import MetricsRegistry
from ..observability.telemetry import TelemetryManager
from ..resilience.circuit_breaker import CircuitBreakerRegistry
from ..resilience.quotas import (
    BulkheadFullError,
    DistinctResourceBudget,
    DownstreamBulkheadRegistry,
    extract_resource_id,
    hash_resource_ref,
)
from ..resilience.rate_limiter import HierarchicalRateLimiter
from ..upstream.registry import UpstreamRegistry
from .composite import (
    CompositeToolRegistry,
    SourceProvenance,
    compute_data_age_days,
    extract_as_of_date,
    parse_call_result_payload,
)
from .context import RequestContext, get_request_context


def _truncate_preview(value: Any, max_len: int = 1800) -> Any:
    if isinstance(value, str):
        return value if len(value) <= max_len else value[:max_len] + "...(truncated)"
    if isinstance(value, list):
        return [_truncate_preview(item, max_len=600) for item in value[:20]]
    if isinstance(value, dict):
        return {str(k): _truncate_preview(v, max_len=600) for k, v in list(value.items())[:25]}
    return value


def _summarize_call_result(result: types.CallToolResult) -> dict[str, Any]:
    texts: list[str] = []
    for block in result.content:
        if isinstance(block, types.TextContent):
            texts.append(block.text)
        else:
            texts.append(f"[{getattr(block, 'type', 'content')}]")
    summary: dict[str, Any] = {
        "isError": bool(result.is_error),
        "text": _truncate_preview("\n".join(texts)) if texts else "",
    }
    if result.structured_content is not None:
        summary["structuredContent"] = _truncate_preview(result.structured_content)
    return summary


def _extract_error_text(result: types.CallToolResult) -> str:
    parts = [
        block.text for block in result.content if isinstance(block, types.TextContent) and block.text
    ]
    return " | ".join(parts) if parts else "Tool returned isError=true"


class GatewayPipeline:
    """Routes, protects, redacts, and observes every MCP call flowing through the spine."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        registry: UpstreamRegistry,
        rate_limiter: HierarchicalRateLimiter,
        circuit_breakers: CircuitBreakerRegistry,
        policy_engine: PolicyEngine,
        redactor: RedactionEngine,
        telemetry: TelemetryManager,
        metrics: MetricsRegistry,
        audit: AuditLogger,
        manifest_guard: ToolManifestGuard | None = None,
        prompt_guard: PromptGuardEngine | None = None,
        distinct_budget: DistinctResourceBudget | None = None,
        bulkheads: DownstreamBulkheadRegistry | None = None,
        composite_tools: CompositeToolRegistry | None = None,
        config_path: str | None = None,
    ) -> None:
        self.config = config
        self.registry = registry
        self.rate_limiter = rate_limiter
        self.circuit_breakers = circuit_breakers
        self.policy_engine = policy_engine
        self.redactor = redactor
        self.telemetry = telemetry
        self.metrics = metrics
        self.audit = audit
        self.manifest_guard = manifest_guard or ToolManifestGuard(config.policies.manifest_lock)
        self.prompt_guard = prompt_guard or PromptGuardEngine(config.guardrails.prompt_guard)
        self.distinct_budget = distinct_budget or DistinctResourceBudget(
            config.resilience.distinct_resource_budget
        )
        self.bulkheads = bulkheads or DownstreamBulkheadRegistry(config.resilience.bulkhead)
        self.composite_tools = composite_tools or CompositeToolRegistry(
            config.composite_tools, separator=config.server.namespace_separator
        )
        self.config_path = config_path
        self.reloader: ConfigReloader | None = None
        self._started_at = time.monotonic()

    @classmethod
    def from_config(
        cls, config: GatewayConfig, *, config_path: str | None = None
    ) -> GatewayPipeline:
        """Construct a wired GatewayPipeline from a validated GatewayConfig."""
        rate_limiter = HierarchicalRateLimiter(config.resilience.rate_limits)
        distinct_budget = DistinctResourceBudget(config.resilience.distinct_resource_budget)
        bulkheads = DownstreamBulkheadRegistry(config.resilience.bulkhead)
        circuit_breakers = CircuitBreakerRegistry(config.resilience.circuit_breaker)
        registry = UpstreamRegistry(
            circuit_breakers=circuit_breakers,
            namespace_separator=config.server.namespace_separator,
        )
        policy_engine = PolicyEngine(config.policies)
        manifest_guard = ToolManifestGuard(config.policies.manifest_lock)
        redactor = RedactionEngine(config.guardrails)
        prompt_guard = PromptGuardEngine(config.guardrails.prompt_guard)
        composite_tools = CompositeToolRegistry(
            config.composite_tools, separator=config.server.namespace_separator
        )
        telemetry = TelemetryManager(
            service_name=config.observability.otel_service_name,
            span_buffer_size=config.observability.span_buffer_size,
            otlp_endpoint=config.observability.otel_otlp_endpoint,
        )
        metrics = MetricsRegistry()
        audit = AuditLogger(
            buffer_size=config.observability.audit_buffer_size,
            jsonl_path=config.observability.audit_jsonl_path,
        )
        return cls(
            config=config,
            registry=registry,
            rate_limiter=rate_limiter,
            circuit_breakers=circuit_breakers,
            policy_engine=policy_engine,
            redactor=redactor,
            telemetry=telemetry,
            metrics=metrics,
            audit=audit,
            manifest_guard=manifest_guard,
            prompt_guard=prompt_guard,
            distinct_budget=distinct_budget,
            bulkheads=bulkheads,
            composite_tools=composite_tools,
            config_path=config_path,
        )

    async def apply_config(self, new_config: GatewayConfig) -> None:
        """Apply updated configuration live across all spine subsystems."""
        self.config = new_config
        self.registry.set_separator(new_config.server.namespace_separator)
        self.rate_limiter.update_config(new_config.resilience.rate_limits)
        self.distinct_budget.update_config(new_config.resilience.distinct_resource_budget)
        self.bulkheads.update_config(new_config.resilience.bulkhead)
        self.circuit_breakers.update_config(new_config.resilience.circuit_breaker)
        self.policy_engine.update_config(new_config.policies)
        self.manifest_guard.update_config(new_config.policies.manifest_lock)
        self.redactor.update_config(new_config.guardrails)
        self.prompt_guard.update_config(new_config.guardrails.prompt_guard)
        self.composite_tools.update_config(
            new_config.composite_tools, separator=new_config.server.namespace_separator
        )
        await self.registry.reconcile(new_config.upstreams)

    def current_config(self) -> GatewayConfig:
        """Build a live GatewayConfig reflecting runtime mutations from the Control Plane."""
        pol_cfg = self.policy_engine.config.model_copy(
            update={"manifest_lock": self.manifest_guard.config}
        )
        gr_cfg = self.redactor.config.model_copy(
            update={"prompt_guard": self.prompt_guard.config}
        )
        return self.config.model_copy(
            update={
                "upstreams": self.registry.list_configs(),
                "resilience": self.config.resilience.model_copy(
                    update={
                        "rate_limits": self.rate_limiter.config,
                        "circuit_breaker": self.circuit_breakers.config,
                        "distinct_resource_budget": self.distinct_budget.config,
                        "bulkhead": self.bulkheads.config,
                    }
                ),
                "policies": pol_cfg,
                "guardrails": gr_cfg,
                "composite_tools": self.composite_tools.config,
            }
        )

    def all_tools_with_servers(self) -> list[tuple[str, types.Tool]]:
        """Return all active federated upstream and composite (server, Tool) descriptors."""
        tools: list[tuple[str, types.Tool]] = [
            (conn.name, gw_tool) for conn, _, gw_tool in self.registry.federated_tools()
        ]
        tools.extend(self.composite_tools.tools())
        return tools

    def find_tool_schema(self, namespaced_name: str) -> dict[str, Any] | None:
        """Resolve JSON input schema for either upstream federated or composite tools."""
        comp = self.composite_tools.find_tool(namespaced_name)
        if comp is not None:
            return dict(comp[1].input_schema)
        found = self.registry.find_tool(namespaced_name)
        if found is None:
            return None
        return dict(found[1].input_schema)

    def manifest_snapshot(self) -> ManifestSnapshot:
        """Return live SHA-256 manifest verification status across all active tools."""
        return self.manifest_guard.snapshot(self.all_tools_with_servers())

    def pin_manifest(self, *, enforce: bool = False, write_lockfile: bool = False) -> ManifestSnapshot:
        """Pin current active tools in the manifest guard and keep PolicyEngine synced."""
        snap = self.manifest_guard.pin_tools(
            self.all_tools_with_servers(),
            enforce=enforce,
            write_lockfile=write_lockfile,
        )
        pol_cfg = self.policy_engine.config.model_copy(
            update={"manifest_lock": self.manifest_guard.config}
        )
        self.policy_engine.update_config(pol_cfg)
        return snap

    def update_manifest_config(self, cfg: Any) -> ManifestSnapshot:
        """Update manifest lock configuration consistently across guard and policy engine."""
        self.manifest_guard.update_config(cfg)
        pol_cfg = self.policy_engine.config.model_copy(
            update={"manifest_lock": self.manifest_guard.config}
        )
        self.policy_engine.update_config(pol_cfg)
        return self.manifest_snapshot()

    def update_prompt_guard_config(self, cfg: Any) -> Any:
        """Update PromptGuard configuration and sync into GuardrailsConfig."""
        self.prompt_guard.update_config(cfg)
        gr_cfg = self.redactor.config.model_copy(
            update={"prompt_guard": self.prompt_guard.config}
        )
        self.redactor.update_config(gr_cfg)
        return self.prompt_guard.config

    def tool_summaries(self) -> list[ToolSummary]:
        """Return federated + composite tool summaries enriched with manifest digest status."""
        base_summaries = self.registry.tool_summaries() + self.composite_tools.tool_summaries()
        tools_by_name = {tool.name: (server, tool) for server, tool in self.all_tools_with_servers()}
        enriched: list[ToolSummary] = []
        for summary in base_summaries:
            pair = tools_by_name.get(summary.name)
            if pair is not None:
                verif = self.manifest_guard.verify_tool(pair[1], server=pair[0])
                enriched.append(
                    summary.model_copy(
                        update={
                            "manifest_digest": verif.digest,
                            "manifest_status": verif.status,
                        }
                    )
                )
            else:
                enriched.append(summary)
        return enriched

    def topology_snapshot(self) -> TopologySnapshot:
        """Return a complete live snapshot of gateway topology, pipeline stages, and metrics."""
        upstreams = self.registry.snapshots()
        metrics_snap = self.metrics.snapshot(upstreams)
        pol_cfg = self.policy_engine.config
        red_cfg = self.redactor.config
        m_snap = self.manifest_snapshot()
        chain_verif = self.audit.verify_chain()
        stages = SpineStageSummary(
            rate_limiter_enabled=self.rate_limiter.enabled,
            rate_limited_total=metrics_snap.rate_limited_requests,
            policy_mode=pol_cfg.mode,
            block_destructive_tools=pol_cfg.block_destructive_tools,
            policy_blocked_total=metrics_snap.blocked_requests,
            opa_enabled=pol_cfg.opa.enabled,
            opa_mode=pol_cfg.opa.mode,
            opa_denied_total=metrics_snap.opa_denied_requests,
            guardrails_enabled=red_cfg.enabled,
            redactions_total=metrics_snap.redactions_applied,
            presidio_enabled=red_cfg.presidio.enabled,
            presidio_mode=red_cfg.presidio.mode,
            presidio_redactions_total=metrics_snap.presidio_redactions_applied,
            circuit_breaker_enabled=self.circuit_breakers.config.enabled,
            open_circuits_count=self.circuit_breakers.open_count(),
            manifest_lock_enabled=m_snap.enabled,
            manifest_lock_mode=m_snap.mode,
            manifest_sha256=m_snap.manifest_sha256,
            manifest_drift_total=metrics_snap.manifest_drift_blocked,
            prompt_guard_enabled=self.prompt_guard.config.enabled,
            ipi_detections_total=metrics_snap.ipi_detections_total,
            distinct_budget_enabled=self.distinct_budget.enabled,
            bulkhead_enabled=self.bulkheads.enabled,
            audit_chain_valid=chain_verif.valid,
            audit_chain_head=chain_verif.head_hash,
        )
        return TopologySnapshot(
            gateway_name=self.config.server.name,
            version=self.config.server.version,
            mcp_endpoint=self.config.server.mcp_path,
            namespace_separator=self.registry.separator,
            uptime_seconds=round(max(0.0, time.monotonic() - self._started_at), 2),
            upstreams=upstreams,
            metrics=metrics_snap,
            stages=stages,
            config_path=self.config_path,
            hot_reload_active=bool(self.reloader and self.reloader.is_running),
            last_reload_error=self.reloader.last_error if self.reloader else None,
        )

    def _safe_audit_preview(self, value: Any) -> Any:
        if value is None:
            return None
        truncated = _truncate_preview(value)
        if self.config.observability.redact_audit_payloads:
            redacted, _ = self.redactor.redact_value(truncated, direction="audit", path="$.audit")
            return redacted
        return truncated

    def _record_event(
        self,
        *,
        ctx: RequestContext,
        trace_id: str,
        span_id: str,
        method: str,
        server: str | None,
        target_name: str | None,
        original_name: str | None,
        status: AuditStatus,
        started_perf: float,
        policy_decision: PolicyDecision | None = None,
        findings: list[RedactionFinding] | None = None,
        request_preview: Any = None,
        response_preview: Any = None,
        error_message: str | None = None,
        resource_ref_hash: str | None = None,
        manifest_digest: str | None = None,
        manifest_status: str | None = None,
        manifest_drift: bool = False,
        ipi_detections: int = 0,
        ipi_framed: bool = False,
        ipi_blocked: bool = False,
        distinct_budget_blocked: bool = False,
    ) -> AuditEvent:
        latency_ms = round((time.perf_counter() - started_perf) * 1000.0, 3)
        findings_list = findings or []
        redaction_count = sum(f.count for f in findings_list)
        presidio_redactions = sum(f.count for f in findings_list if f.engine == "presidio")
        opa_denied = bool(
            policy_decision is not None
            and policy_decision.blocked_by == "opa_rego"
            and not policy_decision.allowed
        )

        event = AuditEvent(
            event_id=uuid.uuid4().hex[:16],
            correlation_id=ctx.correlation_id,
            trace_id=trace_id,
            span_id=span_id,
            client_id=ctx.client_id,
            method=method,
            server=server,
            target_name=target_name,
            original_name=original_name,
            status=status,
            latency_ms=latency_ms,
            policy_decision=policy_decision or PolicyDecision(),
            redaction_findings=findings_list,
            redaction_count=redaction_count,
            request_preview=self._safe_audit_preview(request_preview),
            response_preview=self._safe_audit_preview(response_preview),
            error_message=error_message,
            resource_ref_hash=resource_ref_hash,
            manifest_digest=manifest_digest,
            manifest_status=manifest_status,
            ipi_detections=ipi_detections,
            ipi_framed=ipi_framed,
        )
        self.metrics.record(
            server=server,
            status=status,
            latency_ms=latency_ms,
            redaction_count=redaction_count,
            presidio_redactions=presidio_redactions,
            opa_denied=opa_denied,
            manifest_drift=manifest_drift,
            ipi_detections=ipi_detections,
            ipi_blocked=ipi_blocked,
            distinct_budget_blocked=distinct_budget_blocked,
        )
        return self.audit.emit(event)

    async def invoke_upstream_internal(
        self,
        server_name: str,
        original_name: str,
        arguments: dict[str, Any],
        ctx: RequestContext,
    ) -> tuple[Any, SourceProvenance]:
        """Execute an upstream subcall for a composite tool with bulkhead/circuit protection."""
        retrieved_at = datetime.now(UTC).isoformat()
        started = time.perf_counter()

        with self.telemetry.start_span(
            "mcp.gateway.composite.subcall",
            traceparent=ctx.traceparent,
            attributes={
                "mcp.client_id": ctx.client_id,
                "mcp.server": server_name,
                "mcp.original_tool": original_name,
                "mcp.correlation_id": ctx.correlation_id,
            },
        ) as span:
            conn = self.registry.get(server_name)
            if conn is None or not conn.config.enabled or conn.status != ServerStatus.CONNECTED:
                err_msg = f"Upstream '{server_name}' is not connected"
                self.telemetry.mark_error(span, err_msg)
                return None, SourceProvenance(
                    source_system=server_name,
                    tool_called=original_name,
                    retrieved_at_utc=retrieved_at,
                    status="unavailable",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                    error=err_msg,
                )

            breaker = self.circuit_breakers.get(server_name)
            cb_allowed, cb_retry = breaker.allow_request()
            if not cb_allowed:
                err_msg = f"Circuit breaker OPEN for '{server_name}' (retry in {cb_retry:.2f}s)"
                self.telemetry.mark_error(span, err_msg)
                return None, SourceProvenance(
                    source_system=server_name,
                    tool_called=original_name,
                    retrieved_at_utc=retrieved_at,
                    status="circuit_open",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                    error=err_msg,
                )

            try:
                async with self.bulkheads.acquire(server_name):
                    raw_res = await conn.call_tool(original_name, arguments)
            except BulkheadFullError as exc:
                self.telemetry.mark_error(span, str(exc))
                return None, SourceProvenance(
                    source_system=server_name,
                    tool_called=original_name,
                    retrieved_at_utc=retrieved_at,
                    status="unavailable",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                    error=str(exc),
                )
            except TimeoutError:
                err_msg = f"Timeout calling '{original_name}' on '{server_name}'"
                breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                return None, SourceProvenance(
                    source_system=server_name,
                    tool_called=original_name,
                    retrieved_at_utc=retrieved_at,
                    status="timeout",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                    error=err_msg,
                )
            except Exception as exc:
                err_msg = f"Subcall '{original_name}' on '{server_name}' failed: {exc}"
                breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                return None, SourceProvenance(
                    source_system=server_name,
                    tool_called=original_name,
                    retrieved_at_utc=retrieved_at,
                    status="error",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                    error=err_msg,
                )

            if raw_res.is_error:
                err_msg = _extract_error_text(raw_res)
                if self.circuit_breakers.config.trip_on_tool_error:
                    breaker.record_failure(err_msg)
                else:
                    breaker.record_success()
                self.telemetry.mark_error(span, err_msg)
                return None, SourceProvenance(
                    source_system=server_name,
                    tool_called=original_name,
                    retrieved_at_utc=retrieved_at,
                    status="error",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                    error=err_msg,
                )

            breaker.record_success()
            payload = parse_call_result_payload(raw_res)
            as_of_date = extract_as_of_date(payload)
            age_days = compute_data_age_days(as_of_date)
            stale_threshold = self.composite_tools.config.staleness_threshold_days
            is_stale = bool(age_days is not None and age_days > stale_threshold)
            self.telemetry.mark_ok(span)
            return payload, SourceProvenance(
                source_system=server_name,
                tool_called=original_name,
                as_of_date=as_of_date,
                retrieved_at_utc=retrieved_at,
                data_age_days=age_days,
                is_stale=is_stale,
                status="ok",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )

    async def list_tools(self, ctx: RequestContext | None = None) -> types.ListToolsResult:
        ctx = ctx or get_request_context()
        started = time.perf_counter()
        with self.telemetry.start_span(
            "mcp.gateway.tools.list",
            traceparent=ctx.traceparent,
            attributes={"mcp.client_id": ctx.client_id, "mcp.method": "tools/list"},
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)
            tools = [gw_tool for _, gw_tool in self.all_tools_with_servers()]
            span.set_attribute("mcp.tool_count", len(tools))
            self.telemetry.mark_ok(span)
            self._record_event(
                ctx=ctx,
                trace_id=trace_id,
                span_id=span_id,
                method="tools/list",
                server=None,
                target_name=None,
                original_name=None,
                status=AuditStatus.OK,
                started_perf=started,
                response_preview={"tool_count": len(tools)},
            )
            return types.ListToolsResult(tools=tools)

    async def list_resources(self, ctx: RequestContext | None = None) -> types.ListResourcesResult:
        ctx = ctx or get_request_context()
        started = time.perf_counter()
        with self.telemetry.start_span(
            "mcp.gateway.resources.list",
            traceparent=ctx.traceparent,
            attributes={"mcp.client_id": ctx.client_id, "mcp.method": "resources/list"},
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)
            resources = self.registry.federated_resources()
            span.set_attribute("mcp.resource_count", len(resources))
            self.telemetry.mark_ok(span)
            self._record_event(
                ctx=ctx,
                trace_id=trace_id,
                span_id=span_id,
                method="resources/list",
                server=None,
                target_name=None,
                original_name=None,
                status=AuditStatus.OK,
                started_perf=started,
                response_preview={"resource_count": len(resources)},
            )
            return types.ListResourcesResult(resources=resources)

    async def list_resource_templates(
        self, ctx: RequestContext | None = None
    ) -> types.ListResourceTemplatesResult:
        ctx = ctx or get_request_context()
        started = time.perf_counter()
        with self.telemetry.start_span(
            "mcp.gateway.resources.templates.list",
            traceparent=ctx.traceparent,
            attributes={"mcp.client_id": ctx.client_id, "mcp.method": "resources/templates/list"},
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)
            templates = self.registry.federated_resource_templates()
            span.set_attribute("mcp.template_count", len(templates))
            self.telemetry.mark_ok(span)
            self._record_event(
                ctx=ctx,
                trace_id=trace_id,
                span_id=span_id,
                method="resources/templates/list",
                server=None,
                target_name=None,
                original_name=None,
                status=AuditStatus.OK,
                started_perf=started,
                response_preview={"template_count": len(templates)},
            )
            return types.ListResourceTemplatesResult(resource_templates=templates)

    async def list_prompts(self, ctx: RequestContext | None = None) -> types.ListPromptsResult:
        ctx = ctx or get_request_context()
        started = time.perf_counter()
        with self.telemetry.start_span(
            "mcp.gateway.prompts.list",
            traceparent=ctx.traceparent,
            attributes={"mcp.client_id": ctx.client_id, "mcp.method": "prompts/list"},
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)
            prompts = self.registry.federated_prompts()
            span.set_attribute("mcp.prompt_count", len(prompts))
            self.telemetry.mark_ok(span)
            self._record_event(
                ctx=ctx,
                trace_id=trace_id,
                span_id=span_id,
                method="prompts/list",
                server=None,
                target_name=None,
                original_name=None,
                status=AuditStatus.OK,
                started_perf=started,
                response_preview={"prompt_count": len(prompts)},
            )
            return types.ListPromptsResult(prompts=prompts)

    async def call_tool_with_audit(
        self,
        namespaced_name: str,
        arguments: dict[str, Any] | None = None,
        ctx: RequestContext | None = None,
    ) -> tuple[types.CallToolResult, AuditEvent]:
        """Execute a tool call through every gateway spine stage and return (result, AuditEvent)."""
        ctx = ctx or get_request_context()
        started = time.perf_counter()

        with self.telemetry.start_span(
            "mcp.gateway.tools.call",
            traceparent=ctx.traceparent,
            attributes={
                "mcp.client_id": ctx.client_id,
                "mcp.method": "tools/call",
                "mcp.tool": namespaced_name,
                "mcp.correlation_id": ctx.correlation_id,
            },
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)

            comp_found = self.composite_tools.find_tool(namespaced_name)
            conn = None
            is_composite = False
            if comp_found is not None:
                is_composite = True
                server_name, gw_tool, comp_spec = comp_found
                original_name = comp_spec.name
            else:
                found = self.registry.find_tool(namespaced_name)
                if found is None:
                    parsed = self.registry.parse_namespaced_name(namespaced_name)
                    srv_name = parsed[0].name if parsed else None
                    orig_name = parsed[1] if parsed else namespaced_name
                    err_msg = f"Unknown federated tool: {namespaced_name}"
                    self.telemetry.mark_error(span, err_msg)
                    result = types.CallToolResult(
                        content=[types.TextContent(type="text", text=err_msg)],
                        is_error=True,
                    )
                    event = self._record_event(
                        ctx=ctx,
                        trace_id=trace_id,
                        span_id=span_id,
                        method="tools/call",
                        server=srv_name,
                        target_name=namespaced_name,
                        original_name=orig_name,
                        status=AuditStatus.ERROR,
                        started_perf=started,
                        request_preview=arguments,
                        response_preview=_summarize_call_result(result),
                        error_message=err_msg,
                    )
                    return result, event

                conn, raw_tool = found
                server_name = conn.name
                original_name = raw_tool.name
                # Build exact namespaced tool descriptor used for canonical manifest digest
                gw_tool = next(
                    (
                        fed_tool
                        for _, raw_candidate, fed_tool in self.registry.federated_tools()
                        if raw_candidate.name == raw_tool.name and fed_tool.name == namespaced_name
                    ),
                    raw_tool.model_copy(update={"name": namespaced_name}),
                )

            span.set_attribute("mcp.server", server_name)
            span.set_attribute("mcp.original_tool", original_name)
            span.set_attribute("mcp.composite", is_composite)

            raw_resource_id = extract_resource_id(
                arguments, self.distinct_budget.config.resource_keys
            )
            res_ref_hash = (
                hash_resource_ref(ctx.client_id, raw_resource_id)
                if raw_resource_id is not None
                else None
            )

            # 1. Hierarchical Rate Limiter
            rl = self.rate_limiter.check(ctx.client_id, server_name)
            if not rl.allowed:
                err_msg = (
                    f"Rate limit exceeded ({rl.scope} limit={rl.limit} rpm). "
                    f"Retry after {rl.retry_after_seconds:.2f}s"
                )
                span.set_attribute("gateway.rate_limit.scope", rl.scope or "")
                self.telemetry.mark_error(span, err_msg)
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=err_msg)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.RATE_LIMITED,
                    started_perf=started,
                    request_preview=arguments,
                    response_preview=_summarize_call_result(result),
                    error_message=err_msg,
                    resource_ref_hash=res_ref_hash,
                )
                return result, event

            # 1b. Distinct-Resource Anti-Scraping Budget
            budget = self.distinct_budget.check(ctx.client_id, server_name, arguments)
            if budget.resource_ref_hash is not None:
                res_ref_hash = budget.resource_ref_hash
            if not budget.allowed:
                err_msg = (
                    f"Distinct-resource budget exceeded for '{server_name}' "
                    f"(limit={budget.limit} per {int(budget.window_seconds)}s). "
                    f"Retry after {budget.retry_after_seconds:.2f}s"
                )
                span.set_attribute("gateway.distinct_budget.exceeded", True)
                self.telemetry.mark_error(span, err_msg)
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=err_msg)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.RATE_LIMITED,
                    started_perf=started,
                    request_preview=arguments,
                    response_preview=_summarize_call_result(result),
                    error_message=err_msg,
                    resource_ref_hash=res_ref_hash,
                    distinct_budget_blocked=True,
                )
                return result, event

            # 2. Manifest Lock Verification, Policy Rules, OPA Rego & Argument Guardrails
            manifest_verif = self.manifest_guard.verify_tool(gw_tool, server=server_name)
            span.set_attribute("gateway.manifest.digest", manifest_verif.digest[:16])
            span.set_attribute("gateway.manifest.status", manifest_verif.status)

            decision = await self.policy_engine.evaluate_async(
                method="tools/call",
                client_id=ctx.client_id,
                server=server_name,
                target_name=original_name,
                namespaced_name=namespaced_name,
                arguments=arguments,
                tool_annotations=gw_tool.annotations,
                manifest_validated=manifest_verif.validated,
                manifest_status=manifest_verif.status,
                manifest_digest=manifest_verif.digest,
                manifest_findings=manifest_verif.findings,
            )
            span.set_attribute("gateway.policy.allowed", decision.allowed)
            span.set_attribute("gateway.policy.would_block", decision.would_block)
            if decision.opa_decision:
                span.set_attribute(
                    "gateway.opa.engine", str(decision.opa_decision.get("engine", ""))
                )
                span.set_attribute("gateway.opa.allow", bool(decision.opa_decision.get("allow", True)))
            if not decision.allowed:
                is_manifest_block = decision.blocked_by == "manifest_guard" or (
                    not manifest_verif.validated and decision.blocked_by == "opa_rego"
                )
                status = (
                    AuditStatus.BLOCKED_POLICY
                    if decision.blocked_by in ("policy_rule", "opa_rego", "manifest_guard")
                    else AuditStatus.BLOCKED_GUARDRAIL
                )
                err_msg = f"Blocked by gateway spine: {decision.reason}"
                self.telemetry.mark_error(span, err_msg)
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=err_msg)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=status,
                    started_perf=started,
                    policy_decision=decision,
                    request_preview=arguments,
                    response_preview=_summarize_call_result(result),
                    error_message=err_msg,
                    resource_ref_hash=res_ref_hash,
                    manifest_digest=manifest_verif.digest,
                    manifest_status=manifest_verif.status,
                    manifest_drift=is_manifest_block,
                )
                return result, event

            # 3. Input Redaction (Regex + Microsoft Presidio)
            in_findings: list[RedactionFinding] = []
            forwarded_args = arguments
            if (
                arguments is not None
                and self.redactor.config.enabled
                and self.redactor.config.redact_inputs
            ):
                try:
                    forwarded_args, in_findings = await self.redactor.redact_value_async(
                        arguments, direction="input", path="$.arguments"
                    )
                except Exception as exc:
                    err_msg = f"Input guardrail failed: {exc}"
                    self.telemetry.mark_error(span, err_msg)
                    result = types.CallToolResult(
                        content=[types.TextContent(type="text", text=err_msg)],
                        is_error=True,
                    )
                    event = self._record_event(
                        ctx=ctx,
                        trace_id=trace_id,
                        span_id=span_id,
                        method="tools/call",
                        server=server_name,
                        target_name=namespaced_name,
                        original_name=original_name,
                        status=AuditStatus.BLOCKED_GUARDRAIL,
                        started_perf=started,
                        policy_decision=decision,
                        request_preview=arguments,
                        response_preview=_summarize_call_result(result),
                        error_message=err_msg,
                        resource_ref_hash=res_ref_hash,
                        manifest_digest=manifest_verif.digest,
                        manifest_status=manifest_verif.status,
                    )
                    return result, event

            # 4. Circuit Breaker & Concurrency Bulkhead Execution
            breaker = None if is_composite else self.circuit_breakers.get(server_name)
            if breaker is not None:
                cb_allowed, cb_retry = breaker.allow_request()
                if not cb_allowed:
                    err_msg = (
                        f"Circuit breaker OPEN for upstream '{server_name}'. "
                        f"Retry after {cb_retry:.2f}s"
                    )
                    span.set_attribute("gateway.circuit_open", True)
                    self.telemetry.mark_error(span, err_msg)
                    result = types.CallToolResult(
                        content=[types.TextContent(type="text", text=err_msg)],
                        is_error=True,
                    )
                    event = self._record_event(
                        ctx=ctx,
                        trace_id=trace_id,
                        span_id=span_id,
                        method="tools/call",
                        server=server_name,
                        target_name=namespaced_name,
                        original_name=original_name,
                        status=AuditStatus.CIRCUIT_OPEN,
                        started_perf=started,
                        policy_decision=decision,
                        findings=in_findings,
                        request_preview=forwarded_args,
                        response_preview=_summarize_call_result(result),
                        error_message=err_msg,
                        resource_ref_hash=res_ref_hash,
                        manifest_digest=manifest_verif.digest,
                        manifest_status=manifest_verif.status,
                    )
                    return result, event

            # 5. Execute composite fan-out or downstream upstream call behind bulkhead semaphore
            try:
                async with self.bulkheads.acquire(server_name):
                    if is_composite:
                        raw_result = await self.composite_tools.execute(
                            original_name,
                            forwarded_args or {},
                            invoker=self.invoke_upstream_internal,
                            ctx=ctx,
                        )
                    else:
                        assert conn is not None
                        raw_result = await conn.call_tool(original_name, forwarded_args or {})
            except BulkheadFullError as exc:
                err_msg = str(exc)
                span.set_attribute("gateway.bulkhead_rejected", True)
                self.telemetry.mark_error(span, err_msg)
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=err_msg)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.BULKHEAD_REJECTED,
                    started_perf=started,
                    policy_decision=decision,
                    findings=in_findings,
                    request_preview=forwarded_args,
                    response_preview=_summarize_call_result(result),
                    error_message=err_msg,
                    resource_ref_hash=res_ref_hash,
                    manifest_digest=manifest_verif.digest,
                    manifest_status=manifest_verif.status,
                )
                return result, event
            except TimeoutError:
                assert conn is not None and breaker is not None
                err_msg = (
                    f"Upstream '{server_name}' timed out after "
                    f"{conn.config.timeout_seconds}s calling '{original_name}'"
                )
                breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=err_msg)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.TIMEOUT,
                    started_perf=started,
                    policy_decision=decision,
                    findings=in_findings,
                    request_preview=forwarded_args,
                    response_preview=_summarize_call_result(result),
                    error_message=err_msg,
                    resource_ref_hash=res_ref_hash,
                    manifest_digest=manifest_verif.digest,
                    manifest_status=manifest_verif.status,
                )
                return result, event
            except Exception as exc:
                err_msg = f"Upstream '{server_name}' execution failed: {exc}"
                if breaker is not None:
                    breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=err_msg)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.ERROR,
                    started_perf=started,
                    policy_decision=decision,
                    findings=in_findings,
                    request_preview=forwarded_args,
                    response_preview=_summarize_call_result(result),
                    error_message=err_msg,
                    resource_ref_hash=res_ref_hash,
                    manifest_digest=manifest_verif.digest,
                    manifest_status=manifest_verif.status,
                )
                return result, event

            # 6. Handle upstream tool error & Output Redaction
            err_msg: str | None = None
            if raw_result.is_error:
                err_msg = _extract_error_text(raw_result)
                status = AuditStatus.ERROR
                if breaker is not None:
                    if self.circuit_breakers.config.trip_on_tool_error:
                        breaker.record_failure(err_msg)
                    else:
                        breaker.record_success()
                self.telemetry.mark_error(span, err_msg)
            else:
                if breaker is not None:
                    breaker.record_success()
                status = AuditStatus.OK
                self.telemetry.mark_ok(span)

            try:
                redacted_result, out_findings = await self.redactor.redact_call_tool_result_async(
                    raw_result
                )
            except Exception as exc:
                err_msg = f"Output guardrail failed: {exc}"
                self.telemetry.mark_error(span, err_msg)
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=err_msg)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.BLOCKED_GUARDRAIL,
                    started_perf=started,
                    policy_decision=decision,
                    findings=in_findings,
                    request_preview=forwarded_args,
                    response_preview=_summarize_call_result(result),
                    error_message=err_msg,
                    resource_ref_hash=res_ref_hash,
                    manifest_digest=manifest_verif.digest,
                    manifest_status=manifest_verif.status,
                )
                return result, event

            all_findings = in_findings + out_findings

            # 7. Prompt Guard IPI Sanitizer, Random-Nonce Framing & Post-Scan OPA Policy
            framed_result, ipi_summary = self.prompt_guard.protect_call_tool_result(
                redacted_result, server=server_name
            )
            ipi_blocked = False
            post_block_reason: str | None = None
            if ipi_summary.detections_total > 0 and self.policy_engine.config.opa.enabled:
                post_opa = await self.policy_engine.opa.evaluate(
                    {
                        "method": "tools/post_scan",
                        "client_id": ctx.client_id,
                        "server": server_name,
                        "tool": {"name": original_name, "namespaced_name": namespaced_name},
                        "ipi_detections": ipi_summary.detections_total,
                        "ipi_rule_counts": ipi_summary.rule_counts,
                    }
                )
                if not post_opa.allow:
                    post_block_reason = (
                        post_opa.reasons[0]
                        if post_opa.reasons
                        else "Blocked by OPA post-scan IPI policy"
                    )
            if ipi_summary.action == "block" and post_block_reason is None:
                cats = ", ".join(sorted(ipi_summary.rule_counts.keys()))
                post_block_reason = f"Blocked by Prompt Guard IPI policy (detected: {cats})"

            if post_block_reason is not None and self.policy_engine.config.mode.value == "enforce":
                ipi_blocked = True
                self.telemetry.mark_error(span, post_block_reason)
                blocked_res = types.CallToolResult(
                    content=[types.TextContent(type="text", text=post_block_reason)],
                    is_error=True,
                )
                event = self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="tools/call",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.BLOCKED_GUARDRAIL,
                    started_perf=started,
                    policy_decision=decision,
                    findings=all_findings,
                    request_preview=forwarded_args,
                    response_preview=_summarize_call_result(blocked_res),
                    error_message=post_block_reason,
                    resource_ref_hash=res_ref_hash,
                    manifest_digest=manifest_verif.digest,
                    manifest_status=manifest_verif.status,
                    ipi_detections=ipi_summary.detections_total,
                    ipi_framed=False,
                    ipi_blocked=True,
                )
                return blocked_res, event

            span.set_attribute("gateway.redactions", sum(f.count for f in all_findings))
            span.set_attribute(
                "gateway.presidio.redactions",
                sum(f.count for f in all_findings if f.engine == "presidio"),
            )
            span.set_attribute("gateway.ipi.detections", ipi_summary.detections_total)
            span.set_attribute("gateway.ipi.framed", ipi_summary.framed)

            event = self._record_event(
                ctx=ctx,
                trace_id=trace_id,
                span_id=span_id,
                method="tools/call",
                server=server_name,
                target_name=namespaced_name,
                original_name=original_name,
                status=status,
                started_perf=started,
                policy_decision=decision,
                findings=all_findings,
                request_preview=forwarded_args,
                response_preview=_summarize_call_result(framed_result),
                error_message=err_msg,
                resource_ref_hash=res_ref_hash,
                manifest_digest=manifest_verif.digest,
                manifest_status=manifest_verif.status,
                ipi_detections=ipi_summary.detections_total,
                ipi_framed=ipi_summary.framed,
                ipi_blocked=ipi_blocked,
            )
            return framed_result, event

    async def read_resource(
        self, uri: str, ctx: RequestContext | None = None
    ) -> types.ReadResourceResult:
        ctx = ctx or get_request_context()
        started = time.perf_counter()

        with self.telemetry.start_span(
            "mcp.gateway.resources.read",
            traceparent=ctx.traceparent,
            attributes={
                "mcp.client_id": ctx.client_id,
                "mcp.method": "resources/read",
                "mcp.resource_uri": uri,
            },
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)
            parsed = self.registry.parse_resource_uri(uri)
            if parsed is None:
                err_msg = f"Unknown federated resource URI: {uri}"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="resources/read",
                    server=None,
                    target_name=uri,
                    original_name=uri,
                    status=AuditStatus.ERROR,
                    started_perf=started,
                    error_message=err_msg,
                )
                raise MCPError(types.INVALID_PARAMS, err_msg)

            conn, original_uri = parsed
            server_name = conn.name
            span.set_attribute("mcp.server", server_name)

            rl = self.rate_limiter.check(ctx.client_id, server_name)
            if not rl.allowed:
                err_msg = f"Rate limit exceeded ({rl.scope} limit)"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="resources/read",
                    server=server_name,
                    target_name=uri,
                    original_name=original_uri,
                    status=AuditStatus.RATE_LIMITED,
                    started_perf=started,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg)

            decision = await self.policy_engine.evaluate_async(
                method="resources/read",
                client_id=ctx.client_id,
                server=server_name,
                target_name=original_uri,
                namespaced_name=uri,
            )
            if not decision.allowed:
                err_msg = f"Blocked by gateway policy: {decision.reason}"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="resources/read",
                    server=server_name,
                    target_name=uri,
                    original_name=original_uri,
                    status=AuditStatus.BLOCKED_POLICY,
                    started_perf=started,
                    policy_decision=decision,
                    error_message=err_msg,
                )
                raise MCPError(types.INVALID_REQUEST, err_msg)

            breaker = self.circuit_breakers.get(server_name)
            cb_allowed, cb_retry = breaker.allow_request()
            if not cb_allowed:
                err_msg = f"Circuit breaker OPEN for '{server_name}' (retry in {cb_retry:.2f}s)"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="resources/read",
                    server=server_name,
                    target_name=uri,
                    original_name=original_uri,
                    status=AuditStatus.CIRCUIT_OPEN,
                    started_perf=started,
                    policy_decision=decision,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg)

            try:
                raw_res = await conn.read_resource(original_uri)
            except TimeoutError as exc:
                err_msg = f"Timeout reading resource '{original_uri}' from '{server_name}'"
                breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="resources/read",
                    server=server_name,
                    target_name=uri,
                    original_name=original_uri,
                    status=AuditStatus.TIMEOUT,
                    started_perf=started,
                    policy_decision=decision,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg) from exc
            except Exception as exc:
                err_msg = f"Failed reading resource '{original_uri}': {exc}"
                breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="resources/read",
                    server=server_name,
                    target_name=uri,
                    original_name=original_uri,
                    status=AuditStatus.ERROR,
                    started_perf=started,
                    policy_decision=decision,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg) from exc

            breaker.record_success()
            redacted_res, out_findings = await self.redactor.redact_read_resource_result_async(
                raw_res
            )
            self.telemetry.mark_ok(span)
            self._record_event(
                ctx=ctx,
                trace_id=trace_id,
                span_id=span_id,
                method="resources/read",
                server=server_name,
                target_name=uri,
                original_name=original_uri,
                status=AuditStatus.OK,
                started_perf=started,
                policy_decision=decision,
                findings=out_findings,
                response_preview={"content_items": len(redacted_res.contents)},
            )
            return redacted_res

    async def get_prompt(
        self,
        namespaced_name: str,
        arguments: dict[str, str] | None = None,
        ctx: RequestContext | None = None,
    ) -> types.GetPromptResult:
        ctx = ctx or get_request_context()
        started = time.perf_counter()

        with self.telemetry.start_span(
            "mcp.gateway.prompts.get",
            traceparent=ctx.traceparent,
            attributes={
                "mcp.client_id": ctx.client_id,
                "mcp.method": "prompts/get",
                "mcp.prompt": namespaced_name,
            },
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)
            parsed = self.registry.parse_namespaced_name(namespaced_name)
            if parsed is None:
                err_msg = f"Unknown federated prompt: {namespaced_name}"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="prompts/get",
                    server=None,
                    target_name=namespaced_name,
                    original_name=namespaced_name,
                    status=AuditStatus.ERROR,
                    started_perf=started,
                    request_preview=arguments,
                    error_message=err_msg,
                )
                raise MCPError(types.INVALID_PARAMS, err_msg)

            conn, original_name = parsed
            server_name = conn.name
            span.set_attribute("mcp.server", server_name)

            rl = self.rate_limiter.check(ctx.client_id, server_name)
            if not rl.allowed:
                err_msg = f"Rate limit exceeded ({rl.scope} limit)"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="prompts/get",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.RATE_LIMITED,
                    started_perf=started,
                    request_preview=arguments,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg)

            decision = await self.policy_engine.evaluate_async(
                method="prompts/get",
                client_id=ctx.client_id,
                server=server_name,
                target_name=original_name,
                namespaced_name=namespaced_name,
            )
            if not decision.allowed:
                err_msg = f"Blocked by gateway policy: {decision.reason}"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="prompts/get",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.BLOCKED_POLICY,
                    started_perf=started,
                    policy_decision=decision,
                    request_preview=arguments,
                    error_message=err_msg,
                )
                raise MCPError(types.INVALID_REQUEST, err_msg)

            breaker = self.circuit_breakers.get(server_name)
            cb_allowed, cb_retry = breaker.allow_request()
            if not cb_allowed:
                err_msg = f"Circuit breaker OPEN for '{server_name}' (retry in {cb_retry:.2f}s)"
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="prompts/get",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.CIRCUIT_OPEN,
                    started_perf=started,
                    policy_decision=decision,
                    request_preview=arguments,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg)

            try:
                raw_prompt = await conn.get_prompt(original_name, arguments)
            except TimeoutError as exc:
                err_msg = f"Timeout fetching prompt '{original_name}' from '{server_name}'"
                breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="prompts/get",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.TIMEOUT,
                    started_perf=started,
                    policy_decision=decision,
                    request_preview=arguments,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg) from exc
            except Exception as exc:
                err_msg = f"Failed fetching prompt '{original_name}': {exc}"
                breaker.record_failure(err_msg)
                self.telemetry.mark_error(span, err_msg)
                self._record_event(
                    ctx=ctx,
                    trace_id=trace_id,
                    span_id=span_id,
                    method="prompts/get",
                    server=server_name,
                    target_name=namespaced_name,
                    original_name=original_name,
                    status=AuditStatus.ERROR,
                    started_perf=started,
                    policy_decision=decision,
                    request_preview=arguments,
                    error_message=err_msg,
                )
                raise MCPError(types.INTERNAL_ERROR, err_msg) from exc

            breaker.record_success()
            redacted_prompt, out_findings = await self.redactor.redact_get_prompt_result_async(
                raw_prompt
            )
            self.telemetry.mark_ok(span)
            self._record_event(
                ctx=ctx,
                trace_id=trace_id,
                span_id=span_id,
                method="prompts/get",
                server=server_name,
                target_name=namespaced_name,
                original_name=original_name,
                status=AuditStatus.OK,
                started_perf=started,
                policy_decision=decision,
                findings=out_findings,
                request_preview=arguments,
                response_preview={"message_count": len(redacted_prompt.messages)},
            )
            return redacted_prompt
