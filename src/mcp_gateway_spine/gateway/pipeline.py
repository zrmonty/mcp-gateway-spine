"""Central Gateway Spine orchestration pipeline for federated MCP requests."""

from __future__ import annotations

import time
import uuid
from typing import Any

import mcp.types as types
from mcp.shared.exceptions import MCPError

from ..config import GatewayConfig
from ..guardrails.policy import PolicyEngine
from ..guardrails.redactor import RedactionEngine
from ..hot_reload import ConfigReloader
from ..models import (
    AuditEvent,
    AuditStatus,
    PolicyDecision,
    RedactionFinding,
    SpineStageSummary,
    TopologySnapshot,
)
from ..observability.audit import AuditLogger
from ..observability.metrics import MetricsRegistry
from ..observability.telemetry import TelemetryManager
from ..resilience.circuit_breaker import CircuitBreakerRegistry
from ..resilience.rate_limiter import HierarchicalRateLimiter
from ..upstream.registry import UpstreamRegistry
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
        self.config_path = config_path
        self.reloader: ConfigReloader | None = None
        self._started_at = time.monotonic()

    @classmethod
    def from_config(
        cls, config: GatewayConfig, *, config_path: str | None = None
    ) -> GatewayPipeline:
        """Construct a wired GatewayPipeline from a validated GatewayConfig."""
        rate_limiter = HierarchicalRateLimiter(config.resilience.rate_limits)
        circuit_breakers = CircuitBreakerRegistry(config.resilience.circuit_breaker)
        registry = UpstreamRegistry(
            circuit_breakers=circuit_breakers,
            namespace_separator=config.server.namespace_separator,
        )
        policy_engine = PolicyEngine(config.policies)
        redactor = RedactionEngine(config.guardrails)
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
            config_path=config_path,
        )

    async def apply_config(self, new_config: GatewayConfig) -> None:
        """Apply updated configuration live across all spine subsystems."""
        self.config = new_config
        self.registry.set_separator(new_config.server.namespace_separator)
        self.rate_limiter.update_config(new_config.resilience.rate_limits)
        self.circuit_breakers.update_config(new_config.resilience.circuit_breaker)
        self.policy_engine.update_config(new_config.policies)
        self.redactor.update_config(new_config.guardrails)
        await self.registry.reconcile(new_config.upstreams)

    def current_config(self) -> GatewayConfig:
        """Build a live GatewayConfig reflecting runtime mutations from the Control Plane."""
        return self.config.model_copy(
            update={
                "upstreams": self.registry.list_configs(),
                "resilience": self.config.resilience.model_copy(
                    update={
                        "rate_limits": self.rate_limiter.config,
                        "circuit_breaker": self.circuit_breakers.config,
                    }
                ),
                "policies": self.policy_engine.config,
                "guardrails": self.redactor.config,
            }
        )

    def topology_snapshot(self) -> TopologySnapshot:
        """Return a complete live snapshot of gateway topology, pipeline stages, and metrics."""
        upstreams = self.registry.snapshots()
        metrics_snap = self.metrics.snapshot(upstreams)
        pol_cfg = self.policy_engine.config
        red_cfg = self.redactor.config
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
        )
        self.metrics.record(
            server=server,
            status=status,
            latency_ms=latency_ms,
            redaction_count=redaction_count,
            presidio_redactions=presidio_redactions,
            opa_denied=opa_denied,
        )
        self.audit.emit(event)
        return event

    async def list_tools(self, ctx: RequestContext | None = None) -> types.ListToolsResult:
        ctx = ctx or get_request_context()
        started = time.perf_counter()
        with self.telemetry.start_span(
            "mcp.gateway.tools.list",
            traceparent=ctx.traceparent,
            attributes={"mcp.client_id": ctx.client_id, "mcp.method": "tools/list"},
        ) as span:
            trace_id, span_id = self.telemetry.span_ids(span)
            tools = [gw_tool for _, _, gw_tool in self.registry.federated_tools()]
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
            span.set_attribute("mcp.server", server_name)
            span.set_attribute("mcp.original_tool", original_name)

            # 1. Rate Limiter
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
                )
                return result, event

            # 2. Policy, OPA Rego & Argument Guardrails
            decision = await self.policy_engine.evaluate_async(
                method="tools/call",
                client_id=ctx.client_id,
                server=server_name,
                target_name=original_name,
                namespaced_name=namespaced_name,
                arguments=arguments,
                tool_annotations=raw_tool.annotations,
            )
            span.set_attribute("gateway.policy.allowed", decision.allowed)
            span.set_attribute("gateway.policy.would_block", decision.would_block)
            if decision.opa_decision:
                span.set_attribute(
                    "gateway.opa.engine", str(decision.opa_decision.get("engine", ""))
                )
                span.set_attribute("gateway.opa.allow", bool(decision.opa_decision.get("allow", True)))
            if not decision.allowed:
                status = (
                    AuditStatus.BLOCKED_POLICY
                    if decision.blocked_by in ("policy_rule", "opa_rego")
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
                    )
                    return result, event

            # 4. Circuit Breaker
            breaker = self.circuit_breakers.get(server_name)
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
                )
                return result, event

            # 5. Execute downstream call
            try:
                raw_result = await conn.call_tool(original_name, forwarded_args or {})
            except TimeoutError:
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
                )
                return result, event
            except Exception as exc:
                err_msg = f"Upstream '{server_name}' execution failed: {exc}"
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
                )
                return result, event

            # 6. Handle upstream tool error & Output Redaction
            err_msg: str | None = None
            if raw_result.is_error:
                err_msg = _extract_error_text(raw_result)
                status = AuditStatus.ERROR
                if self.circuit_breakers.config.trip_on_tool_error:
                    breaker.record_failure(err_msg)
                else:
                    breaker.record_success()
                self.telemetry.mark_error(span, err_msg)
            else:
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
                )
                return result, event

            all_findings = in_findings + out_findings
            span.set_attribute("gateway.redactions", sum(f.count for f in all_findings))
            span.set_attribute(
                "gateway.presidio.redactions",
                sum(f.count for f in all_findings if f.engine == "presidio"),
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
                findings=all_findings,
                request_preview=forwarded_args,
                response_preview=_summarize_call_result(redacted_result),
                error_message=err_msg,
            )
            return redacted_result, event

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
