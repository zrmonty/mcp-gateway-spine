"""Gateway-level parallel composite advisory tools with provenance and staleness tracking."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

import mcp.types as types
from pydantic import BaseModel

from ..config import CompositeToolsConfig
from ..models import ToolSummary
from .context import RequestContext


class SourceProvenance(BaseModel):
    """Per-source provenance, retrieval timestamp, and staleness status."""

    source_system: str
    tool_called: str
    as_of_date: str | None = None
    retrieved_at_utc: str
    data_age_days: int | None = None
    is_stale: bool = False
    status: Literal["ok", "unavailable", "circuit_open", "timeout", "error"] = "ok"
    latency_ms: float = 0.0
    error: str | None = None


@dataclass(frozen=True)
class CompositeToolSpec:
    """Descriptor for an orchestrator tool hosted directly inside the gateway."""

    name: str
    description: str
    input_schema: dict[str, Any]
    annotations: types.ToolAnnotations


UpstreamInvoker = Callable[
    [str, str, dict[str, Any], RequestContext],
    Awaitable[tuple[Any, SourceProvenance]],
]

_REVIEW_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "household_id": {
            "type": "string",
            "default": "HH-001042",
            "description": "Canonical Salesforce FSC household identifier",
        },
        "lookback_meetings": {
            "type": "integer",
            "default": 3,
            "minimum": 1,
            "maximum": 12,
            "description": "Number of recent Zocks advisory meetings to synthesize",
        },
    },
}

_FAP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "household_id": {
            "type": "string",
            "default": "HH-001042",
            "description": "Canonical Salesforce FSC household identifier",
        },
        "review_quarter": {
            "type": "string",
            "default": "Q4-2026",
            "description": "Target quarterly planning period",
        },
    },
}

_SPECS: tuple[CompositeToolSpec, ...] = (
    CompositeToolSpec(
        name="prepare_client_review_packet",
        description=(
            "[composite] Parallel Client Review Packet combining Salesforce FSC household "
            "profile/tasks, Orion portfolio & IPS drift, and Zocks meeting intelligence with "
            "per-source provenance and staleness tracking."
        ),
        input_schema=_REVIEW_SCHEMA,
        annotations=types.ToolAnnotations(read_only_hint=True, idempotent_hint=True),
    ),
    CompositeToolSpec(
        name="get_fap_planning_snapshot",
        description=(
            "[composite] Parallel Financial Action Plan (FAP) snapshot combining Salesforce FSC "
            "tax/KYC posture, Orion portfolio & recommended actions, and Zocks follow-ups with "
            "per-source provenance."
        ),
        input_schema=_FAP_SCHEMA,
        annotations=types.ToolAnnotations(read_only_hint=True, idempotent_hint=True),
    ),
)


def parse_call_result_payload(result: types.CallToolResult) -> Any:
    """Extract structured JSON (or raw text) from an upstream CallToolResult."""
    if result.structured_content is not None:
        sc = result.structured_content
        if (
            isinstance(sc, dict)
            and set(sc.keys()) == {"result"}
            and isinstance(sc["result"], str)
        ):
            raw = sc["result"].strip()
            if raw:
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    return {"raw_text": raw}
        return sc
    texts = [block.text for block in result.content if isinstance(block, types.TextContent)]
    joined = "\n".join(texts).strip()
    if not joined:
        return {}
    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        return {"raw_text": joined}


def extract_as_of_date(payload: Any) -> str | None:
    """Find best available source as-of date inside an upstream tool payload."""
    if not isinstance(payload, dict):
        return None
    for key in ("as_of_date", "beneficiary_last_reviewed", "date"):
        val = payload.get(key)
        if isinstance(val, str) and len(val) >= 10:
            return val[:10]
    meetings = payload.get("meetings")
    if isinstance(meetings, list) and meetings:
        first = meetings[0]
        if isinstance(first, dict) and isinstance(first.get("date"), str):
            return first["date"][:10]
    return None


def compute_data_age_days(as_of_date: str | None, *, now_utc: datetime | None = None) -> int | None:
    """Compute whole-day age relative to UTC today, clamping negative future dates to 0."""
    if not as_of_date:
        return None
    try:
        parsed_date = datetime.strptime(as_of_date[:10], "%Y-%m-%d").date()
    except ValueError:
        return None
    ref_date = (now_utc or datetime.now(UTC)).date()
    return max(0, (ref_date - parsed_date).days)


class CompositeToolRegistry:
    """Manages gateway-level composite tools and fans out calls in parallel."""

    def __init__(self, config: CompositeToolsConfig | None = None, separator: str = "__") -> None:
        self._lock = threading.Lock()
        self._config = (config or CompositeToolsConfig()).model_copy(deep=True)
        self._separator = separator
        self._specs_by_name = {spec.name: spec for spec in _SPECS}

    @property
    def config(self) -> CompositeToolsConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._config.enabled

    @property
    def namespace(self) -> str:
        with self._lock:
            return self._config.namespace

    def update_config(
        self, config: CompositeToolsConfig, *, separator: str | None = None
    ) -> None:
        with self._lock:
            self._config = config.model_copy(deep=True)
            if separator is not None:
                self._separator = separator

    def set_separator(self, separator: str) -> None:
        with self._lock:
            self._separator = separator

    def _build_mcp_tool(self, spec: CompositeToolSpec, ns: str, sep: str) -> types.Tool:
        return types.Tool(
            name=f"{ns}{sep}{spec.name}",
            description=spec.description,
            input_schema=dict(spec.input_schema),
            annotations=spec.annotations,
            meta={
                "gateway_server": ns,
                "gateway_namespace": ns,
                "original_name": spec.name,
                "composite": True,
            },
        )

    def tools(self) -> list[tuple[str, types.Tool]]:
        """Return enabled composite (server_namespace, mcp.types.Tool) entries."""
        with self._lock:
            cfg = self._config
            sep = self._separator
        if not cfg.enabled:
            return []
        return [(cfg.namespace, self._build_mcp_tool(spec, cfg.namespace, sep)) for spec in _SPECS]

    def tool_summaries(self) -> list[ToolSummary]:
        """Return UI/API catalog summaries for enabled composite tools."""
        with self._lock:
            cfg = self._config
            sep = self._separator
        if not cfg.enabled:
            return []
        return [
            ToolSummary(
                name=f"{cfg.namespace}{sep}{spec.name}",
                original_name=spec.name,
                server=cfg.namespace,
                description=spec.description,
                input_schema=dict(spec.input_schema),
                read_only=bool(spec.annotations.read_only_hint),
                destructive=bool(spec.annotations.destructive_hint),
                idempotent=bool(spec.annotations.idempotent_hint),
                open_world=bool(spec.annotations.open_world_hint),
                is_composite=True,
            )
            for spec in _SPECS
        ]

    def find_tool(self, namespaced_name: str) -> tuple[str, types.Tool, CompositeToolSpec] | None:
        """Resolve a composite namespaced tool name -> (namespace, mcp.types.Tool, spec)."""
        with self._lock:
            cfg = self._config
            sep = self._separator
        if not cfg.enabled:
            return None
        prefix = f"{cfg.namespace}{sep}"
        if not namespaced_name.startswith(prefix):
            return None
        original = namespaced_name[len(prefix) :]
        spec = self._specs_by_name.get(original)
        if spec is None:
            return None
        return cfg.namespace, self._build_mcp_tool(spec, cfg.namespace, sep), spec

    async def execute(
        self,
        original_name: str,
        arguments: dict[str, Any],
        *,
        invoker: UpstreamInvoker,
        ctx: RequestContext,
    ) -> types.CallToolResult:
        """Execute a gateway-level composite tool with parallel upstream fan-out."""
        household_id = str(arguments.get("household_id") or "HH-001042")

        if original_name == "prepare_client_review_packet":
            lookback = int(arguments.get("lookback_meetings") or 3)
            calls: list[tuple[str, str, str, dict[str, Any]]] = [
                ("salesforce_profile", "salesforce", "get_household_profile", {"household_id": household_id}),
                ("salesforce_tasks", "salesforce", "list_open_service_tasks", {"household_id": household_id}),
                ("orion_portfolio", "orion", "get_household_portfolio", {"household_id": household_id}),
                ("orion_drift", "orion", "get_allocation_drift", {"household_id": household_id}),
                ("zocks_review_prep", "zocks", "client_review_prep", {"household_id": household_id, "lookback_meetings": lookback}),
            ]
        elif original_name == "get_fap_planning_snapshot":
            quarter = str(arguments.get("review_quarter") or "Q4-2026")
            calls = [
                ("salesforce_profile", "salesforce", "get_household_profile", {"household_id": household_id}),
                ("orion_portfolio", "orion", "get_household_portfolio", {"household_id": household_id}),
                ("orion_fap", "orion", "financial_action_plan_prep", {"household_id": household_id, "review_quarter": quarter}),
                ("zocks_action_items", "zocks", "extract_meeting_action_items", {"household_id": household_id}),
            ]
        else:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"Unknown composite tool: {original_name}")],
                is_error=True,
            )

        results = await asyncio.gather(
            *(invoker(server, tool_name, call_args, ctx) for _, server, tool_name, call_args in calls)
        )

        sections: dict[str, Any] = {}
        provenance: list[SourceProvenance] = []
        for (section_key, _, _, _), (payload, prov) in zip(calls, results, strict=True):
            provenance.append(prov)
            sections[section_key] = payload if prov.status == "ok" else {"status": prov.status, "error": prov.error}

        packet: dict[str, Any] = {
            "packet_type": original_name,
            "household_id": household_id,
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "has_stale_sources": any(p.is_stale for p in provenance),
            "degraded_sources": sorted({p.source_system for p in provenance if p.status != "ok"}),
            "provenance": [p.model_dump(mode="json") for p in provenance],
            "sections": sections,
        }
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(packet, indent=2))],
            structured_content=packet,
            is_error=False,
        )
