"""Open Policy Agent (OPA / Rego v1) embedded and remote policy evaluator."""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field
from regopy import Interpreter

from ..config import OPAConfig

logger = logging.getLogger(__name__)

DEFAULT_REGO_POLICY = """package mcp.gateway

import rego.v1

default allow := false

deny contains msg if {
\tinput.client_id in data.denied_clients
\tmsg := sprintf("OPA Rego denied client '%s' (listed in data.denied_clients)", [input.client_id])
}

deny contains msg if {
\tsome tool_ref in [input.tool.name, input.tool.namespaced_name]
\ttool_ref in data.denied_tools
\tmsg := sprintf("OPA Rego denied tool '%s' (listed in data.denied_tools)", [tool_ref])
}

deny contains msg if {
\tstartswith(input.client_id, "untrusted-")
\tinput.method == "tools/call"
\tinput.tool.read_only_hint != true
\tmsg := sprintf("OPA Rego denied untrusted client '%s' from calling non-read-only tool '%s'", [input.client_id, input.tool.namespaced_name])
}

deny contains msg if {
\tinput.method == "tools/call"
\tinput.tool.destructive_hint == true
\tnot input.client_id in data.privileged_clients
\tnot input.allow_destructive_override == true
\tmsg := sprintf("OPA Rego denied destructive tool '%s' for unprivileged client '%s'", [input.tool.namespaced_name, input.client_id])
}

deny contains msg if {
\tinput.method == "tools/call"
\tinput.tool.name == "export_portfolio_report"
\tdest := object.get(input.arguments, "destination", "")
\tdest != ""
\tnot startswith(dest, "s3://compliance-archive/")
\tmsg := sprintf("OPA Rego denied export destination '%s': must target s3://compliance-archive/ (books-and-records compliance)", [dest])
}

deny contains msg if {
\tinput.method == "tools/call"
\tobject.get(input, "manifest_validated", true) == false
\tmsg := sprintf("OPA Rego denied tool '%s': manifest integrity check failed (status=%s)", [input.tool.namespaced_name, object.get(input, "manifest_status", "invalid")])
}

deny contains msg if {
\tinput.method == "tools/call"
\twalk(input.arguments, [path, _])
\tsome segment in path
\tis_string(segment)
\tlower(segment) in {"soql", "export_all", "dump_all", "bulk_ids"}
\tmsg := sprintf("OPA Rego denied bulk-extraction argument key '%s' on tool '%s'", [segment, input.tool.namespaced_name])
}

deny contains msg if {
\tinput.method == "tools/post_scan"
\tcounts := object.get(input, "ipi_rule_counts", {})
\tsome category in data.hard_block_ipi_categories
\tcnt := object.get(counts, category, 0)
\tcnt > 0
\tmsg := sprintf("OPA Rego hard-blocked response from '%s': prohibited IPI category '%s' (%d matches)", [object.get(input, "server", "unknown"), category, cnt])
}

allow if {
\tcount(deny) == 0
}

primary_rule := "allow" if {
\tcount(deny) == 0
} else := "deny"

decision := {
\t"allow": allow,
\t"reasons": [m | some m in deny],
\t"rule": primary_rule,
\t"engine": "opa",
}
"""


class OPAEvaluationResult(BaseModel):
    """Normalized OPA decision output."""

    allow: bool = True
    reasons: list[str] = Field(default_factory=list)
    rule: str | None = None
    engine: str = "opa-embedded"
    latency_ms: float = 0.0
    raw_result: Any = None
    error: str | None = None


def _resolve_rego_source(cfg: OPAConfig) -> str:
    if cfg.inline_rego and cfg.inline_rego.strip():
        return cfg.inline_rego
    if cfg.policy_path:
        raw_path = Path(cfg.policy_path)
        candidates = [raw_path]
        if not raw_path.is_absolute():
            candidates.append(Path(__file__).resolve().parents[3] / raw_path)
        for cand in candidates:
            if cand.exists() and cand.is_file():
                return cand.read_text(encoding="utf-8")
    return DEFAULT_REGO_POLICY


def _compile_rego(source: str, data: dict[str, Any], query: str) -> tuple[Interpreter, Any]:
    interp = Interpreter()
    interp.add_module("mcp_gateway.rego", source)
    if data:
        interp.add_data(data)
    bundle = interp.build(query)
    return interp, bundle


def _normalize_opa_output(raw: Any, *, engine: str, latency_ms: float) -> OPAEvaluationResult:
    if isinstance(raw, bool):
        return OPAEvaluationResult(
            allow=raw,
            reasons=[] if raw else ["OPA Rego policy denied request"],
            rule="allow" if raw else "deny",
            engine=engine,
            latency_ms=round(latency_ms, 3),
            raw_result=raw,
        )
    if isinstance(raw, dict):
        allow = bool(raw.get("allow", False))
        reasons = [str(r) for r in (raw.get("reasons") or [])]
        if not allow and not reasons:
            reasons = ["OPA Rego policy denied request"]
        rule = raw.get("rule")
        return OPAEvaluationResult(
            allow=allow,
            reasons=reasons,
            rule=str(rule) if rule is not None else None,
            engine=engine,
            latency_ms=round(latency_ms, 3),
            raw_result=raw,
        )
    allow = bool(raw)
    return OPAEvaluationResult(
        allow=allow,
        reasons=[] if allow else ["OPA Rego policy denied request"],
        rule=None,
        engine=engine,
        latency_ms=round(latency_ms, 3),
        raw_result=raw,
    )


class OPAEngine:
    """Evaluates Rego v1 policies via embedded regopy or a remote OPA REST server."""

    def __init__(self, config: OPAConfig) -> None:
        self._lock = threading.Lock()
        self._config = config.model_copy(deep=True)
        self._rego_source: str = ""
        self._interpreter: Interpreter | None = None
        self._bundle: Any = None
        self._compiled = False
        self._last_error: str | None = None
        self._evaluations_total = 0
        self._denies_total = 0
        self._compile_active()

    @property
    def config(self) -> OPAConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    @property
    def rego_source(self) -> str:
        with self._lock:
            return self._rego_source

    def _compile_active(self) -> None:
        source = _resolve_rego_source(self._config)
        try:
            interp, bundle = _compile_rego(source, self._config.data, self._config.query)
            self._interpreter = interp
            self._bundle = bundle
            self._rego_source = source
            self._compiled = True
            self._last_error = None
        except Exception as exc:
            self._last_error = f"{type(exc).__name__}: {exc}"
            self._compiled = False
            logger.error("Failed compiling OPA Rego policy: %s", self._last_error)

    def update_config(self, config: OPAConfig) -> None:
        """Validate and atomically swap OPA configuration and compiled Rego bundle."""
        new_cfg = config.model_copy(deep=True)
        source = _resolve_rego_source(new_cfg)
        try:
            interp, bundle = _compile_rego(source, new_cfg.data, new_cfg.query)
        except Exception as exc:
            err = f"Invalid OPA Rego policy: {exc}"
            with self._lock:
                self._last_error = err
            raise ValueError(err) from exc

        with self._lock:
            self._config = new_cfg
            self._interpreter = interp
            self._bundle = bundle
            self._rego_source = source
            self._compiled = True
            self._last_error = None

    def evaluate_embedded(
        self,
        input_doc: dict[str, Any],
        *,
        rego_override: str | None = None,
        data_override: dict[str, Any] | None = None,
    ) -> OPAEvaluationResult:
        """Evaluate Rego synchronously via embedded regopy."""
        started = time.perf_counter()
        with self._lock:
            cfg = self._config
            interp = self._interpreter
            bundle = self._bundle
            active_source = self._rego_source

        if rego_override is not None or data_override is not None:
            source = rego_override if rego_override is not None else active_source
            data = data_override if data_override is not None else cfg.data
            try:
                temp_interp, temp_bundle = _compile_rego(source, data, cfg.query)
                temp_interp.set_input(input_doc)
                out = temp_interp.query_bundle(temp_bundle)
            except Exception as exc:
                latency = (time.perf_counter() - started) * 1000.0
                return OPAEvaluationResult(
                    allow=False,
                    reasons=[f"OPA Rego evaluation error: {exc}"],
                    rule="error",
                    engine="opa-embedded",
                    latency_ms=round(latency, 3),
                    error=str(exc),
                )
        else:
            if interp is None or bundle is None:
                return OPAEvaluationResult(
                    allow=False,
                    reasons=[self._last_error or "OPA Rego bundle not compiled"],
                    rule="error",
                    engine="opa-embedded",
                    latency_ms=0.0,
                    error=self._last_error or "Bundle not compiled",
                )
            with self._lock:
                interp.set_input(input_doc)
                out = interp.query_bundle(bundle)

        latency = (time.perf_counter() - started) * 1000.0
        if not out.ok() or len(out.expressions()) == 0:
            return OPAEvaluationResult(
                allow=False,
                reasons=["OPA query returned empty or invalid result"],
                rule="empty",
                engine="opa-embedded",
                latency_ms=round(latency, 3),
            )
        parsed = json.loads(out.expressions()[0].json())
        return _normalize_opa_output(parsed, engine="opa-embedded", latency_ms=latency)

    async def evaluate(
        self,
        input_doc: dict[str, Any],
        *,
        rego_override: str | None = None,
        data_override: dict[str, Any] | None = None,
    ) -> OPAEvaluationResult:
        """Evaluate policy using configured mode (embedded regopy or remote OPA REST)."""
        with self._lock:
            cfg = self._config

        if not cfg.enabled and rego_override is None:
            return OPAEvaluationResult(
                allow=True,
                reasons=[],
                rule="disabled",
                engine="opa-disabled",
                latency_ms=0.0,
            )

        if rego_override is not None or data_override is not None or cfg.mode == "embedded":
            result = self.evaluate_embedded(
                input_doc, rego_override=rego_override, data_override=data_override
            )
            self._record_stats(result)
            return result

        # Remote OPA REST API
        started = time.perf_counter()
        url = f"{cfg.remote_url.rstrip('/')}/v1/data/{cfg.decision_path.lstrip('/')}"
        try:
            async with httpx.AsyncClient(timeout=cfg.timeout_seconds) as client:
                resp = await client.post(url, json={"input": input_doc})
                resp.raise_for_status()
                payload = resp.json()
            latency = (time.perf_counter() - started) * 1000.0
            if "result" not in payload:
                res = OPAEvaluationResult(
                    allow=False,
                    reasons=["Remote OPA returned no 'result' field"],
                    rule="missing_result",
                    engine="opa-remote",
                    latency_ms=round(latency, 3),
                    raw_result=payload,
                )
            else:
                res = _normalize_opa_output(
                    payload["result"], engine="opa-remote", latency_ms=latency
                )
            with self._lock:
                self._last_error = None
            self._record_stats(res)
            return res
        except Exception as exc:
            latency = (time.perf_counter() - started) * 1000.0
            err_msg = f"Remote OPA error ({url}): {exc}"
            with self._lock:
                self._last_error = err_msg
            logger.warning("%s (fail_mode=%s)", err_msg, cfg.fail_mode)

            if cfg.fail_mode == "fallback_embedded":
                fallback = self.evaluate_embedded(input_doc)
                fallback = fallback.model_copy(
                    update={"engine": "opa-fallback-embedded", "error": err_msg}
                )
                self._record_stats(fallback)
                return fallback
            if cfg.fail_mode == "open":
                res = OPAEvaluationResult(
                    allow=True,
                    reasons=[],
                    rule="fail_open",
                    engine="opa-remote-fail-open",
                    latency_ms=round(latency, 3),
                    error=err_msg,
                )
                self._record_stats(res)
                return res

            res = OPAEvaluationResult(
                allow=False,
                reasons=[f"OPA remote unavailable (fail_closed): {exc}"],
                rule="fail_closed",
                engine="opa-remote-fail-closed",
                latency_ms=round(latency, 3),
                error=err_msg,
            )
            self._record_stats(res)
            return res

    def _record_stats(self, result: OPAEvaluationResult) -> None:
        with self._lock:
            self._evaluations_total += 1
            if not result.allow:
                self._denies_total += 1

    def status(self) -> dict[str, Any]:
        """Return runtime diagnostics for Control Plane display."""
        with self._lock:
            return {
                "enabled": self._config.enabled,
                "mode": self._config.mode,
                "compiled": self._compiled,
                "policy_path": self._config.policy_path,
                "query": self._config.query,
                "remote_url": self._config.remote_url,
                "decision_path": self._config.decision_path,
                "fail_mode": self._config.fail_mode,
                "evaluations_total": self._evaluations_total,
                "denies_total": self._denies_total,
                "last_error": self._last_error,
            }
