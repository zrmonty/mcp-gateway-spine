"""Policy evaluation, destructive-tool blocking, and argument inspection."""

from __future__ import annotations

import fnmatch
import json
import logging
import re
import threading
from typing import Any

import mcp.types as types

from ..config import PolicyConfig, PolicyRuleConfig
from ..models import PolicyAction, PolicyDecision, PolicyMode
from .opa import OPAEngine

logger = logging.getLogger(__name__)


def _nesting_depth(value: Any, depth: int = 0) -> int:
    if isinstance(value, dict):
        if not value:
            return depth + 1
        return max(_nesting_depth(v, depth + 1) for v in value.values())
    if isinstance(value, list):
        if not value:
            return depth + 1
        return max(_nesting_depth(v, depth + 1) for v in value)
    return depth


def _iter_strings(value: Any, path: str = "$") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(value, str):
        items.append((path, value))
    elif isinstance(value, dict):
        for k, v in value.items():
            items.append((f"{path}<key:{k}>", str(k)))
            items.extend(_iter_strings(v, f"{path}.{k}"))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            items.extend(_iter_strings(item, f"{path}[{idx}]"))
    return items


class PolicyEngine:
    """Evaluates ordered access rules, destructive tool guards, and argument constraints."""

    def __init__(self, config: PolicyConfig) -> None:
        self._lock = threading.Lock()
        self._config = config.model_copy(deep=True)
        self._compiled_arg_patterns: list[re.Pattern[str]] = []
        self.opa = OPAEngine(config.opa)
        self._compile_patterns()

    @property
    def config(self) -> PolicyConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: PolicyConfig) -> None:
        self.opa.update_config(config.opa)
        with self._lock:
            self._config = config.model_copy(deep=True)
            self._compile_patterns()

    def _compile_patterns(self) -> None:
        compiled: list[re.Pattern[str]] = []
        for pattern in self._config.blocked_argument_patterns:
            try:
                compiled.append(re.compile(pattern))
            except re.error as exc:
                logger.warning("Ignoring invalid blocked_argument_pattern '%s': %s", pattern, exc)
        self._compiled_arg_patterns = compiled

    def _match_rule(
        self,
        rule: PolicyRuleConfig,
        *,
        method: str,
        client_id: str,
        server: str,
        target_name: str,
        namespaced_name: str | None,
    ) -> bool:
        if not rule.enabled:
            return False
        if not fnmatch.fnmatchcase(method, rule.method):
            return False
        if not fnmatch.fnmatchcase(client_id, rule.client_pattern):
            return False
        if not fnmatch.fnmatchcase(server, rule.server_pattern):
            return False

        candidates = [target_name]
        if namespaced_name:
            candidates.append(namespaced_name)
        return any(fnmatch.fnmatchcase(cand, rule.tool_pattern) for cand in candidates)

    def _inspect_arguments(
        self,
        cfg: PolicyConfig,
        patterns: list[re.Pattern[str]],
        *,
        target_name: str,
        namespaced_name: str | None,
        arguments: dict[str, Any] | None,
    ) -> list[str]:
        if arguments is None:
            return []

        findings: list[str] = []
        try:
            payload_bytes = len(json.dumps(arguments, default=str).encode("utf-8"))
        except Exception:
            payload_bytes = len(str(arguments).encode("utf-8"))

        if payload_bytes > cfg.max_argument_bytes:
            findings.append(
                f"Argument payload ({payload_bytes} bytes) exceeds limit ({cfg.max_argument_bytes} bytes)"
            )

        depth = _nesting_depth(arguments)
        if depth > cfg.max_nesting_depth:
            findings.append(
                f"Argument nesting depth ({depth}) exceeds limit ({cfg.max_nesting_depth})"
            )

        for path, text in _iter_strings(arguments):
            for pat in patterns:
                if pat.search(text):
                    findings.append(
                        f"Blocked argument pattern '{pat.pattern}' matched at {path}"
                    )

        candidates = [target_name]
        if namespaced_name:
            candidates.append(namespaced_name)

        for arg_rule in cfg.argument_rules:
            if not any(fnmatch.fnmatchcase(cand, arg_rule.tool_pattern) for cand in candidates):
                continue
            for req in arg_rule.required_keys:
                if req not in arguments or arguments[req] is None:
                    findings.append(f"Missing required argument '{req}'")
            for forb in arg_rule.forbidden_keys:
                if forb in arguments:
                    findings.append(f"Forbidden argument '{forb}' provided")
            for param, regex_str in arg_rule.param_regex.items():
                if param in arguments and arguments[param] is not None:
                    try:
                        if not re.search(regex_str, str(arguments[param])):
                            findings.append(
                                f"Argument '{param}' failed pattern '{regex_str}'"
                            )
                    except re.error as exc:
                        logger.warning("Invalid param_regex '%s': %s", regex_str, exc)

        return findings

    def _evaluate_local(
        self,
        *,
        method: str,
        client_id: str,
        server: str,
        target_name: str,
        namespaced_name: str | None = None,
        arguments: dict[str, Any] | None = None,
        tool_annotations: types.ToolAnnotations | None = None,
    ) -> tuple[PolicyConfig, str | None, str | None, str | None, bool, list[str]]:
        with self._lock:
            cfg = self._config
            arg_patterns = list(self._compiled_arg_patterns)

        matched_rule_name: str | None = None
        allow_destructive_override = False
        deny_reason: str | None = None
        blocked_by: str | None = None
        findings: list[str] = []

        # 1. Explicit ordered rules
        for rule in cfg.rules:
            if self._match_rule(
                rule,
                method=method,
                client_id=client_id,
                server=server,
                target_name=target_name,
                namespaced_name=namespaced_name,
            ):
                matched_rule_name = rule.name
                if rule.action == PolicyAction.DENY:
                    deny_reason = f"Denied by policy rule '{rule.name}'"
                    if rule.description:
                        deny_reason = f"{deny_reason}: {rule.description}"
                    blocked_by = "policy_rule"
                    findings.append(deny_reason)
                else:
                    allow_destructive_override = rule.allow_destructive
                break

        # 2. Destructive tool guard (for tools/call)
        if deny_reason is None and method == "tools/call" and cfg.block_destructive_tools:
            is_annotated_destructive = bool(
                tool_annotations is not None and tool_annotations.destructive_hint is True
            )
            name_candidates = [target_name.lower()]
            if namespaced_name:
                name_candidates.append(namespaced_name.lower())
            matches_destructive_pattern = any(
                fnmatch.fnmatchcase(cand, pat.lower())
                for cand in name_candidates
                for pat in cfg.destructive_name_patterns
            )
            if (is_annotated_destructive or matches_destructive_pattern) and not allow_destructive_override:
                blocked_by = "destructive_guard"
                marker = (
                    "destructiveHint=true"
                    if is_annotated_destructive
                    else "destructive tool naming pattern"
                )
                deny_reason = (
                    f"Destructive tool '{namespaced_name or target_name}' blocked ({marker})"
                )
                findings.append(deny_reason)

        # 3. Argument inspection (always runs even if an allow rule matched)
        if method == "tools/call":
            arg_findings = self._inspect_arguments(
                cfg,
                arg_patterns,
                target_name=target_name,
                namespaced_name=namespaced_name,
                arguments=arguments,
            )
            if arg_findings:
                findings.extend(arg_findings)
                if deny_reason is None:
                    blocked_by = "argument_guard"
                    deny_reason = arg_findings[0]

        return cfg, matched_rule_name, deny_reason, blocked_by, allow_destructive_override, findings

    @staticmethod
    def _finalize_decision(
        *,
        cfg: PolicyConfig,
        matched_rule_name: str | None,
        deny_reason: str | None,
        blocked_by: str | None,
        findings: list[str],
        opa_decision: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        if deny_reason is not None:
            if cfg.mode == PolicyMode.AUDIT_ONLY:
                return PolicyDecision(
                    allowed=True,
                    would_block=True,
                    reason=f"[audit_only] {deny_reason}",
                    matched_rule=matched_rule_name,
                    blocked_by=blocked_by,
                    findings=findings,
                    opa_decision=opa_decision,
                )
            return PolicyDecision(
                allowed=False,
                would_block=True,
                reason=deny_reason,
                matched_rule=matched_rule_name,
                blocked_by=blocked_by,
                findings=findings,
                opa_decision=opa_decision,
            )

        return PolicyDecision(
            allowed=True,
            would_block=False,
            reason="allowed",
            matched_rule=matched_rule_name,
            opa_decision=opa_decision,
        )

    def evaluate(
        self,
        *,
        method: str,
        client_id: str,
        server: str,
        target_name: str,
        namespaced_name: str | None = None,
        arguments: dict[str, Any] | None = None,
        tool_annotations: types.ToolAnnotations | None = None,
    ) -> PolicyDecision:
        """Evaluate access policy, destructive guard, and argument inspection synchronously."""
        cfg, matched_rule_name, deny_reason, blocked_by, _, findings = self._evaluate_local(
            method=method,
            client_id=client_id,
            server=server,
            target_name=target_name,
            namespaced_name=namespaced_name,
            arguments=arguments,
            tool_annotations=tool_annotations,
        )
        return self._finalize_decision(
            cfg=cfg,
            matched_rule_name=matched_rule_name,
            deny_reason=deny_reason,
            blocked_by=blocked_by,
            findings=findings,
        )

    async def evaluate_async(
        self,
        *,
        method: str,
        client_id: str,
        server: str,
        target_name: str,
        namespaced_name: str | None = None,
        arguments: dict[str, Any] | None = None,
        tool_annotations: types.ToolAnnotations | None = None,
        manifest_validated: bool = True,
        manifest_status: str = "unpinned",
        manifest_digest: str | None = None,
        manifest_findings: list[str] | None = None,
    ) -> PolicyDecision:
        """Evaluate local rules, manifest integrity, destructive/arg guards, and OPA Rego policies."""
        (
            cfg,
            matched_rule_name,
            deny_reason,
            blocked_by,
            allow_destructive_override,
            findings,
        ) = self._evaluate_local(
            method=method,
            client_id=client_id,
            server=server,
            target_name=target_name,
            namespaced_name=namespaced_name,
            arguments=arguments,
            tool_annotations=tool_annotations,
        )

        if (
            method == "tools/call"
            and cfg.manifest_lock.enabled
            and not manifest_validated
            and (
                cfg.manifest_lock.mode == "enforce"
                or manifest_status in ("drifted", "poisoned")
            )
        ):
            m_findings = manifest_findings or [
                f"Manifest integrity check failed for '{namespaced_name or target_name}' ({manifest_status})"
            ]
            findings.extend(m_findings)
            if deny_reason is None:
                deny_reason = m_findings[0]
                blocked_by = "manifest_guard"
                matched_rule_name = f"manifest:{manifest_status}"

        opa_decision_dict: dict[str, Any] | None = None
        if cfg.opa.enabled and (deny_reason is None or cfg.mode == PolicyMode.AUDIT_ONLY):
            opa_input = {
                "method": method,
                "client_id": client_id,
                "server": server,
                "tool": {
                    "name": target_name,
                    "namespaced_name": namespaced_name or target_name,
                    "destructive_hint": bool(tool_annotations and tool_annotations.destructive_hint),
                    "read_only_hint": bool(tool_annotations and tool_annotations.read_only_hint),
                    "idempotent_hint": bool(tool_annotations and tool_annotations.idempotent_hint),
                    "open_world_hint": bool(tool_annotations and tool_annotations.open_world_hint),
                },
                "arguments": arguments or {},
                "allow_destructive_override": allow_destructive_override,
                "manifest_validated": manifest_validated,
                "manifest_status": manifest_status,
                "manifest_digest": manifest_digest or "",
            }
            opa_res = await self.opa.evaluate(opa_input)
            opa_decision_dict = opa_res.model_dump(mode="json")
            if not opa_res.allow:
                opa_msg = opa_res.reasons[0] if opa_res.reasons else "Denied by OPA Rego policy"
                findings.extend(opa_res.reasons or [opa_msg])
                if deny_reason is None:
                    deny_reason = opa_msg
                    blocked_by = "opa_rego"
                    matched_rule_name = f"opa:{opa_res.rule}" if opa_res.rule else "opa"

        return self._finalize_decision(
            cfg=cfg,
            matched_rule_name=matched_rule_name,
            deny_reason=deny_reason,
            blocked_by=blocked_by,
            findings=findings,
            opa_decision=opa_decision_dict,
        )
