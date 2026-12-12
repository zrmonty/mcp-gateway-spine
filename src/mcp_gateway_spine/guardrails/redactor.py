"""Payload guardrails: secret and PII redaction across arguments and MCP results."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import mcp.types as types

from ..config import GuardrailsConfig
from ..models import RedactionFinding
from .presidio import PresidioEngine

logger = logging.getLogger(__name__)


def _luhn_valid(number_str: str) -> bool:
    """Validate candidate credit card digits with Luhn checksum."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _mask_preview(raw: str) -> str:
    """Return a non-sensitive preview hint for audit findings."""
    stripped = raw.strip()
    if len(stripped) <= 6:
        return "****"
    return f"{stripped[:2]}****{stripped[-2:]}"


@dataclass(frozen=True)
class _DetectorSpec:
    flag_name: str
    category: str
    pattern: re.Pattern[str]
    validator: Callable[[re.Match[str]], bool] | None = None
    preserve_prefix_group: int | None = None
    preserve_suffix_group: int | None = None
    secret_group: int | None = None


_BUILTIN_DETECTORS: tuple[_DetectorSpec, ...] = (
    _DetectorSpec(
        flag_name="private_key",
        category="PRIVATE_KEY",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    _DetectorSpec(
        flag_name="aws_access_key",
        category="AWS_KEY",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    _DetectorSpec(
        flag_name="anthropic_api_key",
        category="ANTHROPIC_KEY",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    ),
    _DetectorSpec(
        flag_name="openai_api_key",
        category="OPENAI_KEY",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    _DetectorSpec(
        flag_name="github_token",
        category="GITHUB_TOKEN",
        pattern=re.compile(
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
    ),
    _DetectorSpec(
        flag_name="jwt_token",
        category="JWT",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    _DetectorSpec(
        flag_name="bearer_token",
        category="BEARER_TOKEN",
        pattern=re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]{12,}=*)"),
        preserve_prefix_group=1,
        secret_group=2,
    ),
    _DetectorSpec(
        flag_name="generic_secret",
        category="SECRET",
        pattern=re.compile(
            r"(?i)\b((?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)"
            r"\s*[:=]\s*[\"']?)([^\s\"',;}{]{6,})([\"']?)"
        ),
        preserve_prefix_group=1,
        secret_group=2,
        preserve_suffix_group=3,
    ),
    _DetectorSpec(
        flag_name="ssn",
        category="SSN",
        pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    _DetectorSpec(
        flag_name="credit_card",
        category="CREDIT_CARD",
        pattern=re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
        validator=lambda m: _luhn_valid(m.group(0)),
    ),
    _DetectorSpec(
        flag_name="email",
        category="EMAIL",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    _DetectorSpec(
        flag_name="phone",
        category="PHONE",
        pattern=re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
    ),
)


class RedactionEngine:
    """Applies configurable secret and PII redaction without mutating source objects."""

    def __init__(self, config: GuardrailsConfig) -> None:
        self._lock = threading.Lock()
        self._config = config.model_copy(deep=True)
        self._compiled_custom: list[tuple[str, re.Pattern[str]]] = []
        self.presidio = PresidioEngine(config.presidio)
        self._compile_custom_patterns()

    @property
    def config(self) -> GuardrailsConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update_config(self, config: GuardrailsConfig) -> None:
        self.presidio.update_config(config.presidio)
        with self._lock:
            self._config = config.model_copy(deep=True)
            self._compile_custom_patterns()

    def _compile_custom_patterns(self) -> None:
        compiled: list[tuple[str, re.Pattern[str]]] = []
        for custom in self._config.custom_patterns:
            if not custom.enabled:
                continue
            try:
                compiled.append((custom.category.upper(), re.compile(custom.pattern)))
            except re.error as exc:
                logger.warning("Skipping invalid custom redaction regex '%s': %s", custom.name, exc)
        self._compiled_custom = compiled

    def _replacement_for(self, category: str, fmt: str) -> str:
        try:
            return fmt.format(category=category)
        except Exception:
            return f"[REDACTED:{category}]"

    def _apply_regex_detectors(
        self,
        text: str,
        *,
        direction: str,
        path: str,
        cfg: GuardrailsConfig,
        custom: list[tuple[str, re.Pattern[str]]],
    ) -> tuple[str, list[RedactionFinding]]:
        findings_map: dict[str, list[str]] = {}
        current = text

        def _apply_spec(
            spec_category: str,
            pattern: re.Pattern[str],
            validator: Callable[[re.Match[str]], bool] | None = None,
            prefix_grp: int | None = None,
            secret_grp: int | None = None,
            suffix_grp: int | None = None,
        ) -> None:
            nonlocal current
            token = self._replacement_for(spec_category, cfg.replacement_format)
            sentinel = cfg.replacement_format.split("{category}", 1)[0] or "[REDACTED:"

            def _sub(match: re.Match[str]) -> str:
                if validator is not None and not validator(match):
                    return match.group(0)
                raw_secret = match.group(secret_grp) if secret_grp else match.group(0)
                if sentinel in raw_secret or "[REDACTED:" in raw_secret:
                    return match.group(0)
                findings_map.setdefault(spec_category, []).append(_mask_preview(raw_secret))
                prefix = match.group(prefix_grp) if prefix_grp else ""
                suffix = match.group(suffix_grp) if suffix_grp else ""
                return f"{prefix}{token}{suffix}"

            current = pattern.sub(_sub, current)

        toggles = cfg.detectors
        for spec in _BUILTIN_DETECTORS:
            if getattr(toggles, spec.flag_name, False):
                _apply_spec(
                    spec.category,
                    spec.pattern,
                    validator=spec.validator,
                    prefix_grp=spec.preserve_prefix_group,
                    secret_grp=spec.secret_group,
                    suffix_grp=spec.preserve_suffix_group,
                )

        for category, custom_regex in custom:
            _apply_spec(category, custom_regex)

        findings = [
            RedactionFinding(
                category=category,
                direction=direction,
                path=path,
                count=len(samples),
                sample_mask=samples[0],
                engine="regex",
            )
            for category, samples in findings_map.items()
        ]
        return current, findings

    def redact_text(
        self,
        text: str,
        *,
        direction: str = "output",
        path: str = "$",
    ) -> tuple[str, list[RedactionFinding]]:
        """Redact sensitive tokens via regex detectors followed by embedded Presidio NER."""
        with self._lock:
            cfg = self._config
            custom = list(self._compiled_custom)

        if not cfg.enabled or not text:
            return text, []

        current, regex_findings = self._apply_regex_detectors(
            text, direction=direction, path=path, cfg=cfg, custom=custom
        )
        if cfg.presidio.enabled:
            current, presidio_findings = self.presidio.redact_text(
                current,
                direction=direction,
                path=path,
                replacement_format=cfg.replacement_format,
            )
            return current, regex_findings + presidio_findings
        return current, regex_findings

    async def redact_text_async(
        self,
        text: str,
        *,
        direction: str = "output",
        path: str = "$",
    ) -> tuple[str, list[RedactionFinding]]:
        """Redact sensitive tokens via regex detectors followed by Presidio (embedded or remote)."""
        with self._lock:
            cfg = self._config
            custom = list(self._compiled_custom)

        if not cfg.enabled or not text:
            return text, []

        current, regex_findings = self._apply_regex_detectors(
            text, direction=direction, path=path, cfg=cfg, custom=custom
        )
        if cfg.presidio.enabled:
            current, presidio_findings = await self.presidio.redact_text_async(
                current,
                direction=direction,
                path=path,
                replacement_format=cfg.replacement_format,
            )
            return current, regex_findings + presidio_findings
        return current, regex_findings

    def redact_value(
        self,
        value: Any,
        *,
        direction: str = "output",
        path: str = "$",
    ) -> tuple[Any, list[RedactionFinding]]:
        """Recursively redact nested dicts, lists, and strings."""
        with self._lock:
            enabled = self._config.enabled
        if not enabled:
            return value, []

        if isinstance(value, str):
            return self.redact_text(value, direction=direction, path=path)

        if isinstance(value, list):
            new_list: list[Any] = []
            all_findings: list[RedactionFinding] = []
            for idx, item in enumerate(value):
                redacted_item, item_findings = self.redact_value(
                    item, direction=direction, path=f"{path}[{idx}]"
                )
                new_list.append(redacted_item)
                all_findings.extend(item_findings)
            return new_list, all_findings

        if isinstance(value, dict):
            new_dict: dict[Any, Any] = {}
            all_findings = []
            for key, item in value.items():
                redacted_item, item_findings = self.redact_value(
                    item, direction=direction, path=f"{path}.{key}"
                )
                new_dict[key] = redacted_item
                all_findings.extend(item_findings)
            return new_dict, all_findings

        return value, []

    def redact_call_tool_result(
        self, result: types.CallToolResult
    ) -> tuple[types.CallToolResult, list[RedactionFinding]]:
        """Redact text and structured content inside an MCP CallToolResult."""
        with self._lock:
            if not self._config.enabled or not self._config.redact_outputs:
                return result, []

        findings: list[RedactionFinding] = []
        new_content: list[Any] = []
        for idx, block in enumerate(result.content):
            if isinstance(block, types.TextContent):
                redacted_text, block_findings = self.redact_text(
                    block.text, direction="output", path=f"$.content[{idx}].text"
                )
                findings.extend(block_findings)
                new_content.append(block.model_copy(update={"text": redacted_text}))
            elif isinstance(block, types.EmbeddedResource) and isinstance(
                block.resource, types.TextResourceContents
            ):
                redacted_text, block_findings = self.redact_text(
                    block.resource.text, direction="output", path=f"$.content[{idx}].resource.text"
                )
                findings.extend(block_findings)
                updated_res = block.resource.model_copy(update={"text": redacted_text})
                new_content.append(block.model_copy(update={"resource": updated_res}))
            else:
                new_content.append(block)

        structured = result.structured_content
        if structured is not None:
            structured, struct_findings = self.redact_value(
                structured, direction="output", path="$.structuredContent"
            )
            findings.extend(struct_findings)

        updated = result.model_copy(
            update={"content": new_content, "structured_content": structured}
        )
        return updated, findings

    def redact_read_resource_result(
        self, result: types.ReadResourceResult
    ) -> tuple[types.ReadResourceResult, list[RedactionFinding]]:
        """Redact text resource contents inside an MCP ReadResourceResult."""
        with self._lock:
            if not self._config.enabled or not self._config.redact_outputs:
                return result, []

        findings: list[RedactionFinding] = []
        new_contents: list[Any] = []
        for idx, item in enumerate(result.contents):
            if isinstance(item, types.TextResourceContents):
                redacted_text, item_findings = self.redact_text(
                    item.text, direction="output", path=f"$.contents[{idx}].text"
                )
                findings.extend(item_findings)
                new_contents.append(item.model_copy(update={"text": redacted_text}))
            else:
                new_contents.append(item)

        return result.model_copy(update={"contents": new_contents}), findings

    def redact_get_prompt_result(
        self, result: types.GetPromptResult
    ) -> tuple[types.GetPromptResult, list[RedactionFinding]]:
        """Redact prompt descriptions and text messages inside GetPromptResult."""
        with self._lock:
            if not self._config.enabled or not self._config.redact_outputs:
                return result, []

        findings: list[RedactionFinding] = []
        new_desc = result.description
        if new_desc:
            new_desc, desc_findings = self.redact_text(
                new_desc, direction="output", path="$.description"
            )
            findings.extend(desc_findings)

        new_messages: list[types.PromptMessage] = []
        for idx, msg in enumerate(result.messages):
            if isinstance(msg.content, types.TextContent):
                redacted_text, msg_findings = self.redact_text(
                    msg.content.text, direction="output", path=f"$.messages[{idx}].content.text"
                )
                findings.extend(msg_findings)
                new_content = msg.content.model_copy(update={"text": redacted_text})
                new_messages.append(msg.model_copy(update={"content": new_content}))
            else:
                new_messages.append(msg)

        return result.model_copy(update={"description": new_desc, "messages": new_messages}), findings

    async def redact_value_async(
        self,
        value: Any,
        *,
        direction: str = "output",
        path: str = "$",
    ) -> tuple[Any, list[RedactionFinding]]:
        """Asynchronously recursively redact nested dicts, lists, and strings."""
        with self._lock:
            enabled = self._config.enabled
        if not enabled:
            return value, []

        if isinstance(value, str):
            return await self.redact_text_async(value, direction=direction, path=path)

        if isinstance(value, list):
            new_list: list[Any] = []
            all_findings: list[RedactionFinding] = []
            for idx, item in enumerate(value):
                redacted_item, item_findings = await self.redact_value_async(
                    item, direction=direction, path=f"{path}[{idx}]"
                )
                new_list.append(redacted_item)
                all_findings.extend(item_findings)
            return new_list, all_findings

        if isinstance(value, dict):
            new_dict: dict[Any, Any] = {}
            all_findings = []
            for key, item in value.items():
                redacted_item, item_findings = await self.redact_value_async(
                    item, direction=direction, path=f"{path}.{key}"
                )
                new_dict[key] = redacted_item
                all_findings.extend(item_findings)
            return new_dict, all_findings

        return value, []

    async def redact_call_tool_result_async(
        self, result: types.CallToolResult
    ) -> tuple[types.CallToolResult, list[RedactionFinding]]:
        """Asynchronously redact text and structured content inside CallToolResult."""
        with self._lock:
            if not self._config.enabled or not self._config.redact_outputs:
                return result, []

        findings: list[RedactionFinding] = []
        new_content: list[Any] = []
        for idx, block in enumerate(result.content):
            if isinstance(block, types.TextContent):
                redacted_text, block_findings = await self.redact_text_async(
                    block.text, direction="output", path=f"$.content[{idx}].text"
                )
                findings.extend(block_findings)
                new_content.append(block.model_copy(update={"text": redacted_text}))
            elif isinstance(block, types.EmbeddedResource) and isinstance(
                block.resource, types.TextResourceContents
            ):
                redacted_text, block_findings = await self.redact_text_async(
                    block.resource.text, direction="output", path=f"$.content[{idx}].resource.text"
                )
                findings.extend(block_findings)
                updated_res = block.resource.model_copy(update={"text": redacted_text})
                new_content.append(block.model_copy(update={"resource": updated_res}))
            else:
                new_content.append(block)

        structured = result.structured_content
        if structured is not None:
            structured, struct_findings = await self.redact_value_async(
                structured, direction="output", path="$.structuredContent"
            )
            findings.extend(struct_findings)

        updated = result.model_copy(
            update={"content": new_content, "structured_content": structured}
        )
        return updated, findings

    async def redact_read_resource_result_async(
        self, result: types.ReadResourceResult
    ) -> tuple[types.ReadResourceResult, list[RedactionFinding]]:
        """Asynchronously redact text resource contents inside ReadResourceResult."""
        with self._lock:
            if not self._config.enabled or not self._config.redact_outputs:
                return result, []

        findings: list[RedactionFinding] = []
        new_contents: list[Any] = []
        for idx, item in enumerate(result.contents):
            if isinstance(item, types.TextResourceContents):
                redacted_text, item_findings = await self.redact_text_async(
                    item.text, direction="output", path=f"$.contents[{idx}].text"
                )
                findings.extend(item_findings)
                new_contents.append(item.model_copy(update={"text": redacted_text}))
            else:
                new_contents.append(item)

        return result.model_copy(update={"contents": new_contents}), findings

    async def redact_get_prompt_result_async(
        self, result: types.GetPromptResult
    ) -> tuple[types.GetPromptResult, list[RedactionFinding]]:
        """Asynchronously redact prompt descriptions and text messages inside GetPromptResult."""
        with self._lock:
            if not self._config.enabled or not self._config.redact_outputs:
                return result, []

        findings: list[RedactionFinding] = []
        new_desc = result.description
        if new_desc:
            new_desc, desc_findings = await self.redact_text_async(
                new_desc, direction="output", path="$.description"
            )
            findings.extend(desc_findings)

        new_messages: list[types.PromptMessage] = []
        for idx, msg in enumerate(result.messages):
            if isinstance(msg.content, types.TextContent):
                redacted_text, msg_findings = await self.redact_text_async(
                    msg.content.text, direction="output", path=f"$.messages[{idx}].content.text"
                )
                findings.extend(msg_findings)
                new_content = msg.content.model_copy(update={"text": redacted_text})
                new_messages.append(msg.model_copy(update={"content": new_content}))
            else:
                new_messages.append(msg)

        return result.model_copy(update={"description": new_desc, "messages": new_messages}), findings
