"""Unit tests for payload redaction and access/argument policy guardrails."""

from __future__ import annotations

import mcp.types as types

from mcp_gateway_spine.config import (
    ArgumentRuleConfig,
    CustomRedactionPattern,
    GuardrailsConfig,
    PolicyConfig,
    PolicyRuleConfig,
)
from mcp_gateway_spine.guardrails.policy import PolicyEngine
from mcp_gateway_spine.guardrails.redactor import RedactionEngine
from mcp_gateway_spine.models import PolicyAction, PolicyMode


def test_redactor_masks_secrets_and_pii_without_false_positive_card() -> None:
    cfg = GuardrailsConfig(
        custom_patterns=[
            CustomRedactionPattern(
                name="internal-ticket",
                category="INTERNAL_TOKEN",
                pattern=r"\bINT-[0-9]{6}\b",
            )
        ]
    )
    engine = RedactionEngine(cfg)

    sample = {
        "aws": "AKIAIOSFODNN7EXAMPLE",
        "openai": "sk-" + "proj-demo1234567890abcdefghijklmnop",
        "anthropic": "sk-" + "ant-api03-demo1234567890abcdef",
        "github": "ghp_" + "1234567890abcdefghijklmnopqrstuv",
        "jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "bearer": "Bearer my_secret_bearer_token_98765",
        "generic": "password=SuperSecretValue123",
        "ssn": "123-45-6789",
        "valid_card": "4111-1111-1111-1111",
        "non_luhn_id": "4111-1111-1111-1112",
        "email": "alice.mercer@example.com",
        "phone": "(415) 555-0194",
        "custom": "INT-904321",
    }

    redacted, findings = engine.redact_value(sample, direction="output")
    categories = {f.category for f in findings}

    assert redacted["aws"] == "[REDACTED:AWS_KEY]"
    assert redacted["openai"] == "[REDACTED:OPENAI_KEY]"
    assert redacted["anthropic"] == "[REDACTED:ANTHROPIC_KEY]"
    assert redacted["github"] == "[REDACTED:GITHUB_TOKEN]"
    assert redacted["jwt"] == "[REDACTED:JWT]"
    assert redacted["bearer"] == "Bearer [REDACTED:BEARER_TOKEN]"
    assert redacted["generic"] == "password=[REDACTED:SECRET]"
    assert redacted["ssn"] == "[REDACTED:SSN]"
    assert redacted["valid_card"] == "[REDACTED:CREDIT_CARD]"
    # Luhn validation must reject non-card number 4111-1111-1111-1112
    assert redacted["non_luhn_id"] == "4111-1111-1111-1112"
    assert redacted["email"] == "[REDACTED:EMAIL]"
    assert redacted["phone"] == "[REDACTED:PHONE]"
    assert redacted["custom"] == "[REDACTED:INTERNAL_TOKEN]"

    assert {
        "AWS_KEY",
        "OPENAI_KEY",
        "ANTHROPIC_KEY",
        "GITHUB_TOKEN",
        "JWT",
        "BEARER_TOKEN",
        "SECRET",
        "SSN",
        "CREDIT_CARD",
        "EMAIL",
        "PHONE",
        "INTERNAL_TOKEN",
    }.issubset(categories)

    # Specific detectors must not be overwritten by broader generic_secret / bearer_token
    combo_in = (
        "api_key="
        + "sk-"
        + "proj-demo1234567890abcdefghijklmnop "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    combo_out, combo_findings = engine.redact_text(combo_in, direction="output")
    assert "api_key=[REDACTED:OPENAI_KEY]" in combo_out
    assert "Bearer [REDACTED:JWT]" in combo_out
    assert {f.category for f in combo_findings} == {"OPENAI_KEY", "JWT"}


def test_redactor_masks_call_tool_result_text_and_structured_content() -> None:
    engine = RedactionEngine(GuardrailsConfig())
    result = types.CallToolResult(
        content=[types.TextContent(type="text", text="User SSN is 123-45-6789")],
        structured_content={"email": "ops@example.com"},
        is_error=False,
    )
    redacted, findings = engine.redact_call_tool_result(result)
    assert isinstance(redacted.content[0], types.TextContent)
    assert "[REDACTED:SSN]" in redacted.content[0].text
    assert redacted.structured_content == {"email": "[REDACTED:EMAIL]"}
    assert len(findings) == 2


def test_policy_engine_rules_destructive_and_argument_inspection() -> None:
    cfg = PolicyConfig(
        mode=PolicyMode.ENFORCE,
        block_destructive_tools=True,
        max_argument_bytes=512,
        max_nesting_depth=4,
        rules=[
            PolicyRuleConfig(
                name="compliance-allow-rebalance",
                action=PolicyAction.ALLOW,
                client_pattern="compliance-*",
                server_pattern="orion",
                tool_pattern="rebalance_household_accounts",
                method="tools/call",
                allow_destructive=True,
            ),
            PolicyRuleConfig(
                name="deny-untrusted",
                action=PolicyAction.DENY,
                client_pattern="untrusted-*",
                server_pattern="*",
                tool_pattern="*",
                method="tools/call",
            ),
        ],
        argument_rules=[
            ArgumentRuleConfig(
                tool_pattern="salesforce__get_crm_activity_logs",
                required_keys=["household_id"],
                forbidden_keys=["raw_dump"],
                param_regex={"household_id": r"^[A-Z0-9-]+$"},
            )
        ],
    )
    engine = PolicyEngine(cfg)

    # 1. Destructive annotation blocked for ordinary client
    d1 = engine.evaluate(
        method="tools/call",
        client_id="advisor-1",
        server="orion",
        target_name="rebalance_household_accounts",
        namespaced_name="orion__rebalance_household_accounts",
        arguments={"household_id": "HH-001042"},
        tool_annotations=types.ToolAnnotations(destructive_hint=True),
    )
    assert d1.allowed is False
    assert d1.blocked_by == "destructive_guard"

    # 2. Explicit allow_destructive override permits compliance-officer
    d2 = engine.evaluate(
        method="tools/call",
        client_id="compliance-officer",
        server="orion",
        target_name="rebalance_household_accounts",
        namespaced_name="orion__rebalance_household_accounts",
        arguments={"household_id": "HH-001042"},
        tool_annotations=types.ToolAnnotations(destructive_hint=True),
    )
    assert d2.allowed is True
    assert d2.matched_rule == "compliance-allow-rebalance"

    # 3. Path traversal blocked by argument guard even for compliance-officer
    d3 = engine.evaluate(
        method="tools/call",
        client_id="compliance-officer",
        server="salesforce",
        target_name="get_household_profile",
        namespaced_name="salesforce__get_household_profile",
        arguments={"household_id": "../../etc/passwd"},
    )
    assert d3.allowed is False
    assert d3.blocked_by == "argument_guard"

    # 4. Per-tool argument rule checks required/forbidden/regex
    d4 = engine.evaluate(
        method="tools/call",
        client_id="advisor-1",
        server="salesforce",
        target_name="get_crm_activity_logs",
        namespaced_name="salesforce__get_crm_activity_logs",
        arguments={"household_id": "HH-001042", "raw_dump": True},
    )
    assert d4.allowed is False
    assert "Forbidden argument" in d4.reason

    # 5. Audit-only mode allows while marking would_block=True
    engine.update_config(cfg.model_copy(update={"mode": PolicyMode.AUDIT_ONLY}))
    d5 = engine.evaluate(
        method="tools/call",
        client_id="untrusted-bot",
        server="salesforce",
        target_name="get_household_id",
        namespaced_name="salesforce__get_household_id",
        arguments={"client_name": "Mercer"},
    )
    assert d5.allowed is True
    assert d5.would_block is True
    assert d5.blocked_by == "policy_rule"
