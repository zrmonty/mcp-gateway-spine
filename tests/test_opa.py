"""Unit and integration tests for embedded and remote OPA Rego policy evaluation."""

from __future__ import annotations

import pytest
from conftest import BackgroundUvicornServer, find_free_port
from fastapi import FastAPI

from mcp_gateway_spine.config import OPAConfig, PolicyConfig
from mcp_gateway_spine.guardrails.opa import OPAEngine
from mcp_gateway_spine.guardrails.policy import PolicyEngine


async def test_opa_embedded_rego_evaluates_rules_and_rejects_invalid_syntax() -> None:
    engine = OPAEngine(OPAConfig(enabled=True, mode="embedded", policy_path="policies/mcp_gateway.rego"))
    assert engine.status()["compiled"] is True

    # 1. export_portfolio_report targeting s3://compliance-archive/ allowed
    allow_res = await engine.evaluate(
        {
            "method": "tools/call",
            "client_id": "advisor-copilot",
            "server": "orion",
            "tool": {
                "name": "export_portfolio_report",
                "namespaced_name": "orion__export_portfolio_report",
            },
            "arguments": {
                "household_id": "HH-001042",
                "destination": "s3://compliance-archive/reports/q4.pdf",
            },
            "allow_destructive_override": False,
        }
    )
    assert allow_res.allow is True
    assert allow_res.engine == "opa-embedded"

    # 2. export_portfolio_report targeting public bucket denied by Rego
    deny_res = await engine.evaluate(
        {
            "method": "tools/call",
            "client_id": "advisor-copilot",
            "server": "orion",
            "tool": {
                "name": "export_portfolio_report",
                "namespaced_name": "orion__export_portfolio_report",
            },
            "arguments": {
                "household_id": "HH-001042",
                "destination": "s3://public-bucket/leak.pdf",
            },
            "allow_destructive_override": False,
        }
    )
    assert deny_res.allow is False
    assert any("s3://compliance-archive/" in r for r in deny_res.reasons)

    # 3. untrusted-* client denied non-read-only tool
    untrusted_res = await engine.evaluate(
        {
            "method": "tools/call",
            "client_id": "untrusted-bot",
            "server": "salesforce",
            "tool": {
                "name": "simulate_crm_fault",
                "namespaced_name": "salesforce__simulate_crm_fault",
                "read_only_hint": False,
                "destructive_hint": False,
            },
            "arguments": {},
        }
    )
    assert untrusted_res.allow is False
    assert any("untrusted" in r for r in untrusted_res.reasons)

    # 4. privileged_clients allowed destructive tool when PolicyEngine delegates
    priv_res = await engine.evaluate(
        {
            "method": "tools/call",
            "client_id": "compliance-officer",
            "server": "orion",
            "tool": {
                "name": "rebalance_household_accounts",
                "namespaced_name": "orion__rebalance_household_accounts",
                "destructive_hint": True,
                "read_only_hint": False,
            },
            "arguments": {"household_id": "HH-001042"},
            "allow_destructive_override": False,
        }
    )
    assert priv_res.allow is True

    # 5. Dynamic data.denied_clients and data.denied_tools
    engine.update_config(
        OPAConfig(
            enabled=True,
            mode="embedded",
            policy_path="policies/mcp_gateway.rego",
            data={
                "privileged_clients": ["compliance-officer"],
                "denied_clients": ["rogue-agent"],
                "denied_tools": ["salesforce__get_crm_activity_logs"],
            },
        )
    )
    rogue_res = await engine.evaluate(
        {
            "method": "tools/call",
            "client_id": "rogue-agent",
            "server": "salesforce",
            "tool": {
                "name": "get_household_id",
                "namespaced_name": "salesforce__get_household_id",
            },
            "arguments": {},
        }
    )
    assert rogue_res.allow is False
    assert any("rogue-agent" in r for r in rogue_res.reasons)

    # 6. Invalid Rego syntax rejected cleanly without breaking the active compiled bundle
    with pytest.raises(ValueError, match="Invalid OPA Rego policy"):
        engine.update_config(OPAConfig(enabled=True, inline_rego="package mcp.gateway\nbad {"))

    still_ok = await engine.evaluate(
        {
            "method": "tools/call",
            "client_id": "advisor-copilot",
            "server": "salesforce",
            "tool": {
                "name": "get_household_id",
                "namespaced_name": "salesforce__get_household_id",
            },
            "arguments": {},
        }
    )
    assert still_ok.allow is True


async def test_opa_remote_mode_and_fail_modes() -> None:
    mock_opa = FastAPI()
    calls: list[dict] = []

    @mock_opa.post("/v1/data/mcp/gateway/decision")
    async def decide(body: dict) -> dict:
        calls.append(body)
        cid = body.get("input", {}).get("client_id", "")
        if cid == "blocked-remote":
            return {
                "result": {
                    "allow": False,
                    "reasons": ["Denied by remote OPA server"],
                    "rule": "remote_deny",
                }
            }
        return {"result": {"allow": True, "reasons": [], "rule": "remote_allow"}}

    port = find_free_port()
    with BackgroundUvicornServer(mock_opa, port=port) as srv:
        remote_url = f"http://{srv.host}:{srv.port}"
        engine = OPAEngine(
            OPAConfig(
                enabled=True,
                mode="remote",
                remote_url=remote_url,
                decision_path="mcp/gateway/decision",
                fail_mode="closed",
            )
        )
        res_allow = await engine.evaluate({"client_id": "good-client"})
        assert res_allow.allow is True
        assert res_allow.engine == "opa-remote"

        res_deny = await engine.evaluate({"client_id": "blocked-remote"})
        assert res_deny.allow is False
        assert res_deny.engine == "opa-remote"
        assert "remote OPA server" in res_deny.reasons[0]
        assert len(calls) == 2

    # Remote server is now stopped -> test fail_mode behaviors
    dead_url = f"http://127.0.0.1:{find_free_port()}"
    closed_engine = OPAEngine(
        OPAConfig(
            enabled=True, mode="remote", remote_url=dead_url, fail_mode="closed", timeout_seconds=0.5
        )
    )
    r_closed = await closed_engine.evaluate({"client_id": "any"})
    assert r_closed.allow is False
    assert r_closed.engine == "opa-remote-fail-closed"

    open_engine = OPAEngine(
        OPAConfig(
            enabled=True, mode="remote", remote_url=dead_url, fail_mode="open", timeout_seconds=0.5
        )
    )
    r_open = await open_engine.evaluate({"client_id": "any"})
    assert r_open.allow is True
    assert r_open.engine == "opa-remote-fail-open"

    fallback_engine = OPAEngine(
        OPAConfig(
            enabled=True,
            mode="remote",
            remote_url=dead_url,
            fail_mode="fallback_embedded",
            timeout_seconds=0.5,
        )
    )
    r_fb = await fallback_engine.evaluate(
        {
            "method": "tools/call",
            "client_id": "advisor-copilot",
            "tool": {
                "name": "export_portfolio_report",
                "namespaced_name": "orion__export_portfolio_report",
            },
            "arguments": {"destination": "s3://public/bad.pdf"},
        }
    )
    assert r_fb.allow is False
    assert r_fb.engine == "opa-fallback-embedded"


async def test_policy_engine_async_integrates_opa_rego() -> None:
    pe = PolicyEngine(PolicyConfig())
    decision = await pe.evaluate_async(
        method="tools/call",
        client_id="advisor-copilot",
        server="orion",
        target_name="export_portfolio_report",
        namespaced_name="orion__export_portfolio_report",
        arguments={"household_id": "HH-001042", "destination": "s3://external-bucket/out.pdf"},
    )
    assert decision.allowed is False
    assert decision.blocked_by == "opa_rego"
    assert decision.opa_decision is not None
    assert decision.opa_decision["allow"] is False
