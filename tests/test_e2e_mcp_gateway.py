"""End-to-end tests using real MCP v2 Streamable HTTP clients against Salesforce, Orion, and Zocks."""

from __future__ import annotations

import httpx
import mcp.types as types
from conftest import BackgroundUvicornServer, find_free_port, make_test_gateway_config
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from mcp_gateway_spine.control_plane.app import create_app


def _first_text(result: types.CallToolResult) -> str:
    return "\n".join(
        block.text for block in result.content if isinstance(block, types.TextContent)
    )


async def test_e2e_federated_mcp_v2_gateway(orion_http_url: str, zocks_http_url: str) -> None:
    gw_port = find_free_port()
    cfg = make_test_gateway_config(
        orion_url=orion_http_url,
        zocks_url=zocks_http_url,
        port=gw_port,
        client_rpm=600.0,
        client_burst=60,
        failure_threshold=2,
        recovery_timeout_seconds=30.0,
    )
    app = create_app(cfg, enable_hot_reload=False)

    with BackgroundUvicornServer(app, port=gw_port) as gw:
        base_url = f"http://{gw.host}:{gw.port}"
        mcp_url = f"{base_url}/mcp"

        async with create_mcp_http_client(
            headers={"X-Client-ID": "advisor-copilot"}
        ) as http_client:
            async with streamable_http_client(mcp_url, http_client=http_client) as (
                read_stream,
                write_stream,
            ):
                async with ClientSession(read_stream, write_stream) as session:
                    init = await session.initialize()
                    assert init.server_info.name == "mcp-gateway-spine"

                    # 1. Capability federation across Salesforce (stdio), Orion (HTTP), and Zocks (HTTP)
                    tools_res = await session.list_tools()
                    tool_names = {t.name for t in tools_res.tools}
                    assert {
                        "salesforce__get_household_id",
                        "salesforce__get_household_profile",
                        "salesforce__update_household_record",
                        "orion__get_household_portfolio",
                        "orion__financial_action_plan_prep",
                        "orion__export_portfolio_report",
                        "orion__rebalance_household_accounts",
                        "zocks__client_review_prep",
                        "zocks__publish_client_followup_email",
                    }.issubset(tool_names)

                    resources_res = await session.list_resources()
                    resource_uris = {str(r.uri) for r in resources_res.resources}
                    assert "gateway://salesforce/salesforce://runbooks/fsc-compliance-checklist" in resource_uris
                    assert "gateway://orion/orion://compliance/archive-policy" in resource_uris
                    assert "gateway://zocks/zocks://templates/quarterly-review-agenda" in resource_uris

                    prompts_res = await session.list_prompts()
                    prompt_names = {p.name for p in prompts_res.prompts}
                    assert {
                        "salesforce__household_onboarding_audit",
                        "orion__financial_action_plan_prep_prompt",
                        "zocks__client_review_prep_prompt",
                    }.issubset(prompt_names)

                    # 2. End-to-end advisory workflow across all 3 endpoints
                    hh_res = await session.call_tool(
                        "salesforce__get_household_id", {"client_name": "Mercer"}
                    )
                    hh_text = _first_text(hh_res)
                    assert not hh_res.is_error
                    assert "HH-001042" in hh_text
                    # Presidio NER + regex redaction on Salesforce contact data
                    assert "123-45-6789" not in hh_text
                    assert "4111-1111-1111-1111" not in hh_text
                    assert "alice.mercer@example.com" not in hh_text
                    assert "Alice Mercer" not in hh_text
                    assert "Seattle" not in hh_text
                    assert "203.0.113.42" not in hh_text
                    assert "[REDACTED:SSN]" in hh_text
                    assert "[REDACTED:CREDIT_CARD]" in hh_text
                    assert "[REDACTED:EMAIL]" in hh_text
                    assert "[REDACTED:PERSON]" in hh_text
                    assert "[REDACTED:LOCATION]" in hh_text
                    assert "[REDACTED:IP_ADDRESS]" in hh_text

                    fap_res = await session.call_tool(
                        "orion__financial_action_plan_prep",
                        {"household_id": "HH-001042", "review_quarter": "Q4-2026"},
                    )
                    fap_text = _first_text(fap_res)
                    assert not fap_res.is_error
                    assert "IPS Rebalance" in fap_text
                    assert "Roth conversion" in fap_text

                    crp_res = await session.call_tool(
                        "zocks__client_review_prep",
                        {"household_id": "HH-001042", "lookback_meetings": 3},
                    )
                    crp_text = _first_text(crp_res)
                    assert not crp_res.is_error
                    assert "RSU" in crp_text
                    assert "Alice Mercer" not in crp_text
                    assert "[REDACTED:PERSON]" in crp_text

                    # 3. Secret redaction across stdio & Streamable HTTP
                    logs_res = await session.call_tool(
                        "salesforce__get_crm_activity_logs", {"household_id": "HH-001042"}
                    )
                    logs_text = _first_text(logs_res)
                    assert "AKIAIOSFODNN7EXAMPLE" not in logs_text
                    assert "demo_tok_9876543210abcdef" not in logs_text
                    assert "[REDACTED:AWS_KEY]" in logs_text
                    assert "[REDACTED:BEARER_TOKEN]" in logs_text

                    exp_res = await session.call_tool(
                        "orion__export_portfolio_report",
                        {
                            "household_id": "HH-001042",
                            "destination": "s3://compliance-archive/reports/q4-review.pdf",
                        },
                    )
                    exp_text = _first_text(exp_res)
                    assert not exp_res.is_error
                    assert ("sk-" + "proj-orionexport") not in exp_text
                    assert "[REDACTED:OPENAI_KEY]" in exp_text

                    # 3b. OPA Rego argument domain rule denies unsafe export destination
                    opa_deny_res = await session.call_tool(
                        "orion__export_portfolio_report",
                        {
                            "household_id": "HH-001042",
                            "destination": "s3://public-leak/client-dump.pdf",
                        },
                    )
                    assert opa_deny_res.is_error
                    assert "OPA Rego denied export destination" in _first_text(opa_deny_res)

                    # 4. Destructive tool guardrail blocks across all 3 servers
                    for tool_name, args in [
                        (
                            "salesforce__update_household_record",
                            {"household_id": "HH-001042", "field": "tier", "value": "VIP"},
                        ),
                        (
                            "orion__rebalance_household_accounts",
                            {"household_id": "HH-001042", "model_id": "MOD-GROWTH-60-40"},
                        ),
                        (
                            "zocks__publish_client_followup_email",
                            {"household_id": "HH-001042", "meeting_id": "MTG-2026-Q3"},
                        ),
                    ]:
                        blk = await session.call_tool(tool_name, args)
                        assert blk.is_error
                        assert "Blocked by gateway spine" in _first_text(blk)

                    # 5. Argument injection block (path traversal & destructive SQL)
                    traversal_res = await session.call_tool(
                        "salesforce__get_household_profile", {"household_id": "../../etc/passwd"}
                    )
                    assert traversal_res.is_error
                    assert "Blocked by gateway spine" in _first_text(traversal_res)

                    sql_res = await session.call_tool(
                        "salesforce__get_household_id", {"client_name": "x; DROP TABLE users;"}
                    )
                    assert sql_res.is_error
                    assert "Blocked by gateway spine" in _first_text(sql_res)

                    # 6. Resource read & Prompt get routing across Salesforce & Zocks
                    read_res = await session.read_resource(
                        "gateway://salesforce/salesforce://runbooks/fsc-compliance-checklist"
                    )
                    assert "Salesforce FSC Advisory Compliance Checklist" in read_res.contents[0].text

                    prompt_res = await session.get_prompt(
                        "zocks__client_review_prep_prompt",
                        {"household_id": "HH-001042", "meeting_type": "annual"},
                    )
                    assert "Client Review Prep" in prompt_res.messages[0].content.text

                    # 7. Circuit breaker tripping & recovery on Salesforce
                    f1 = await session.call_tool("salesforce__simulate_crm_fault", {"fail": True})
                    f2 = await session.call_tool("salesforce__simulate_crm_fault", {"fail": True})
                    assert f1.is_error and f2.is_error

                    open_res = await session.call_tool(
                        "salesforce__get_household_profile", {"household_id": "HH-001042"}
                    )
                    assert open_res.is_error
                    assert "Circuit breaker OPEN" in _first_text(open_res)

                    async with httpx.AsyncClient() as api_client:
                        reset_resp = await api_client.post(
                            f"{base_url}/api/servers/salesforce/circuit/reset"
                        )
                        assert reset_resp.status_code == 200
                        assert reset_resp.json()["state"] == "closed"

                    recovered_res = await session.call_tool(
                        "salesforce__get_household_profile", {"household_id": "HH-001042"}
                    )
                    assert not recovered_res.is_error

        # 8. Rate limiter enforcement for a bursty client
        async with create_mcp_http_client(
            headers={"X-Client-ID": "burst-limited-client"}
        ) as rl_http:
            async with httpx.AsyncClient() as api_client:
                res_cfg = (await api_client.get(f"{base_url}/api/resilience")).json()
                res_cfg["rate_limits"]["per_client"] = {"requests_per_minute": 60.0, "burst": 2}
                put_resp = await api_client.put(f"{base_url}/api/resilience", json=res_cfg)
                assert put_resp.status_code == 200

            async with streamable_http_client(mcp_url, http_client=rl_http) as (
                r_read,
                r_write,
            ):
                async with ClientSession(r_read, r_write) as rl_session:
                    await rl_session.initialize()
                    r1 = await rl_session.call_tool(
                        "salesforce__get_household_profile", {"household_id": "HH-001042"}
                    )
                    r2 = await rl_session.call_tool(
                        "salesforce__get_household_profile", {"household_id": "HH-001042"}
                    )
                    r3 = await rl_session.call_tool(
                        "salesforce__get_household_profile", {"household_id": "HH-001042"}
                    )
                    assert not r1.is_error and not r2.is_error
                    assert r3.is_error
                    assert "Rate limit exceeded" in _first_text(r3)

        # 9. Audit log and OTel traces populated without leaking raw secrets
        async with httpx.AsyncClient() as api_client:
            audit_events = (await api_client.get(f"{base_url}/api/audit?limit=100")).json()
            assert len(audit_events) >= 12
            serialized_audit = str(audit_events)
            assert "AKIAIOSFODNN7EXAMPLE" not in serialized_audit
            assert "123-45-6789" not in serialized_audit

            traces = (await api_client.get(f"{base_url}/api/traces?limit=100")).json()
            assert any(span["name"] == "mcp.gateway.tools.call" for span in traces)
