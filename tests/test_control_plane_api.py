"""Integration tests for Control Plane REST API, health probes, Prometheus, and Web UI."""

from __future__ import annotations

import httpx
from conftest import BackgroundUvicornServer, find_free_port, make_test_gateway_config

from mcp_gateway_spine.control_plane.app import create_app


def test_control_plane_api_and_ui_serving(orion_http_url: str, zocks_http_url: str) -> None:
    port = find_free_port()
    cfg = make_test_gateway_config(orion_url=orion_http_url, zocks_url=zocks_http_url, port=port)
    app = create_app(cfg, enable_hot_reload=False)

    with BackgroundUvicornServer(app, port=port) as srv:
        base_url = f"http://{srv.host}:{srv.port}"
        with httpx.Client(base_url=base_url, timeout=15.0) as client:
            # Health & Readiness & Prometheus
            assert client.get("/healthz").json()["status"] == "ok"
            ready = client.get("/readyz")
            assert ready.status_code == 200
            assert ready.json()["connected_upstreams"] == 3

            # Web UI HTML & Static assets
            ui_resp = client.get("/")
            assert ui_resp.status_code == 200
            assert "MCP Gateway Spine" in ui_resp.text
            assert client.get("/static/styles.css").status_code == 200
            assert client.get("/static/app.js").status_code == 200

            # Topology & Catalog across Salesforce, Orion, Zocks
            topo = client.get("/api/topology").json()
            assert len(topo["upstreams"]) == 3
            catalog = client.get("/api/catalog").json()
            tool_names = {t["name"] for t in catalog["tools"]}
            assert "salesforce__get_household_id" in tool_names
            assert "orion__financial_action_plan_prep" in tool_names
            assert "zocks__client_review_prep" in tool_names
            assert len(catalog["resources"]) >= 5
            assert len(catalog["prompts"]) >= 3

            # Playground Invoke (happy path + PII redaction + destructive block)
            ok_invoke = client.post(
                "/api/playground/invoke",
                json={
                    "tool_name": "salesforce__get_household_id",
                    "arguments": {"client_name": "Mercer"},
                    "client_id": "advisor-copilot",
                },
            )
            assert ok_invoke.status_code == 200
            ok_data = ok_invoke.json()
            assert ok_data["is_error"] is False
            assert ok_data["audit_event"]["status"] == "ok"
            assert ok_data["audit_event"]["redaction_count"] >= 6

            blk_invoke = client.post(
                "/api/playground/invoke",
                json={
                    "tool_name": "orion__rebalance_household_accounts",
                    "arguments": {"household_id": "HH-001042"},
                    "client_id": "advisor-copilot",
                },
            )
            assert blk_invoke.status_code == 200
            assert blk_invoke.json()["is_error"] is True
            assert blk_invoke.json()["audit_event"]["status"] == "blocked_guardrail"

            # Policy simulation & Guardrail sandbox
            sim = client.post(
                "/api/policies/simulate",
                json={
                    "client_id": "advisor-copilot",
                    "server": "orion",
                    "tool_name": "rebalance_household_accounts",
                    "arguments": {"household_id": "HH-001042"},
                },
            )
            assert sim.status_code == 200
            assert sim.json()["allowed"] is False

            gr_test = client.post(
                "/api/guardrails/test",
                json={
                    "text": "Alice Mercer in Seattle, WA used key=AKIAIOSFODNN7EXAMPLE ssn=123-45-6789"
                },
            )
            assert gr_test.status_code == 200
            gr_data = gr_test.json()
            assert gr_data["redaction_count"] >= 4
            assert "[REDACTED:AWS_KEY]" in gr_data["redacted"]
            assert "[REDACTED:PERSON]" in gr_data["redacted"]
            assert {f["engine"] for f in gr_data["findings"]} == {"regex", "presidio"}

            # OPA & Presidio Control Plane endpoints
            opa_info = client.get("/api/opa")
            assert opa_info.status_code == 200
            assert opa_info.json()["status"]["compiled"] is True

            opa_eval = client.post(
                "/api/opa/evaluate",
                json={
                    "input": {
                        "method": "tools/call",
                        "client_id": "advisor-copilot",
                        "server": "orion",
                        "tool": {
                            "name": "export_portfolio_report",
                            "namespaced_name": "orion__export_portfolio_report",
                        },
                        "arguments": {"destination": "s3://public/leak.pdf"},
                    }
                },
            )
            assert opa_eval.status_code == 200
            assert opa_eval.json()["allow"] is False

            pr_info = client.get("/api/presidio")
            assert pr_info.status_code == 200
            assert "PERSON" in pr_info.json()["available_entities"]

            # Dynamic upstream disable/enable + register/delete
            dis = client.post("/api/servers/orion/disable")
            assert dis.status_code == 200
            assert dis.json()["enabled"] is False

            en = client.post("/api/servers/orion/enable")
            assert en.status_code == 200
            assert en.json()["enabled"] is True
            assert en.json()["status"] == "connected"

            reg = client.post(
                "/api/servers",
                json={
                    "name": "orion-clone",
                    "namespace": "orionclone",
                    "transport": "streamable_http",
                    "url": orion_http_url,
                    "enabled": True,
                },
            )
            assert reg.status_code == 201
            assert reg.json()["status"] == "connected"
            assert client.delete("/api/servers/orion-clone").status_code == 200

            # Prometheus metrics reflects recorded traffic
            prom = client.get("/metrics")
            assert prom.status_code == 200
            assert "mcp_gateway_requests_total" in prom.text
            assert "mcp_gateway_redactions_total" in prom.text
            assert "mcp_gateway_presidio_redactions_total" in prom.text
            assert "mcp_gateway_opa_denied_total" in prom.text

            # Live SSE audit stream emits connected frame and backfills recent events
            with client.stream("GET", "/api/audit/stream?backfill=5") as sse_resp:
                assert sse_resp.status_code == 200
                lines = []
                for line in sse_resp.iter_lines():
                    lines.append(line)
                    if line.startswith("data: "):
                        break
                joined = "\n".join(lines)
                assert ": connected" in joined
                assert "event: audit" in joined
                assert "data: " in joined
