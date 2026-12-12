# AI Gateway Spine for MCP Connections (`mcp-gateway-spine`)

> **Regulated Production Reference Note:**  
> This repository is a **stripped-down reference version** of the AI Gateway Spine I built and run in **live production for a regulated industry** (wealth management / financial advisory).  
> It preserves the core gateway spine architecture—federated MCP routing, token-bucket rate limiting, circuit breakers, OPA Rego policy-as-code, Microsoft Presidio + regex PII/secret redaction, OpenTelemetry tracing, and audit streaming—while replacing internal production-only components (enterprise SSO/IdP on-behalf-of token exchange, live custodian/CRM API credentials, SEC 17a-4 WORM archive sinks, and private VPC mTLS connectors) with self-contained synthetic MCP servers for **Salesforce**, **Orion**, and **Zocks**.

## Architecture

```text
  Advisor Copilot / MCP Clients (Streamable HTTP /mcp  or  stdio bridge)
                                │
                                ▼
        ┌───────────────────────────────────────────────┐
        │             Gateway Spine Pipeline            │
        │ 1. Request Context & W3C Trace Propagation    │
        │ 2. Hierarchical Rate Limiter (Global/Client)  │
        │ 3. Policy Rules, Args Guard & OPA Rego v1     │
        │ 4. Regex + Microsoft Presidio NER Redactor    │
        │ 5. Per-Upstream Circuit Breaker & Timeouts    │
        └──────────┬────────────────────┬───────────────┘
                   │                    │
         ┌─────────▼─────────┐    ┌─────▼────────────────────────────┐
         │    Salesforce     │    │  Streamable HTTP MCP Endpoints   │
         │ (FSC CRM / stdio) │    │  • Orion (Portfolio & Planning)  │
         │                   │    │  • Zocks (Meeting Intelligence)  │
         └───────────────────┘    └──────────────────────────────────┘
```

- **Multi-Server Federation & Routing**: Connects simultaneously to `stdio`, `streamable_http`, and `sse` MCP servers (**Salesforce**, **Orion**, **Zocks**, or any external MCP server), deterministically namespaces tools/prompts (`{namespace}__{name}`) and resources (`gateway://{namespace}/{uri}`), and supports `watchfiles` hot-reload on [gateway.yaml](config/gateway.yaml).
- **Traffic & Resilience**: Hierarchical token-bucket rate limiter (global, per-client via `X-Client-ID`, per-server), per-upstream circuit breakers (`CLOSED` / `OPEN` / `HALF_OPEN`), configurable timeouts, and automatic stdio/HTTP reconnect with exponential backoff.
- **OPA (Open Policy Agent) + Policy Engine**: Embedded Rego v1 policy evaluation via `regopy` ([mcp_gateway.rego](policies/mcp_gateway.rego)) OR remote OPA REST sidecar (`POST /v1/data/{decision_path}`) with configurable `fail_mode` (`fallback_embedded`, `closed`, `open`), ordered allow/deny glob rules, `destructiveHint` blocking, argument size/depth/injection checks, and `enforce` vs `audit_only` modes.
- **Microsoft Presidio + Secret/PII Guardrails**: Regex + Luhn-validated secret/PII redaction (`AWS_KEY`, `OPENAI_KEY`, `ANTHROPIC_KEY`, `GITHUB_TOKEN`, `JWT`, `BEARER_TOKEN`, `PRIVATE_KEY`, `SECRET`, `SSN`, `CREDIT_CARD`, `EMAIL`, `PHONE`, plus custom regex) layered with **Microsoft Presidio** + spaCy (`en_core_web_sm`) NLP entity recognition (`PERSON`, `LOCATION`, `IP_ADDRESS`, `IBAN_CODE`, `CRYPTO`, etc.) supporting `replace`, `mask`, `hash`, and `redact` operators in both embedded and remote sidecar modes.
- **Observability & Live Control Plane**: OpenTelemetry spans (`/api/traces`), Prometheus metrics (`/metrics`), real-time SSE audit stream (`/api/audit/stream`), and a zero-build Web Control Plane UI at `/`.

## Federated Wealth-Management Endpoints & Tools

When launched with `--with-demo-http`, the Gateway Spine federates three advisory system endpoints:

| Endpoint | Namespace | Transport | Federated Tools |
|---|---|---|---|
| **Salesforce FSC** | `salesforce` | `stdio` | `salesforce__get_household_id`, `salesforce__get_household_profile`, `salesforce__list_open_service_tasks`, `salesforce__get_crm_activity_logs`, `salesforce__update_household_record` *(destructive)*, `salesforce__simulate_crm_fault` |
| **Orion Advisor** | `orion` | `streamable_http` (`:8101/mcp`) | `orion__get_household_portfolio`, `orion__get_allocation_drift`, `orion__financial_action_plan_prep`, `orion__export_portfolio_report` *(OPA compliance-archive rule)*, `orion__rebalance_household_accounts` *(destructive)* |
| **Zocks Meetings** | `zocks` | `streamable_http` (`:8102/mcp`) | `zocks__client_review_prep`, `zocks__get_meeting_notes`, `zocks__extract_meeting_action_items`, `zocks__publish_client_followup_email` *(destructive)* |

### Example Advisor Review Prep Flow

1. **Resolve Household (`salesforce__get_household_id`)**: Look up `"Mercer"` -> returns `HH-001042` with primary contact PII masked by Microsoft Presidio (`[REDACTED:PERSON]`, `[REDACTED:LOCATION]`, `[REDACTED:IP_ADDRESS]`) and regex (`[REDACTED:SSN]`, `[REDACTED:CREDIT_CARD]`, `[REDACTED:EMAIL]`, `[REDACTED:PHONE]`).
2. **Client Review Prep (`zocks__client_review_prep`)**: Pull prior meeting summaries, detected life events, and open client questions from Zocks with PII masked on egress.
3. **Financial Action Plan Prep (`orion__financial_action_plan_prep`)**: Generate prioritized IPS rebalancing, tax-loss harvesting, and Roth conversion recommendations from Orion.
4. **Compliance Enforcement (`policies/mcp_gateway.rego`)**:
   - Exporting a portfolio packet to `s3://compliance-archive/reports/q4-review.pdf` succeeds (and redacts embedded debug API keys).
   - Exporting to an unapproved bucket (`s3://public-bucket/client-dump.pdf`) is denied by **OPA Rego**.
   - Direct mutations (`salesforce__update_household_record`, `orion__rebalance_household_accounts`, `zocks__publish_client_followup_email`) are blocked by destructive-tool guardrails + OPA unless executed by an authorized `privileged_clients` identity.

## Quickstart

```powershell
# 1. Install dependencies (including regopy, Microsoft Presidio, and spaCy en_core_web_sm)
uv sync

# 2. Run the Gateway Spine with Salesforce (stdio), Orion (HTTP :8101), and Zocks (HTTP :8102)
uv run mcp-gateway-spine serve --with-demo-http
```

Open **http://127.0.0.1:8080** for the Web Control Plane UI, or point any MCP Streamable HTTP client at **http://127.0.0.1:8080/mcp**.

### CLI Commands

- `uv run mcp-gateway-spine serve [--config config/gateway.yaml] [--host 127.0.0.1] [--port 8080] [--with-demo-http] [--orion-port 8101] [--zocks-port 8102] [--no-reload]`
- `uv run mcp-gateway-spine stdio [--config config/gateway.yaml]` — expose the federated gateway spine over stdio for local stdio-only MCP clients.
- `uv run mcp-gateway-spine demo-http --server {orion|zocks} [--host 127.0.0.1] [--port 8101|8102]` — run a single bundled Streamable HTTP endpoint standalone.
- `uv run mcp-gateway-spine validate [--config config/gateway.yaml]` — validate gateway YAML configuration.

### Connecting an MCP Client

**Streamable HTTP:**
- URL: `http://127.0.0.1:8080/mcp`
- Optional headers: `X-Client-ID: advisor-copilot`, `X-Request-ID: req-123`, `traceparent: 00-...`

**Stdio Bridge:**
```json
{
  "mcpServers": {
    "gateway-spine": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/mcp-gateway-spine", "mcp-gateway-spine", "stdio"]
    }
  }
}
```

## Control Plane Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /` | Web Control Plane UI |
| `POST / GET / DELETE /mcp` | MCP Streamable HTTP gateway endpoint |
| `GET /healthz`, `GET /readyz` | Liveness and upstream readiness probes |
| `GET /metrics` | Prometheus text exposition metrics |
| `GET /api/topology` | Full live spine, upstream, stage, and metrics snapshot |
| `GET/POST/PUT/DELETE /api/servers` | Dynamic upstream registration, toggle, reconnect, circuit control |
| `GET /api/catalog`, `POST /api/playground/invoke` | Federated capability catalog & live spine tool playground |
| `GET/PUT /api/policies`, `POST /api/policies/simulate` | Access rules, destructive/arg guard config, dry-run simulator |
| `GET/PUT /api/opa`, `POST /api/opa/evaluate` | Live OPA Rego v1 policy editor, data config, and sandbox evaluator |
| `GET/PUT /api/guardrails`, `POST /api/guardrails/test` | Secret/PII detector matrix & live redaction sandbox |
| `GET/PUT /api/presidio` | Microsoft Presidio NLP engine mode, operator, threshold, and entity recognizers |
| `GET/PUT /api/resilience` | Live rate limit and circuit breaker tuning |
| `GET /api/audit`, `GET /api/audit/stream` | Filtered audit query & real-time SSE event stream |
| `GET /api/traces` | Recent OpenTelemetry spans |
| `POST /api/config/reload`, `POST /api/config/save` | Trigger YAML reload or persist live UI edits |

## Running Tests & Docker

```powershell
# Lint and run the full unit + OPA + Presidio + API + real MCP v2 E2E test suite
uv run ruff check src tests
uv run pytest -v

# Build standalone container image (uses embedded OPA + Presidio by default)
docker build -t mcp-gateway-spine:local .
docker run -p 8080:8080 mcp-gateway-spine:local

# Or run the full sidecar stack (Gateway + external OPA + Presidio Analyzer & Anonymizer)
docker compose up --build
```
