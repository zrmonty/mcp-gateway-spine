(() => {
  "use strict";

  const VIEW_TITLES = {
    topology: "Spine Topology",
    catalog: "Upstreams & Federated Catalog",
    policies: "Policies, Resilience & Guardrails",
    audit: "Audit Stream & OpenTelemetry Traces",
  };

  const DETECTOR_LABELS = {
    aws_access_key: "AWS Access Keys",
    openai_api_key: "OpenAI Keys",
    anthropic_api_key: "Anthropic Keys",
    github_token: "GitHub Tokens",
    jwt_token: "JWT Tokens",
    bearer_token: "Bearer Tokens",
    private_key: "Private Keys",
    generic_secret: "Generic Secrets",
    ssn: "US SSNs",
    credit_card: "Credit Cards (Luhn)",
    email: "Email Addresses",
    phone: "Phone Numbers",
  };

  const state = {
    activeView: "topology",
    topology: null,
    catalog: { tools: [], resources: [], prompts: [] },
    catalogKind: "tools",
    selectedTool: null,
    selectedUpstream: null,
    policies: null,
    guardrails: null,
    resilience: null,
    opa: null,
    presidio: null,
    manifest: null,
    ipi: null,
    auditEvents: [],
    traces: [],
    ssePaused: false,
    sseSource: null,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!resp.ok) {
      const msg = (data && data.detail) || (typeof data === "string" ? data : `HTTP ${resp.status}`);
      throw new Error(msg);
    }
    return data;
  }

  function toast(message, kind = "ok") {
    const region = $("toast-region");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    region.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function formatDuration(seconds) {
    const s = Math.floor(seconds || 0);
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ${s % 60}s`;
    const h = Math.floor(m / 60);
    return `${h}h ${m % 60}m`;
  }

  function statusBadgeClass(status) {
    if (status === "connected" || status === "ok" || status === "closed" || status === "allow") return "ok";
    if (status === "degraded" || status === "half_open" || status === "starting" || status === "audit_only") return "warn";
    if (status === "disabled" || status === "disconnected") return "neutral";
    return "err";
  }

  // Navigation & Theme
  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    $("page-title").textContent = VIEW_TITLES[viewName] || "Control Plane";
    document.querySelector(".sidebar").classList.remove("open");

    if (viewName === "catalog") refreshCatalog();
    if (viewName === "policies") refreshPoliciesAndGuardrails();
    if (viewName === "audit") {
      refreshAuditSeed();
      refreshTraces();
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("mcp-spine-theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
    $("btn-theme-toggle").addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("mcp-spine-theme", next);
    });
  }

  // Topology Rendering
  async function refreshTopology() {
    try {
      const topo = await apiJson("/api/topology");
      state.topology = topo;
      renderHeaderAndSidebar(topo);
      renderSpineDiagram(topo);
      renderMetricStrip(topo);
      renderThroughputChart(topo.metrics.throughput_series || []);
      renderTopologyTable(topo);
      renderServersTable(topo.upstreams || []);
      populateServerFilters(topo.upstreams || []);
      if (state.selectedUpstream) {
        const match = topo.upstreams.find((u) => u.name === state.selectedUpstream);
        if (match) renderUpstreamInspector(match);
      }
    } catch (err) {
      $("pill-health").className = "status-pill err";
      $("pill-health").innerHTML = `<span class="dot"></span><span>Disconnected</span>`;
    }
  }

  function renderHeaderAndSidebar(topo) {
    $("brand-version").textContent = `${topo.gateway_name} · v${topo.version}`;
    const fullMcp = `${window.location.origin}${topo.mcp_endpoint}`;
    $("mcp-endpoint-url").textContent = fullMcp;
    $("mcp-endpoint-url").title = fullMcp;
    $("hot-reload-status").textContent = topo.hot_reload_active ? "watching" : "manual";
    $("gateway-uptime").textContent = formatDuration(topo.uptime_seconds);
    $("topology-separator").textContent = `sep: ${topo.namespace_separator}`;
    const mBadge = $("topology-manifest-badge");
    if (mBadge) {
      const shortSha = topo.stages.manifest_sha256 ? topo.stages.manifest_sha256.slice(0, 10) : "—";
      mBadge.textContent = `manifest: ${topo.stages.manifest_lock_mode} · ${shortSha}`;
      mBadge.className = `badge mono ${topo.stages.manifest_drift_total > 0 ? "warn" : "info"}`;
    }
    const cBadge = $("topology-chain-badge");
    if (cBadge) {
      const shortHead = topo.stages.audit_chain_head ? topo.stages.audit_chain_head.slice(0, 10) : "genesis";
      cBadge.textContent = `chain: ${topo.stages.audit_chain_valid ? "ok" : "broken"} · ${shortHead}`;
      cBadge.className = `badge mono ${topo.stages.audit_chain_valid ? "ok" : "err"}`;
    }

    const enabled = topo.upstreams.filter((u) => u.enabled);
    const connected = enabled.filter((u) => u.status === "connected");
    const openCircuits = topo.stages.open_circuits_count || 0;

    const pillHealth = $("pill-health");
    if (openCircuits > 0 || (enabled.length > 0 && connected.length < enabled.length)) {
      pillHealth.className = "status-pill warn";
      pillHealth.innerHTML = `<span class="dot"></span><span>Degraded</span>`;
    } else {
      pillHealth.className = "status-pill ok";
      pillHealth.innerHTML = `<span class="dot"></span><span>Healthy</span>`;
    }

    $("pill-upstreams").textContent = `${connected.length}/${enabled.length} Upstreams`;
    const modePill = $("pill-policy-mode");
    modePill.textContent = `mode: ${topo.stages.policy_mode}`;
    modePill.className = `status-pill mono ${topo.stages.policy_mode === "enforce" ? "info" : "warn"}`;
  }

  function renderSpineDiagram(topo) {
    const wrap = $("spine-diagram-wrap");
    const upstreams = topo.upstreams || [];
    const nodeCount = Math.max(1, upstreams.length);
    const rowHeight = 64;
    const height = Math.max(220, nodeCount * rowHeight + 48);
    const midY = height / 2;

    const stages = [
      {
        id: "rate",
        x: 178,
        w: 132,
        title: "Rate Limiter",
        sub: `${topo.stages.rate_limited_total} limited`,
        active: topo.stages.rate_limiter_enabled,
        targetView: "policies",
      },
      {
        id: "policy",
        x: 334,
        w: 148,
        title: "Policy + OPA + Lock",
        sub: `${topo.stages.opa_enabled ? `OPA:${topo.stages.opa_mode}` : topo.stages.policy_mode} · ${topo.stages.manifest_lock_mode} · ${topo.stages.policy_blocked_total} blk`,
        active: true,
        targetView: "policies",
      },
      {
        id: "redactor",
        x: 506,
        w: 158,
        title: "PII + Presidio + IPI",
        sub: `${topo.stages.redactions_total} masked · ${topo.stages.ipi_detections_total} IPI`,
        active: topo.stages.guardrails_enabled,
        targetView: "policies",
      },
      {
        id: "circuit",
        x: 688,
        w: 136,
        title: "Circuit Breakers",
        sub: `${topo.stages.open_circuits_count} open`,
        active: topo.stages.circuit_breaker_enabled,
        targetView: "catalog",
      },
    ];

    const stageBoxes = stages
      .map((st, idx) => {
        const y = midY - 26;
        const nextX = idx < stages.length - 1 ? stages[idx + 1].x : 846;
        const connLine =
          idx < stages.length - 1
            ? `<line x1="${st.x + st.w}" y1="${midY}" x2="${nextX}" y2="${midY}" class="svg-line svg-line-active" />`
            : "";
        const dotColor = st.active ? "var(--ok)" : "var(--ink-muted)";
        return `
          ${connLine}
          <g class="svg-node" data-nav="${st.targetView}">
            <rect x="${st.x}" y="${y}" width="${st.w}" height="52" rx="8" class="svg-box"></rect>
            <circle cx="${st.x + 14}" cy="${y + 18}" r="4" fill="${dotColor}"></circle>
            <text x="${st.x + 25}" y="${y + 22}" class="svg-label">${escapeHtml(st.title)}</text>
            <text x="${st.x + 14}" y="${y + 39}" class="svg-sub">${escapeHtml(st.sub)}</text>
          </g>
        `;
      })
      .join("");

    const hubX = 846;
    let upstreamNodesSvg = "";
    if (upstreams.length === 0) {
      upstreamNodesSvg = `
        <g class="svg-node" data-nav="catalog">
          <rect x="882" y="${midY - 26}" width="215" height="52" rx="8" class="svg-box"></rect>
          <text x="897" y="${midY - 2}" class="svg-label">No upstreams configured</text>
          <text x="897" y="${midY + 15}" class="svg-sub">Click to register server</text>
        </g>
      `;
    } else {
      const startY = (height - (upstreams.length - 1) * rowHeight) / 2;
      upstreamNodesSvg = upstreams
        .map((up, i) => {
          const cy = startY + i * rowHeight;
          const boxY = cy - 24;
          const dotColor =
            up.status === "connected"
              ? up.circuit.state === "open"
                ? "var(--err)"
                : "var(--ok)"
              : up.status === "disabled"
              ? "var(--ink-muted)"
              : "var(--warn)";
          const selectedClass = state.selectedUpstream === up.name ? "svg-box-selected" : "";
          const lineClass = up.status === "connected" && up.circuit.state !== "open" ? "svg-line svg-line-active" : "svg-line";
          const path = `M ${stages[3].x + stages[3].w} ${midY} L ${hubX} ${midY} C ${hubX + 20} ${midY}, ${hubX + 16} ${cy}, 882 ${cy}`;
          const pingText = up.last_ping_ms != null ? `${up.last_ping_ms}ms` : up.status;
          return `
            <path d="${path}" class="${lineClass}" />
            <g class="svg-node" data-upstream="${escapeHtml(up.name)}">
              <rect x="882" y="${boxY}" width="215" height="48" rx="8" class="svg-box ${selectedClass}"></rect>
              <circle cx="897" cy="${boxY + 17}" r="4.5" fill="${dotColor}"></circle>
              <text x="908" y="${boxY + 21}" class="svg-label">${escapeHtml(up.name)}</text>
              <text x="897" y="${boxY + 37}" class="svg-sub">${escapeHtml(up.transport)} · ${up.tool_count}t · ${escapeHtml(pingText)}</text>
            </g>
          `;
        })
        .join("");
    }

    wrap.innerHTML = `
      <svg class="spine-svg" viewBox="0 0 1112 ${height}" role="img" aria-label="MCP Gateway Spine Architecture">
        <line x1="154" y1="${midY}" x2="178" y2="${midY}" class="svg-line svg-line-active" />
        <g class="svg-node" data-nav="catalog">
          <rect x="14" y="${midY - 28}" width="140" height="56" rx="8" class="svg-box"></rect>
          <circle cx="28" cy="${midY - 8}" r="4" fill="var(--accent)"></circle>
          <text x="39" y="${midY - 4}" class="svg-label">MCP Clients</text>
          <text x="28" y="${midY + 14}" class="svg-sub">HTTP ${escapeHtml(topo.mcp_endpoint)} / stdio</text>
        </g>
        ${stageBoxes}
        ${upstreamNodesSvg}
      </svg>
    `;

    wrap.querySelectorAll("[data-nav]").forEach((el) => {
      el.addEventListener("click", () => switchView(el.dataset.nav));
    });
    wrap.querySelectorAll("[data-upstream]").forEach((el) => {
      el.addEventListener("click", () => {
        const name = el.dataset.upstream;
        state.selectedUpstream = state.selectedUpstream === name ? null : name;
        const found = topo.upstreams.find((u) => u.name === state.selectedUpstream);
        if (found) {
          renderUpstreamInspector(found);
        } else {
          $("upstream-inspector-strip").classList.add("hidden");
        }
        renderSpineDiagram(topo);
      });
    });
  }

  function renderUpstreamInspector(up) {
    const strip = $("upstream-inspector-strip");
    strip.classList.remove("hidden");
    strip.innerHTML = `
      <div class="inspector-strip-top">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <strong class="mono">${escapeHtml(up.name)}</strong>
          <span class="badge ${statusBadgeClass(up.status)}">${escapeHtml(up.status)}</span>
          <span class="badge ${statusBadgeClass(up.circuit.state)}">circuit: ${escapeHtml(up.circuit.state)}</span>
          <span class="badge mono">${escapeHtml(up.transport)}</span>
        </div>
        <div class="actions-cell">
          <button class="btn btn-secondary btn-sm" data-act="reconnect">Reconnect</button>
          <button class="btn btn-secondary btn-sm" data-act="reset-cb">Reset Circuit</button>
          <button class="btn btn-danger btn-sm" data-act="trip-cb">Trip Circuit</button>
        </div>
      </div>
      <div class="inspector-meta-grid">
        <div><span class="muted">Target:</span> <span class="mono">${escapeHtml(up.target)}</span></div>
        <div><span class="muted">Namespace:</span> <span class="mono">${escapeHtml(up.namespace)}</span></div>
        <div><span class="muted">Capabilities:</span> <span class="mono">${up.tool_count} tools / ${up.resource_count} res / ${up.prompt_count} prompts</span></div>
        <div><span class="muted">Restarts / Failures:</span> <span class="mono">${up.restart_count} / ${up.circuit.failure_count}</span></div>
      </div>
      ${up.last_error ? `<div class="mono" style="color:var(--err);font-size:0.76rem;">Last error: ${escapeHtml(up.last_error)}</div>` : ""}
    `;
    strip.querySelector('[data-act="reconnect"]').addEventListener("click", () => serverAction(up.name, "reconnect"));
    strip.querySelector('[data-act="reset-cb"]').addEventListener("click", () => serverAction(up.name, "circuit/reset"));
    strip.querySelector('[data-act="trip-cb"]').addEventListener("click", () => serverAction(up.name, "circuit/trip"));
  }

  function renderMetricStrip(topo) {
    const m = topo.metrics;
    $("kpi-total").textContent = String(m.total_requests);
    const rate = m.total_requests > 0 ? ((m.ok_requests / m.total_requests) * 100).toFixed(1) + "%" : "—";
    $("kpi-success-rate").textContent = rate;
    $("kpi-blocked").textContent = String(m.blocked_requests + m.rate_limited_requests);
    $("kpi-redactions").textContent = String(m.redactions_applied);
    $("kpi-latency").textContent = `${m.p50_latency_ms.toFixed(1)} / ${m.p95_latency_ms.toFixed(1)} ms`;
  }

  function renderThroughputChart(series) {
    const wrap = $("throughput-chart-wrap");
    if (!series.length) {
      wrap.innerHTML = `<div class="empty-state">No throughput samples yet. Invoke a tool to observe traffic.</div>`;
      return;
    }
    const w = 520;
    const h = 135;
    const maxVal = Math.max(4, ...series.map((b) => b.total));
    const barW = w / series.length;

    const bars = series
      .map((b, i) => {
        if (b.total === 0) {
          return `<rect x="${(i * barW + 1).toFixed(1)}" y="${h - 2}" width="${Math.max(2, barW - 2).toFixed(1)}" height="2" fill="var(--border)" />`;
        }
        const okH = (b.ok / maxVal) * (h - 14);
        const blkH = (b.blocked / maxVal) * (h - 14);
        const errH = (b.errors / maxVal) * (h - 14);
        let yCursor = h;
        const parts = [];
        if (okH > 0) {
          yCursor -= okH;
          parts.push(`<rect x="${(i * barW + 1).toFixed(1)}" y="${yCursor.toFixed(1)}" width="${Math.max(2, barW - 2).toFixed(1)}" height="${okH.toFixed(1)}" fill="var(--ok)" rx="1" />`);
        }
        if (blkH > 0) {
          yCursor -= blkH;
          parts.push(`<rect x="${(i * barW + 1).toFixed(1)}" y="${yCursor.toFixed(1)}" width="${Math.max(2, barW - 2).toFixed(1)}" height="${blkH.toFixed(1)}" fill="var(--warn)" rx="1" />`);
        }
        if (errH > 0) {
          yCursor -= errH;
          parts.push(`<rect x="${(i * barW + 1).toFixed(1)}" y="${yCursor.toFixed(1)}" width="${Math.max(2, barW - 2).toFixed(1)}" height="${errH.toFixed(1)}" fill="var(--err)" rx="1" />`);
        }
        return parts.join("");
      })
      .join("");

    wrap.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:145px;" role="img" aria-label="60 second request throughput">
        <line x1="0" y1="${h}" x2="${w}" y2="${h}" stroke="var(--border)" stroke-width="1" />
        ${bars}
        <text x="4" y="12" class="svg-sub">peak: ${maxVal} req/s</text>
      </svg>
    `;
  }

  function renderTopologyTable(topo) {
    const tbody = $("topology-upstream-tbody");
    const statsByServer = new Map((topo.metrics.per_server || []).map((s) => [s.server, s]));
    if (!topo.upstreams.length) {
      tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state">No upstream MCP servers configured. Register one in Upstreams &amp; Catalog.</div></td></tr>`;
      return;
    }
    tbody.innerHTML = topo.upstreams
      .map((up) => {
        const s = statsByServer.get(up.name) || { requests: 0, p95_ms: 0 };
        const ping = up.last_ping_ms != null ? `${up.last_ping_ms.toFixed(1)} ms` : "—";
        return `
          <tr>
            <td class="mono"><strong>${escapeHtml(up.name)}</strong></td>
            <td class="mono">${escapeHtml(up.transport)}</td>
            <td><span class="badge ${statusBadgeClass(up.status)}">${escapeHtml(up.status)}</span></td>
            <td><span class="badge ${statusBadgeClass(up.circuit.state)}">${escapeHtml(up.circuit.state)}</span></td>
            <td class="num">${s.requests}</td>
            <td class="num">${s.p95_ms.toFixed(1)} ms</td>
            <td class="num">${ping}</td>
          </tr>
        `;
      })
      .join("");
  }

  // Upstreams & Catalog
  async function serverAction(name, action) {
    try {
      await apiJson(`/api/servers/${encodeURIComponent(name)}/${action}`, { method: "POST" });
      toast(`Action '${action}' applied to ${name}`);
      await refreshTopology();
      if (state.activeView === "catalog") await refreshCatalog();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function deleteServer(name) {
    try {
      await apiJson(`/api/servers/${encodeURIComponent(name)}`, { method: "DELETE" });
      toast(`Removed upstream '${name}'`);
      await refreshTopology();
      await refreshCatalog();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function renderServersTable(upstreams) {
    const tbody = $("servers-tbody");
    if (!upstreams.length) {
      tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state">No upstream MCP servers registered. Click "Register Upstream" above to connect a stdio or HTTP server.</div></td></tr>`;
      return;
    }
    tbody.innerHTML = upstreams
      .map((up) => `
        <tr>
          <td>
            <div class="mono"><strong>${escapeHtml(up.name)}</strong></div>
            <div class="mono muted" style="font-size:0.74rem;">ns: ${escapeHtml(up.namespace)}</div>
          </td>
          <td class="mono">${escapeHtml(up.transport)}</td>
          <td class="mono" style="max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(up.target)}">${escapeHtml(up.target)}</td>
          <td class="mono">${up.tool_count}t · ${up.resource_count}r · ${up.prompt_count}p</td>
          <td><span class="badge ${statusBadgeClass(up.status)}">${escapeHtml(up.status)}</span></td>
          <td><span class="badge ${statusBadgeClass(up.circuit.state)}">${escapeHtml(up.circuit.state)} (${up.circuit.failure_count}/${up.circuit.failure_threshold})</span></td>
          <td>
            <div class="actions-cell">
              <button class="btn btn-secondary btn-sm" data-srv="${escapeHtml(up.name)}" data-act="reconnect">Reconnect</button>
              <button class="btn btn-secondary btn-sm" data-srv="${escapeHtml(up.name)}" data-act="${up.enabled ? "disable" : "enable"}">${up.enabled ? "Disable" : "Enable"}</button>
              <button class="btn btn-secondary btn-sm" data-srv="${escapeHtml(up.name)}" data-act="${up.circuit.state === "open" ? "circuit/reset" : "circuit/trip"}">${up.circuit.state === "open" ? "Reset CB" : "Trip CB"}</button>
              <button class="btn btn-danger btn-sm" data-srv="${escapeHtml(up.name)}" data-act="delete">Remove</button>
            </div>
          </td>
        </tr>
      `)
      .join("");

    tbody.querySelectorAll("button[data-srv]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const srv = btn.dataset.srv;
        const act = btn.dataset.act;
        if (act === "delete") deleteServer(srv);
        else serverAction(srv, act);
      });
    });
  }

  function populateServerFilters(upstreams) {
    const names = [...upstreams.map((u) => u.name)];
    if (!names.includes("composite")) names.push("composite");
    ["catalog-server-filter", "audit-server-filter"].forEach((id) => {
      const sel = $(id);
      const prev = sel.value;
      sel.innerHTML = `<option value="">All servers</option>` + names.map((n) => `<option value="${escapeHtml(n)}">${escapeHtml(n)}</option>`).join("");
      if (names.includes(prev)) sel.value = prev;
    });
  }

  async function refreshCatalog() {
    try {
      state.catalog = await apiJson("/api/catalog");
      renderCatalogList();
    } catch (err) {
      toast(`Failed loading catalog: ${err.message}`, "err");
    }
  }

  function defaultArgsFromSchema(schema) {
    const props = (schema && schema.properties) || {};
    const out = {};
    for (const [key, prop] of Object.entries(props)) {
      if (prop && prop.default !== undefined) {
        out[key] = prop.default;
      } else if (prop && prop.type === "string") {
        out[key] = "";
      } else if (prop && prop.type === "integer") {
        out[key] = 1;
      } else if (prop && prop.type === "boolean") {
        out[key] = false;
      }
    }
    return out;
  }

  function renderCatalogList() {
    const listEl = $("catalog-list");
    const search = ($("catalog-search").value || "").toLowerCase().trim();
    const srvFilter = $("catalog-server-filter").value;
    const items = state.catalog[state.catalogKind] || [];

    const filtered = items.filter((item) => {
      if (srvFilter && item.server !== srvFilter) return false;
      if (!search) return true;
      const hay = `${item.name || item.uri} ${item.server} ${item.description || ""}`.toLowerCase();
      return hay.includes(search);
    });

    if (!filtered.length) {
      listEl.innerHTML = `<div class="empty-state">No ${state.catalogKind} match the current filter. Enable or connect an upstream server above.</div>`;
      return;
    }

    if (state.catalogKind === "tools") {
      listEl.innerHTML = filtered
        .map((t) => {
          const mStatus = t.manifest_status || "unpinned";
          const mClass = mStatus === "verified" ? "ok" : mStatus === "unpinned" ? "neutral" : "err";
          const mBadge = t.manifest_digest
            ? `<span class="badge ${mClass} mono" title="SHA-256: ${escapeHtml(t.manifest_digest)}">${escapeHtml(mStatus)} · ${escapeHtml(t.manifest_digest.slice(0, 8))}</span>`
            : "";
          const badges = [
            `<span class="badge ${t.is_composite ? "info" : "neutral"} mono">${escapeHtml(t.server)}</span>`,
            t.is_composite ? `<span class="badge purple">composite</span>` : "",
            t.destructive ? `<span class="badge err">destructive</span>` : "",
            t.read_only ? `<span class="badge ok">read-only</span>` : "",
            mBadge,
          ].filter(Boolean).join("");
          const selected = state.selectedTool === t.name ? "selected" : "";
          return `
            <button type="button" class="catalog-item ${selected}" data-tool="${escapeHtml(t.name)}">
              <div class="catalog-item-top">
                <span class="catalog-item-name">${escapeHtml(t.name)}</span>
                <div style="display:flex;gap:4px;">${badges}</div>
              </div>
              <div class="catalog-item-desc">${escapeHtml(t.description || "No description")}</div>
            </button>
          `;
        })
        .join("");

      listEl.querySelectorAll("[data-tool]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const tool = filtered.find((x) => x.name === btn.dataset.tool);
          if (!tool) return;
          state.selectedTool = tool.name;
          $("pg-tool-name").value = tool.name;
          $("pg-arguments").value = JSON.stringify(defaultArgsFromSchema(tool.input_schema), null, 2);
          $("pg-schema-hint").textContent = JSON.stringify(tool.input_schema || {}, null, 2);
          renderCatalogList();
        });
      });
    } else if (state.catalogKind === "resources") {
      listEl.innerHTML = filtered
        .map((r) => `
          <div class="catalog-item">
            <div class="catalog-item-top">
              <span class="catalog-item-name">${escapeHtml(r.uri)}</span>
              <span class="badge neutral mono">${escapeHtml(r.server)}</span>
            </div>
            <div class="catalog-item-desc">${escapeHtml(r.description || r.name)}</div>
          </div>
        `)
        .join("");
    } else {
      listEl.innerHTML = filtered
        .map((p) => `
          <div class="catalog-item">
            <div class="catalog-item-top">
              <span class="catalog-item-name">${escapeHtml(p.name)}</span>
              <span class="badge neutral mono">${escapeHtml(p.server)}</span>
            </div>
            <div class="catalog-item-desc">${escapeHtml(p.description || "")}</div>
          </div>
        `)
        .join("");
    }
  }

  function initCatalogAndPlayground() {
    $("btn-toggle-register").addEventListener("click", () => {
      $("register-upstream-form").classList.toggle("hidden");
    });
    $("btn-cancel-register").addEventListener("click", () => {
      $("register-upstream-form").classList.add("hidden");
    });

    $("reg-transport").addEventListener("change", (e) => {
      const isStdio = e.target.value === "stdio";
      document.querySelectorAll(".field-stdio").forEach((el) => el.classList.toggle("hidden", !isStdio));
      document.querySelectorAll(".field-remote").forEach((el) => el.classList.toggle("hidden", isStdio));
    });

    $("register-upstream-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const transport = fd.get("transport");
      const payload = {
        name: fd.get("name").trim(),
        namespace: (fd.get("namespace") || "").trim() || null,
        transport,
        enabled: true,
        description: (fd.get("description") || "").trim(),
        timeout_seconds: parseFloat(fd.get("timeout_seconds") || "15"),
      };
      if (transport === "stdio") {
        payload.command = (fd.get("command") || "").trim();
        const rawArgs = (fd.get("args") || "").trim();
        payload.args = rawArgs ? rawArgs.split(/\s+/) : [];
      } else {
        payload.url = (fd.get("url") || "").trim();
        const rawHeaders = (fd.get("headers") || "").trim();
        if (rawHeaders) {
          try {
            payload.headers = JSON.parse(rawHeaders);
          } catch {
            toast("Headers must be valid JSON", "err");
            return;
          }
        }
      }
      try {
        await apiJson("/api/servers", { method: "POST", body: JSON.stringify(payload) });
        toast(`Upstream '${payload.name}' registered`);
        e.target.reset();
        e.target.classList.add("hidden");
        await refreshTopology();
        await refreshCatalog();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("catalog-kind-tabs").querySelectorAll(".tab-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.catalogKind = btn.dataset.kind;
        $("catalog-kind-tabs").querySelectorAll(".tab-pill").forEach((b) => b.classList.toggle("active", b === btn));
        renderCatalogList();
      });
    });

    $("catalog-search").addEventListener("input", renderCatalogList);
    $("catalog-server-filter").addEventListener("change", renderCatalogList);
    $("btn-catalog-pin-manifest").addEventListener("click", async () => {
      try {
        const snap = await apiJson("/api/manifest/pin", {
          method: "POST",
          body: JSON.stringify({ enforce: false, write_lockfile: false }),
        });
        state.manifest = snap;
        toast(`Pinned ${snap.verified_count}/${snap.total_tools} active tool digests`);
        await refreshCatalog();
        await refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("playground-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const toolName = $("pg-tool-name").value.trim();
      const clientId = $("pg-client-id").value.trim() || "control-plane-ui";
      let args = {};
      try {
        const raw = $("pg-arguments").value.trim();
        args = raw ? JSON.parse(raw) : {};
      } catch {
        toast("Arguments must be valid JSON", "err");
        return;
      }

      const btn = $("pg-submit-btn");
      btn.disabled = true;
      btn.textContent = "Invoking...";
      try {
        const res = await apiJson("/api/playground/invoke", {
          method: "POST",
          body: JSON.stringify({ tool_name: toolName, arguments: args, client_id: clientId }),
        });
        const ev = res.audit_event;
        const outEl = $("playground-result");
        outEl.classList.remove("hidden");
        const textBlocks = (res.content || []).map((c) => c.text || JSON.stringify(c)).join("\n");
        const groupedFindings = new Map();
        for (const f of ev.redaction_findings || []) {
          const key = `${f.category}::${f.engine || "regex"}`;
          const entry = groupedFindings.get(key) || {
            category: f.category,
            engine: f.engine || "regex",
            count: 0,
            paths: [],
          };
          entry.count += f.count || 1;
          if (f.path && !entry.paths.includes(f.path)) entry.paths.push(f.path);
          groupedFindings.set(key, entry);
        }
        const findingChips = Array.from(groupedFindings.values())
          .map((info) => `<span class="badge purple mono" title="${escapeHtml(info.paths.join(", "))}">${escapeHtml(info.category)} ×${info.count} (${escapeHtml(info.engine)})</span>`)
          .join("");

        outEl.innerHTML = `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <span class="badge ${statusBadgeClass(ev.status)}">${escapeHtml(ev.status)}</span>
              <span class="badge neutral mono tabular">${ev.latency_ms.toFixed(2)} ms</span>
              ${findingChips}
            </div>
            <button type="button" class="btn btn-secondary btn-sm" id="pg-inspect-audit">Inspect Event</button>
          </div>
          <pre class="code-block">${escapeHtml(textBlocks || JSON.stringify(res.structured_content, null, 2))}</pre>
        `;
        $("pg-inspect-audit").addEventListener("click", () => openAuditDrawer(ev));
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Invoke via Spine";
      }
    });
  }

  // Policies, Resilience & Guardrails
  async function refreshPoliciesAndGuardrails() {
    try {
      const [pol, gr, res, opa, pr, manifest, ipi] = await Promise.all([
        apiJson("/api/policies"),
        apiJson("/api/guardrails"),
        apiJson("/api/resilience"),
        apiJson("/api/opa"),
        apiJson("/api/presidio"),
        apiJson("/api/manifest"),
        apiJson("/api/guardrails/ipi"),
      ]);
      state.policies = pol;
      state.guardrails = gr;
      state.resilience = res;
      state.opa = opa;
      state.presidio = pr;
      state.manifest = manifest;
      state.ipi = ipi;

      $("pol-mode").value = pol.mode;
      $("pol-block-destructive").checked = Boolean(pol.block_destructive_tools);
      $("rl-enabled").checked = Boolean(res.rate_limits.enabled);
      $("rl-global-rpm").value = res.rate_limits.global_limit.requests_per_minute;
      $("rl-global-burst").value = res.rate_limits.global_limit.burst;
      $("rl-client-rpm").value = res.rate_limits.per_client.requests_per_minute;
      $("rl-client-burst").value = res.rate_limits.per_client.burst;
      $("rl-server-rpm").value = res.rate_limits.per_server.requests_per_minute;
      $("rl-server-burst").value = res.rate_limits.per_server.burst;
      $("cb-threshold").value = res.circuit_breaker.failure_threshold;
      $("cb-recovery").value = res.circuit_breaker.recovery_timeout_seconds;
      $("rl-distinct-enabled").checked = Boolean(res.distinct_resource_budget?.enabled ?? true);
      $("rl-distinct-limit").value = res.distinct_resource_budget?.max_distinct_per_window ?? 50;
      $("bh-max-concurrent").value = res.bulkhead?.max_concurrent_per_server ?? 16;

      renderPolicyRules(pol.rules || []);
      renderGuardrailsMatrix(gr);
      renderOpaPanel(opa);
      renderPresidioPanel(pr);
      renderManifestPanel(pol.manifest_lock || {}, manifest);
      renderIpiPanel(ipi);
    } catch (err) {
      toast(`Failed loading policy config: ${err.message}`, "err");
    }
  }

  function renderManifestPanel(cfg, snap) {
    const badge = $("manifest-status-badge");
    const hasDrift = (snap.drifted_count || 0) + (snap.poisoned_count || 0) > 0;
    badge.textContent = `${snap.mode} · ${snap.verified_count}/${snap.total_tools} verified`;
    badge.className = `badge mono ${hasDrift ? "err" : snap.verified_count === snap.total_tools && snap.total_tools > 0 ? "ok" : "neutral"}`;
    $("ml-enabled").checked = Boolean(cfg.enabled ?? snap.enabled);
    $("ml-poison-check").checked = Boolean(cfg.check_description_poisoning ?? true);
    $("ml-mode").value = cfg.mode || snap.mode || "warn";
    $("ml-sha256").textContent = snap.manifest_sha256 ? `${snap.manifest_sha256.slice(0, 18)}...` : "—";
    $("ml-counts").textContent = `verified=${snap.verified_count} · unpinned=${snap.unpinned_count} · drifted=${snap.drifted_count} · poisoned=${snap.poisoned_count}`;
  }

  function renderIpiPanel(ipi) {
    const badge = $("ipi-status-badge");
    badge.textContent = `${ipi.enabled ? ipi.action_on_detection : "disabled"} · ${(ipi.untrusted_servers || []).join(",")}`;
    badge.className = `badge mono ${ipi.enabled ? "info" : "neutral"}`;
    $("ipi-enabled").checked = Boolean(ipi.enabled);
    $("ipi-frame").checked = Boolean(ipi.frame_untrusted_outputs);
    $("ipi-action").value = ipi.action_on_detection || "sanitize_and_frame";
    $("ipi-untrusted-servers").value = (ipi.untrusted_servers || []).join(", ");
  }

  function renderOpaPanel(opa) {
    const cfg = opa.config;
    const st = opa.status;
    const badge = $("opa-status-badge");
    badge.textContent = `${st.mode} · ${st.compiled ? "compiled" : "error"} (${st.denies_total}/${st.evaluations_total} denies)`;
    badge.className = `badge mono ${st.compiled ? (st.enabled ? "ok" : "neutral") : "err"}`;

    $("opa-enabled").checked = Boolean(cfg.enabled);
    $("opa-mode").value = cfg.mode;
    $("opa-fail-mode").value = cfg.fail_mode;
    $("opa-remote-url").value = cfg.remote_url || "";
    $("opa-decision-path").value = cfg.decision_path || "";
    $("opa-rego-source").value = opa.rego_source || "";
    $("opa-data-json").value = JSON.stringify(cfg.data || {}, null, 2);
    $("opa-remote-fields").classList.toggle("hidden", cfg.mode !== "remote");
  }

  function renderPresidioPanel(pr) {
    const cfg = pr.config;
    const st = pr.status;
    const badge = $("presidio-status-badge");
    badge.textContent = `${st.mode} · ${cfg.spacy_model} · ${st.redactions_total} masked`;
    badge.className = `badge mono ${st.enabled ? "purple" : "neutral"}`;

    $("pr-enabled").checked = Boolean(cfg.enabled);
    $("pr-mode").value = cfg.mode;
    $("pr-operator").value = cfg.operator;
    $("pr-threshold").value = cfg.score_threshold;
    $("pr-allow-list").value = (cfg.allow_list || []).join(", ");
    $("pr-analyzer-url").value = cfg.remote_analyzer_url || "";
    $("pr-anonymizer-url").value = cfg.remote_anonymizer_url || "";
    $("pr-remote-fields").classList.toggle("hidden", cfg.mode !== "remote");

    const active = new Set(cfg.entities || []);
    const available = pr.available_entities || [];
    $("pr-entities-grid").innerHTML = available
      .map((ent) => `
        <label class="detector-chip">
          <input type="checkbox" data-pr-entity="${escapeHtml(ent)}" ${active.has(ent) ? "checked" : ""} />
          <span class="mono" style="font-size:0.74rem;">${escapeHtml(ent)}</span>
        </label>
      `)
      .join("");
  }

  function renderPolicyRules(rules) {
    const tbody = $("policy-rules-tbody");
    if (!rules.length) {
      tbody.innerHTML = `<tr><td colspan="9"><div class="empty-state">No explicit policy rules configured. Destructive and argument guards still apply.</div></td></tr>`;
      return;
    }
    tbody.innerHTML = rules
      .map((r, idx) => `
        <tr>
          <td>
            <div class="mono"><strong>${escapeHtml(r.name)}</strong></div>
            <div class="muted" style="font-size:0.74rem;">${escapeHtml(r.description || "")}</div>
          </td>
          <td><span class="badge ${r.action === "allow" ? "ok" : "err"}">${escapeHtml(r.action)}</span></td>
          <td class="mono">${escapeHtml(r.client_pattern)}</td>
          <td class="mono">${escapeHtml(r.server_pattern)}</td>
          <td class="mono">${escapeHtml(r.tool_pattern)}</td>
          <td class="mono">${escapeHtml(r.method)}</td>
          <td class="mono">${r.allow_destructive ? "yes" : "no"}</td>
          <td><input type="checkbox" data-rule-toggle="${idx}" ${r.enabled ? "checked" : ""} /></td>
          <td><button class="btn btn-danger btn-sm" data-rule-del="${idx}">Delete</button></td>
        </tr>
      `)
      .join("");

    tbody.querySelectorAll("[data-rule-toggle]").forEach((cb) => {
      cb.addEventListener("change", async () => {
        const idx = parseInt(cb.dataset.ruleToggle, 10);
        state.policies.rules[idx].enabled = cb.checked;
        await savePolicies();
      });
    });
    tbody.querySelectorAll("[data-rule-del]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const idx = parseInt(btn.dataset.ruleDel, 10);
        state.policies.rules.splice(idx, 1);
        await savePolicies();
      });
    });
  }

  async function savePolicies() {
    try {
      state.policies = await apiJson("/api/policies", {
        method: "PUT",
        body: JSON.stringify(state.policies),
      });
      renderPolicyRules(state.policies.rules || []);
      toast("Policies updated");
      refreshTopology();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function renderGuardrailsMatrix(gr) {
    $("gr-enabled").checked = Boolean(gr.enabled);
    $("gr-inputs").checked = Boolean(gr.redact_inputs);
    $("gr-outputs").checked = Boolean(gr.redact_outputs);

    const grid = $("detector-grid");
    grid.innerHTML = Object.entries(DETECTOR_LABELS)
      .map(([key, label]) => `
        <label class="detector-chip">
          <input type="checkbox" data-detector="${key}" ${gr.detectors[key] ? "checked" : ""} />
          <span>${escapeHtml(label)}</span>
        </label>
      `)
      .join("");
  }

  function initPoliciesAndGuardrails() {
    $("resilience-policy-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.policies || !state.resilience) return;
      state.policies.mode = $("pol-mode").value;
      state.policies.block_destructive_tools = $("pol-block-destructive").checked;

      state.resilience.rate_limits.enabled = $("rl-enabled").checked;
      state.resilience.rate_limits.global_limit.requests_per_minute = parseFloat($("rl-global-rpm").value);
      state.resilience.rate_limits.global_limit.burst = parseInt($("rl-global-burst").value, 10);
      state.resilience.rate_limits.per_client.requests_per_minute = parseFloat($("rl-client-rpm").value);
      state.resilience.rate_limits.per_client.burst = parseInt($("rl-client-burst").value, 10);
      state.resilience.rate_limits.per_server.requests_per_minute = parseFloat($("rl-server-rpm").value);
      state.resilience.rate_limits.per_server.burst = parseInt($("rl-server-burst").value, 10);
      state.resilience.circuit_breaker.failure_threshold = parseInt($("cb-threshold").value, 10);
      state.resilience.circuit_breaker.recovery_timeout_seconds = parseFloat($("cb-recovery").value);
      if (!state.resilience.distinct_resource_budget) state.resilience.distinct_resource_budget = {};
      state.resilience.distinct_resource_budget.enabled = $("rl-distinct-enabled").checked;
      state.resilience.distinct_resource_budget.max_distinct_per_window = parseInt($("rl-distinct-limit").value || "50", 10);
      if (!state.resilience.bulkhead) state.resilience.bulkhead = {};
      state.resilience.bulkhead.max_concurrent_per_server = parseInt($("bh-max-concurrent").value || "16", 10);

      try {
        await Promise.all([
          apiJson("/api/policies", { method: "PUT", body: JSON.stringify(state.policies) }),
          apiJson("/api/resilience", { method: "PUT", body: JSON.stringify(state.resilience) }),
        ]);
        toast("Policy mode & resilience limits applied");
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-toggle-add-rule").addEventListener("click", () => $("add-rule-form").classList.toggle("hidden"));
    $("btn-cancel-add-rule").addEventListener("click", () => $("add-rule-form").classList.add("hidden"));

    $("add-rule-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const newRule = {
        name: fd.get("name").trim(),
        action: fd.get("action"),
        client_pattern: fd.get("client_pattern").trim() || "*",
        server_pattern: fd.get("server_pattern").trim() || "*",
        tool_pattern: fd.get("tool_pattern").trim() || "*",
        method: fd.get("method").trim() || "*",
        description: fd.get("description").trim(),
        allow_destructive: Boolean(fd.get("allow_destructive")),
        enabled: true,
      };
      state.policies.rules.unshift(newRule);
      e.target.reset();
      e.target.classList.add("hidden");
      await savePolicies();
    });

    $("policy-sim-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      let args = null;
      const raw = $("sim-args").value.trim();
      if (raw) {
        try {
          args = JSON.parse(raw);
        } catch {
          toast("Simulator arguments must be valid JSON", "err");
          return;
        }
      }
      try {
        const decision = await apiJson("/api/policies/simulate", {
          method: "POST",
          body: JSON.stringify({
            method: $("sim-method").value,
            client_id: $("sim-client").value.trim(),
            server: $("sim-server").value.trim(),
            tool_name: $("sim-tool").value.trim(),
            arguments: args,
          }),
        });
        const out = $("sim-output");
        out.classList.remove("hidden");
        out.innerHTML = `
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <span class="badge ${decision.allowed ? (decision.would_block ? "warn" : "ok") : "err"}">${decision.allowed ? "ALLOWED" : "DENIED"}</span>
            ${decision.blocked_by ? `<span class="badge neutral mono">${escapeHtml(decision.blocked_by)}</span>` : ""}
            ${decision.matched_rule ? `<span class="badge info mono">rule: ${escapeHtml(decision.matched_rule)}</span>` : ""}
          </div>
          <div class="mono" style="font-size:0.79rem;">${escapeHtml(decision.reason)}</div>
        `;
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-save-guardrails").addEventListener("click", async () => {
      if (!state.guardrails) return;
      state.guardrails.enabled = $("gr-enabled").checked;
      state.guardrails.redact_inputs = $("gr-inputs").checked;
      state.guardrails.redact_outputs = $("gr-outputs").checked;
      $("detector-grid").querySelectorAll("input[data-detector]").forEach((cb) => {
        state.guardrails.detectors[cb.dataset.detector] = cb.checked;
      });
      try {
        state.guardrails = await apiJson("/api/guardrails", {
          method: "PUT",
          body: JSON.stringify(state.guardrails),
        });
        toast("Guardrail redaction rules saved");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("redaction-sandbox-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiJson("/api/guardrails/test", {
          method: "POST",
          body: JSON.stringify({ text: $("sandbox-input").value, direction: "output" }),
        });
        const out = $("sandbox-output");
        out.classList.remove("hidden");
        const chips = (res.findings || [])
          .map((f) => {
            const eng = f.engine ? `${f.engine}${f.score != null ? ` · ${f.score}` : ""}` : "regex";
            return `<span class="badge purple mono">${escapeHtml(f.category)} ×${f.count} · ${escapeHtml(eng)} (${escapeHtml(f.sample_mask)})</span>`;
          })
          .join("");
        out.innerHTML = `
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <span class="badge info mono tabular">${res.redaction_count} redactions</span>
            ${chips}
          </div>
          <pre class="code-block">${escapeHtml(res.redacted)}</pre>
        `;
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("opa-mode").addEventListener("change", (e) => {
      $("opa-remote-fields").classList.toggle("hidden", e.target.value !== "remote");
    });

    $("opa-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.opa) return;
      let parsedData = {};
      try {
        const rawData = $("opa-data-json").value.trim();
        parsedData = rawData ? JSON.parse(rawData) : {};
      } catch {
        toast("OPA Data Document must be valid JSON", "err");
        return;
      }
      const nextCfg = {
        ...state.opa.config,
        enabled: $("opa-enabled").checked,
        mode: $("opa-mode").value,
        fail_mode: $("opa-fail-mode").value,
        remote_url: $("opa-remote-url").value.trim() || "http://127.0.0.1:8181",
        decision_path: $("opa-decision-path").value.trim() || "mcp/gateway/decision",
        inline_rego: $("opa-rego-source").value,
        data: parsedData,
      };
      try {
        state.opa = await apiJson("/api/opa", {
          method: "PUT",
          body: JSON.stringify({ config: nextCfg, persist_file: false }),
        });
        renderOpaPanel(state.opa);
        toast("OPA Rego policy validated & applied");
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-test-opa").addEventListener("click", async () => {
      let inputDoc = {};
      let dataDoc = null;
      try {
        const rawIn = $("opa-test-input").value.trim();
        inputDoc = rawIn ? JSON.parse(rawIn) : {};
        const rawData = $("opa-data-json").value.trim();
        dataDoc = rawData ? JSON.parse(rawData) : {};
      } catch {
        toast("OPA Test Input and Data must be valid JSON", "err");
        return;
      }
      try {
        const res = await apiJson("/api/opa/evaluate", {
          method: "POST",
          body: JSON.stringify({
            input: inputDoc,
            rego_source: $("opa-rego-source").value,
            data: dataDoc,
          }),
        });
        const out = $("opa-test-output");
        out.classList.remove("hidden");
        out.innerHTML = `
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <span class="badge ${res.allow ? "ok" : "err"}">${res.allow ? "ALLOW" : "DENY"}</span>
            <span class="badge neutral mono">${escapeHtml(res.engine)}</span>
            <span class="badge neutral mono tabular">${res.latency_ms.toFixed(2)} ms</span>
          </div>
          <pre class="code-block">${escapeHtml(JSON.stringify(res, null, 2))}</pre>
        `;
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("pr-mode").addEventListener("change", (e) => {
      $("pr-remote-fields").classList.toggle("hidden", e.target.value !== "remote");
    });

    $("presidio-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.presidio) return;
      const entities = [];
      $("pr-entities-grid").querySelectorAll("input[data-pr-entity]").forEach((cb) => {
        if (cb.checked) entities.push(cb.dataset.prEntity);
      });
      const allowList = $("pr-allow-list").value
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const nextCfg = {
        ...state.presidio.config,
        enabled: $("pr-enabled").checked,
        mode: $("pr-mode").value,
        operator: $("pr-operator").value,
        score_threshold: parseFloat($("pr-threshold").value || "0.6"),
        allow_list: allowList,
        remote_analyzer_url: $("pr-analyzer-url").value.trim() || "http://127.0.0.1:5001",
        remote_anonymizer_url: $("pr-anonymizer-url").value.trim() || "http://127.0.0.1:5002",
        entities,
      };
      try {
        state.presidio = await apiJson("/api/presidio", {
          method: "PUT",
          body: JSON.stringify(nextCfg),
        });
        renderPresidioPanel(state.presidio);
        toast("Presidio configuration saved");
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("manifest-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.policies) return;
      const nextCfg = {
        ...(state.policies.manifest_lock || {}),
        enabled: $("ml-enabled").checked,
        check_description_poisoning: $("ml-poison-check").checked,
        mode: $("ml-mode").value,
      };
      try {
        const snap = await apiJson("/api/manifest/config", {
          method: "PUT",
          body: JSON.stringify(nextCfg),
        });
        state.policies.manifest_lock = nextCfg;
        state.manifest = snap;
        renderManifestPanel(nextCfg, snap);
        toast("Manifest lock policy updated");
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-pin-manifest").addEventListener("click", async () => {
      try {
        const snap = await apiJson("/api/manifest/pin", {
          method: "POST",
          body: JSON.stringify({ enforce: $("ml-mode").value === "enforce", write_lockfile: false }),
        });
        state.manifest = snap;
        if (state.policies?.manifest_lock) state.policies.manifest_lock.mode = snap.mode;
        renderManifestPanel(state.policies?.manifest_lock || {}, snap);
        toast(`Pinned ${snap.verified_count}/${snap.total_tools} tool digests`);
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("ipi-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const untrusted = $("ipi-untrusted-servers").value
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const nextCfg = {
        ...(state.ipi || {}),
        enabled: $("ipi-enabled").checked,
        frame_untrusted_outputs: $("ipi-frame").checked,
        action_on_detection: $("ipi-action").value,
        untrusted_servers: untrusted,
      };
      try {
        state.ipi = await apiJson("/api/guardrails/ipi", {
          method: "PUT",
          body: JSON.stringify(nextCfg),
        });
        renderIpiPanel(state.ipi);
        toast("Prompt Guard IPI policy saved");
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("ipi-sandbox-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiJson("/api/guardrails/ipi/test", {
          method: "POST",
          body: JSON.stringify({
            text: $("ipi-sandbox-input").value,
            source: "zocks",
            apply_framing: $("ipi-frame").checked,
          }),
        });
        const out = $("ipi-sandbox-output");
        out.classList.remove("hidden");
        const sum = res.summary;
        const catChips = Object.entries(sum.rule_counts || {})
          .map(([cat, cnt]) => `<span class="badge warn mono">${escapeHtml(cat)} ×${cnt}</span>`)
          .join("");
        out.innerHTML = `
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <span class="badge ${sum.action === "block" ? "err" : sum.detections_total > 0 ? "warn" : "ok"}">${escapeHtml(sum.action)}</span>
            <span class="badge info mono tabular">${sum.detections_total} IPI hits</span>
            ${sum.nonce ? `<span class="badge purple mono">nonce: ${escapeHtml(sum.nonce.slice(0, 12))}...</span>` : ""}
            ${catChips}
          </div>
          <pre class="code-block">${escapeHtml(res.sanitized)}</pre>
        `;
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  // Audit SSE & Traces
  function renderAuditTable() {
    const tbody = $("audit-tbody");
    const search = ($("audit-search").value || "").toLowerCase().trim();
    const statusFilter = $("audit-status-filter").value;
    const srvFilter = $("audit-server-filter").value;

    const filtered = state.auditEvents.filter((ev) => {
      if (statusFilter && ev.status !== statusFilter) return false;
      if (srvFilter && ev.server !== srvFilter) return false;
      if (!search) return true;
      const hay = `${ev.client_id} ${ev.method} ${ev.target_name || ""} ${ev.server || ""} ${ev.trace_id} ${ev.correlation_id} ${ev.error_message || ""}`.toLowerCase();
      return hay.includes(search);
    });

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8"><div class="empty-state">No audit events match the current filter. Invoke a tool in the Playground or connect an MCP client to stream live traffic.</div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .slice(0, 150)
      .map((ev) => {
        const timeStr = new Date(ev.timestamp).toLocaleTimeString();
        const reason = ev.error_message || ev.policy_decision?.reason || "ok";
        return `
          <tr class="clickable" data-ev-id="${escapeHtml(ev.event_id)}">
            <td class="mono tabular muted">${escapeHtml(timeStr)}</td>
            <td><span class="badge ${statusBadgeClass(ev.status)}">${escapeHtml(ev.status)}</span></td>
            <td class="mono">${escapeHtml(ev.client_id)}</td>
            <td class="mono">${escapeHtml(ev.method)}</td>
            <td class="mono">${escapeHtml(ev.target_name || "—")}</td>
            <td class="num">${ev.latency_ms.toFixed(1)} ms</td>
            <td class="num">${ev.redaction_count > 0 ? `<span class="badge purple">${ev.redaction_count}</span>` : "0"}</td>
            <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(reason)}">${escapeHtml(reason)}</td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("[data-ev-id]").forEach((row) => {
      row.addEventListener("click", () => {
        const found = state.auditEvents.find((e) => e.event_id === row.dataset.evId);
        if (found) openAuditDrawer(found);
      });
    });
  }

  function openAuditDrawer(ev) {
    $("drawer-event-id").textContent = `event=${ev.event_id} · corr=${ev.correlation_id}`;
    const findingsHtml = (ev.redaction_findings || []).length
      ? ev.redaction_findings
          .map((f) => {
            const eng = f.engine ? ` · ${f.engine}${f.score != null ? ` (${f.score})` : ""}` : "";
            return `<span class="badge purple mono">${escapeHtml(f.direction)} · ${escapeHtml(f.category)} ×${f.count}${escapeHtml(eng)} (${escapeHtml(f.path)})</span>`;
          })
          .join(" ")
      : `<span class="muted">None</span>`;
    const opaDec = ev.policy_decision?.opa_decision;
    const opaHtml = opaDec
      ? `<div class="kv-key">OPA Rego</div><div class="mono">${opaDec.allow ? "allow" : "deny"} · ${escapeHtml(opaDec.engine || "opa")}${opaDec.rule ? ` (${escapeHtml(opaDec.rule)})` : ""}</div>`
      : "";

    $("drawer-body").innerHTML = `
      <div class="kv-list">
        <div class="kv-key">Status</div><div><span class="badge ${statusBadgeClass(ev.status)}">${escapeHtml(ev.status)}</span></div>
        <div class="kv-key">Client ID</div><div class="mono">${escapeHtml(ev.client_id)}</div>
        <div class="kv-key">Method / Server</div><div class="mono">${escapeHtml(ev.method)} · ${escapeHtml(ev.server || "gateway")}</div>
        <div class="kv-key">Target</div><div class="mono">${escapeHtml(ev.target_name || "—")}</div>
        <div class="kv-key">Latency</div><div class="mono tabular">${ev.latency_ms.toFixed(3)} ms</div>
        <div class="kv-key">OTel Trace ID</div><div class="mono">${escapeHtml(ev.trace_id || "—")}</div>
        <div class="kv-key">Chain Receipt</div><div class="mono">#${ev.chain_seq || 0} · ${escapeHtml(ev.receipt_hash ? ev.receipt_hash.slice(0, 16) + "..." : "—")}</div>
        <div class="kv-key">Prev Hash</div><div class="mono">${escapeHtml(ev.prev_hash ? ev.prev_hash.slice(0, 16) + "..." : "—")}</div>
        <div class="kv-key">Manifest Lock</div><div class="mono">${escapeHtml(ev.manifest_status || "n/a")}${ev.manifest_digest ? ` · ${escapeHtml(ev.manifest_digest.slice(0, 12))}...` : ""}</div>
        <div class="kv-key">Resource Hash</div><div class="mono">${escapeHtml(ev.resource_ref_hash || "—")}</div>
        <div class="kv-key">Prompt Guard</div><div class="mono">${ev.ipi_detections || 0} detections · framed=${Boolean(ev.ipi_framed)}</div>
        <div class="kv-key">Policy Decision</div><div class="mono">${escapeHtml(ev.policy_decision?.reason || "allowed")}</div>
        ${opaHtml}
      </div>
      <div>
        <div class="muted" style="font-size:0.75rem;margin-bottom:4px;">Redactions</div>
        <div style="display:flex;gap:5px;flex-wrap:wrap;">${findingsHtml}</div>
      </div>
      <div>
        <div class="muted" style="font-size:0.75rem;margin-bottom:4px;">Request Preview</div>
        <pre class="code-block">${escapeHtml(JSON.stringify(ev.request_preview, null, 2))}</pre>
      </div>
      <div>
        <div class="muted" style="font-size:0.75rem;margin-bottom:4px;">Response Preview</div>
        <pre class="code-block">${escapeHtml(JSON.stringify(ev.response_preview, null, 2))}</pre>
      </div>
    `;
    $("audit-drawer").classList.remove("hidden");
  }

  async function refreshTraces() {
    try {
      const spans = await apiJson("/api/traces?limit=80");
      state.traces = spans;
      const tbody = $("traces-tbody");
      if (!spans.length) {
        tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state">No OpenTelemetry spans recorded yet.</div></td></tr>`;
        return;
      }
      tbody.innerHTML = spans
        .map((s) => `
          <tr>
            <td class="mono muted">${escapeHtml(s.trace_id.slice(0, 16))}...</td>
            <td class="mono">${escapeHtml(s.span_id)}</td>
            <td class="mono"><strong>${escapeHtml(s.name)}</strong></td>
            <td class="num">${s.duration_ms.toFixed(2)} ms</td>
            <td><span class="badge ${s.status_code === "ERROR" ? "err" : "ok"}">${escapeHtml(s.status_code)}</span></td>
            <td class="mono" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(JSON.stringify(s.attributes))}">${escapeHtml(JSON.stringify(s.attributes))}</td>
          </tr>
        `)
        .join("");
    } catch (err) {
      toast(`Failed loading traces: ${err.message}`, "err");
    }
  }

  async function refreshAuditSeed() {
    try {
      const items = await apiJson("/api/audit?limit=100");
      for (const ev of items.reverse()) {
        if (!state.auditEvents.some((x) => x.event_id === ev.event_id)) {
          state.auditEvents.unshift(ev);
        }
      }
      if (state.auditEvents.length > 300) state.auditEvents.length = 300;
      renderAuditTable();
    } catch {
      // Ignore transient seed errors
    }
  }

  function startAuditSSE() {
    if (state.sseSource) state.sseSource.close();
    const src = new EventSource("/api/audit/stream?backfill=30");
    state.sseSource = src;

    src.addEventListener("audit", (msg) => {
      if (state.ssePaused) return;
      try {
        const ev = JSON.parse(msg.data);
        if (!state.auditEvents.some((x) => x.event_id === ev.event_id)) {
          state.auditEvents.unshift(ev);
          if (state.auditEvents.length > 300) state.auditEvents.pop();
          renderAuditTable();
        }
      } catch {
        // Ignore malformed frame
      }
    });

    src.onopen = () => {
      const pill = $("pill-sse");
      if (!state.ssePaused) {
        pill.className = "status-pill live";
        pill.innerHTML = `<span class="dot"></span><span>SSE Live</span>`;
      }
    };

    src.onerror = () => {
      const pill = $("pill-sse");
      pill.className = "status-pill warn";
      pill.innerHTML = `<span class="dot"></span><span>SSE Reconnecting</span>`;
    };
  }

  function initAuditAndDrawer() {
    $("audit-search").addEventListener("input", renderAuditTable);
    $("audit-status-filter").addEventListener("change", renderAuditTable);
    $("audit-server-filter").addEventListener("change", renderAuditTable);

    $("btn-toggle-sse").addEventListener("click", () => {
      state.ssePaused = !state.ssePaused;
      $("btn-toggle-sse").textContent = state.ssePaused ? "Resume Live" : "Pause Live";
      const pill = $("pill-sse");
      pill.className = state.ssePaused ? "status-pill paused" : "status-pill live";
      pill.innerHTML = `<span class="dot"></span><span>${state.ssePaused ? "SSE Paused" : "SSE Live"}</span>`;
    });

    $("audit-subtabs").querySelectorAll(".tab-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.subtab;
        $("audit-subtabs").querySelectorAll(".tab-pill").forEach((b) => b.classList.toggle("active", b === btn));
        $("audit-events-pane").classList.toggle("hidden", target !== "events");
        $("audit-traces-pane").classList.toggle("hidden", target !== "traces");
        if (target === "traces") refreshTraces();
      });
    });

    $("btn-refresh-traces").addEventListener("click", refreshTraces);
    $("btn-verify-audit-chain").addEventListener("click", async () => {
      try {
        const res = await apiJson("/api/audit/verify");
        const badge = $("audit-chain-badge");
        badge.className = `badge mono ${res.valid ? "ok" : "err"}`;
        badge.textContent = res.valid
          ? `chain: valid (${res.verified_count} · ${res.head_hash.slice(0, 10)}...)`
          : `chain: broken at #${res.first_broken_seq}`;
        toast(res.valid ? `Verified ${res.verified_count} hash-chained receipts` : (res.error || "Chain verification failed"), res.valid ? "ok" : "err");
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("drawer-close-btn").addEventListener("click", () => $("audit-drawer").classList.add("hidden"));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") $("audit-drawer").classList.add("hidden");
    });
  }

  function initGlobalActions() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    $("mobile-nav-btn").addEventListener("click", () => {
      document.querySelector(".sidebar").classList.toggle("open");
    });

    $("copy-endpoint-btn").addEventListener("click", async () => {
      const url = $("mcp-endpoint-url").textContent;
      try {
        await navigator.clipboard.writeText(url);
        toast(`Copied ${url}`);
      } catch {
        toast("Copy unavailable in this browser context", "err");
      }
    });

    $("btn-reload-config").addEventListener("click", async () => {
      try {
        await apiJson("/api/config/reload", { method: "POST" });
        toast("Configuration reloaded from YAML");
        await refreshTopology();
        if (state.activeView === "catalog") await refreshCatalog();
        if (state.activeView === "policies") await refreshPoliciesAndGuardrails();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-save-config").addEventListener("click", async () => {
      try {
        const res = await apiJson("/api/config/save", { method: "POST" });
        toast(`Saved live config to ${res.path}`);
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("manifest-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.policies) return;
      const nextCfg = {
        ...(state.policies.manifest_lock || {}),
        enabled: $("ml-enabled").checked,
        check_description_poisoning: $("ml-poison-check").checked,
        mode: $("ml-mode").value,
      };
      try {
        const snap = await apiJson("/api/manifest/config", {
          method: "PUT",
          body: JSON.stringify(nextCfg),
        });
        state.policies.manifest_lock = nextCfg;
        state.manifest = snap;
        renderManifestPanel(nextCfg, snap);
        toast("Manifest lock policy updated");
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-pin-manifest").addEventListener("click", async () => {
      try {
        const snap = await apiJson("/api/manifest/pin", {
          method: "POST",
          body: JSON.stringify({ enforce: $("ml-mode").value === "enforce", write_lockfile: false }),
        });
        state.manifest = snap;
        if (state.policies?.manifest_lock) state.policies.manifest_lock.mode = snap.mode;
        renderManifestPanel(state.policies?.manifest_lock || {}, snap);
        toast(`Pinned ${snap.verified_count}/${snap.total_tools} tool digests`);
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("ipi-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const untrusted = $("ipi-untrusted-servers").value
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const nextCfg = {
        ...(state.ipi || {}),
        enabled: $("ipi-enabled").checked,
        frame_untrusted_outputs: $("ipi-frame").checked,
        action_on_detection: $("ipi-action").value,
        untrusted_servers: untrusted,
      };
      try {
        state.ipi = await apiJson("/api/guardrails/ipi", {
          method: "PUT",
          body: JSON.stringify(nextCfg),
        });
        renderIpiPanel(state.ipi);
        toast("Prompt Guard IPI policy saved");
        refreshTopology();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("ipi-sandbox-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiJson("/api/guardrails/ipi/test", {
          method: "POST",
          body: JSON.stringify({
            text: $("ipi-sandbox-input").value,
            source: "zocks",
            apply_framing: $("ipi-frame").checked,
          }),
        });
        const out = $("ipi-sandbox-output");
        out.classList.remove("hidden");
        const sum = res.summary;
        const catChips = Object.entries(sum.rule_counts || {})
          .map(([cat, cnt]) => `<span class="badge warn mono">${escapeHtml(cat)} ×${cnt}</span>`)
          .join("");
        out.innerHTML = `
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <span class="badge ${sum.action === "block" ? "err" : sum.detections_total > 0 ? "warn" : "ok"}">${escapeHtml(sum.action)}</span>
            <span class="badge info mono tabular">${sum.detections_total} IPI hits</span>
            ${sum.nonce ? `<span class="badge purple mono">nonce: ${escapeHtml(sum.nonce.slice(0, 12))}...</span>` : ""}
            ${catChips}
          </div>
          <pre class="code-block">${escapeHtml(res.sanitized)}</pre>
        `;
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  async function bootstrap() {
    initTheme();
    initGlobalActions();
    initCatalogAndPlayground();
    initPoliciesAndGuardrails();
    initAuditAndDrawer();

    await refreshTopology();
    await refreshCatalog();
    await refreshAuditSeed();
    startAuditSSE();

    setInterval(refreshTopology, 3000);
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
