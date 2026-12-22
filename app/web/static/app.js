const state = {
  activeTab: "overview",
  historyWindow: "1h",
  serviceFilter: "all",
  alertFilter: "all",
  auditFilter: "",
  lockedByEnv: {},
  rules: [],
  controlEnabled: false,
  controlAllowlist: new Set(),
  apiToken: "",
  timerId: null,
};

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtBytes(bytes) {
  let val = Number(bytes || 0);
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(1)} ${units[idx]}`;
}

function fmtUptime(sec) {
  const s = Number(sec || 0);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function showBanner(message, type = "ok") {
  const el = document.getElementById("banner");
  el.textContent = message;
  el.className = `banner ${type}`;
  if (type === "ok") {
    setTimeout(() => el.classList.add("hidden"), 4000);
  }
}

function hideBanner() {
  document.getElementById("banner").classList.add("hidden");
}

function syncTokenInputs(value) {
  state.apiToken = value;
  const svcInput = document.getElementById("api-token-input");
  const whInput = document.getElementById("webhook-token-input");
  if (svcInput && svcInput.value !== value) svcInput.value = value;
  if (whInput && whInput.value !== value) whInput.value = value;
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

function barHtml(pct) {
  const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
  const cls = clamped >= 90 ? "crit" : clamped >= 80 ? "warn" : "";
  return `
    <div class="bar-cell">
      <div class="bar-track"><div class="bar-fill ${cls}" style="width:${clamped}%"></div></div>
      <span>${clamped.toFixed(1)}%</span>
    </div>
  `;
}

function updateNetWatchIndicators(peer) {
  const pill = document.getElementById("netwatch-pill");
  const statusEl = document.getElementById("meta-netwatch");
  const detailEl = document.getElementById("meta-netwatch-detail");

  if (!peer || !peer.configured) {
    pill.classList.add("hidden");
    if (statusEl) statusEl.textContent = "Not Configured";
    if (detailEl) detailEl.textContent = "Set LINUXOPS_NETWATCH_URL to link";
    return;
  }

  pill.classList.remove("hidden");
  if (peer.reachable) {
    pill.textContent = `NETWATCH: ${(peer.peer_status || "OK").toUpperCase()}`;
    pill.className = "pill ok";
    if (statusEl) statusEl.textContent = `Connected (${peer.peer_status || "ok"})`;
  } else {
    pill.textContent = "NETWATCH: UNREACHABLE";
    pill.className = "pill warn";
    if (statusEl) statusEl.textContent = "Unreachable";
  }
  if (detailEl) detailEl.textContent = peer.detail || "";
}

function renderTrendChart(samples) {
  const container = document.getElementById("trend-chart");
  if (!samples || samples.length < 2) {
    container.innerHTML = `<p class="muted">Collecting samples... (${samples?.length || 0} recorded in ${state.historyWindow})</p>`;
    return;
  }

  const w = 960;
  const h = 180;
  const pad = 26;
  const plotW = w - pad * 2;
  const plotH = h - pad * 2;

  const toPoints = (key) =>
    samples
      .map((pt, idx) => {
        const x = pad + (idx / (samples.length - 1)) * plotW;
        const y = pad + plotH - (Math.min(100, Math.max(0, pt[key])) / 100) * plotH;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

  const cpuPts = toPoints("cpu_percent");
  const ramPts = toPoints("ram_percent");

  container.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="185" aria-label="CPU and RAM trend chart">
      <line x1="${pad}" y1="${pad}" x2="${w - pad}" y2="${pad}" stroke="#252b35" stroke-dasharray="3 4" />
      <line x1="${pad}" y1="${pad + plotH / 2}" x2="${w - pad}" y2="${pad + plotH / 2}" stroke="#252b35" stroke-dasharray="3 4" />
      <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}" stroke="#252b35" />
      <text x="2" y="${pad + 4}" fill="#8b95a5" font-size="11">100%</text>
      <text x="8" y="${pad + plotH / 2 + 4}" fill="#8b95a5" font-size="11">50%</text>
      <text x="14" y="${h - pad + 4}" fill="#8b95a5" font-size="11">0%</text>
      <polyline fill="none" stroke="#f5a524" stroke-width="2" points="${ramPts}" />
      <polyline fill="none" stroke="#2d7ff9" stroke-width="2.2" points="${cpuPts}" />
    </svg>
  `;
}

async function loadOverview() {
  const [health, inv, snap, history, svcs, alerts, peer] = await Promise.all([
    apiFetch("/api/v1/health"),
    apiFetch("/api/v1/system/inventory"),
    apiFetch("/api/v1/metrics/current?top_n=8"),
    apiFetch(`/api/v1/metrics/history?window=${encodeURIComponent(state.historyWindow)}`),
    apiFetch("/api/v1/services?state=all"),
    apiFetch("/api/v1/alerts?status=open"),
    apiFetch("/api/v1/integrations/netwatch").catch(() => null),
  ]);

  updateNetWatchIndicators(peer);

  const dot = document.getElementById("health-dot");
  dot.className = `brand-dot ${health.status === "ok" ? "ok" : "degraded"}`;
  document.getElementById("host-meta").textContent =
    `${inv.hostname} (${inv.primary_ip}) · ${inv.os_name} ${inv.os_version} · Kernel ${inv.kernel}`;
  document.getElementById("mode-pill").textContent = `MODE: ${health.collector_mode.toUpperCase()}`;
  document.getElementById("scheduler-pill").textContent = `POLLS: ${health.scheduler.poll_count}`;

  const warnings = [];
  if (health.scheduler.last_error) warnings.push(`Scheduler: ${health.scheduler.last_error}`);
  if (health.scheduler.last_webhook_error) {
    warnings.push(`Webhook: ${health.scheduler.last_webhook_error}`);
  }
  if (warnings.length > 0) showBanner(warnings.join(" | "), "error");
  else hideBanner();

  document.getElementById("kpi-cpu").textContent = `${snap.cpu_percent.toFixed(1)}%`;
  document.getElementById("kpi-load").textContent =
    `Load: ${snap.load_1m.toFixed(2)} / ${snap.load_5m.toFixed(2)} / ${snap.load_15m.toFixed(2)}`;
  document.getElementById("kpi-ram").textContent = `${snap.ram_percent.toFixed(1)}%`;
  document.getElementById("kpi-ram-detail").textContent =
    `${fmtBytes(snap.ram_used_bytes)} / ${fmtBytes(inv.ram_total_bytes)} · Swap ${snap.swap_percent.toFixed(1)}%`;
  document.getElementById("kpi-uptime").textContent = fmtUptime(inv.uptime_seconds);
  document.getElementById("kpi-zombies").textContent = `Zombies: ${snap.zombie_count}`;

  const openAlerts = alerts.open_count;
  document.getElementById("kpi-alerts").textContent = String(openAlerts);
  document.getElementById("kpi-services").textContent =
    `Services: ${svcs.summary.active}/${svcs.summary.total} active · ${svcs.summary.failed} failed`;

  const badge = document.getElementById("alerts-badge");
  badge.textContent = String(openAlerts);
  badge.className = `badge ${openAlerts > 0 ? "hot" : ""}`;

  renderTrendChart(history.samples);

  document.getElementById("disks-body").innerHTML = snap.disks
    .map(
      (d) => `
      <tr>
        <td><strong>${esc(d.mountpoint)}</strong></td>
        <td>${esc(d.fstype)}</td>
        <td>${barHtml(d.usage_percent)}</td>
        <td>${d.inodes_total > 0 ? barHtml(d.inode_percent) : '<span class="muted">n/a</span>'}</td>
        <td><span class="tag ${d.read_only ? "tag-crit" : "tag-ok"}">${d.read_only ? "RO" : "RW"}</span></td>
      </tr>`
    )
    .join("");

  document.getElementById("procs-body").innerHTML = snap.top_processes
    .map(
      (p) => `
      <tr>
        <td>${esc(p.pid)}</td>
        <td><strong>${esc(p.name)}</strong></td>
        <td>${esc(p.username)}</td>
        <td>${p.cpu_percent.toFixed(1)}%</td>
        <td>${p.mem_percent.toFixed(1)}%</td>
        <td>${esc(p.status)}</td>
      </tr>`
    )
    .join("");
}

async function loadServices() {
  const [data, cfg] = await Promise.all([
    apiFetch(`/api/v1/services?state=${encodeURIComponent(state.serviceFilter)}`),
    apiFetch("/api/v1/settings"),
  ]);

  state.controlEnabled = Boolean(cfg.control_enabled);
  state.controlAllowlist = new Set(cfg.control_allowlist || []);

  const tokenBar = document.getElementById("control-token-bar");
  tokenBar.classList.toggle("hidden", !state.controlEnabled);
  if (state.controlEnabled) {
    document.getElementById("allowlist-hint").textContent =
      `Allowlisted: ${cfg.control_allowlist.join(", ")}`;
  }

  const s = data.summary;
  document.getElementById("services-summary").textContent =
    `Total: ${s.total} · Active: ${s.active} · Failed: ${s.failed} · Watched: ${s.watched} (${s.watched_failed} failed)`;

  document.getElementById("services-body").innerHTML =
    data.units
      .map((u) => {
        const cls =
          u.active_state === "failed"
            ? "tag-crit"
            : u.active_state === "active"
            ? "tag-ok"
            : "tag-warn";
        const canControl = state.controlEnabled && state.controlAllowlist.has(u.name);
        const actionsCell = canControl
          ? `<div class="action-group">
               <button class="btn btn-sm btn-danger svc-action" data-unit="${esc(u.name)}" data-action="restart" type="button">Restart</button>
               <button class="btn btn-sm svc-action" data-unit="${esc(u.name)}" data-action="reload" type="button">Reload</button>
             </div>`
          : `<span class="muted">Read-only</span>`;
        return `
        <tr>
          <td><strong>${esc(u.name)}</strong></td>
          <td><span class="tag ${cls}">${esc(u.active_state)}</span></td>
          <td>${esc(u.sub_state)}</td>
          <td>${esc(u.enabled_state)}</td>
          <td>${u.watched ? '<span class="tag tag-info">watched</span>' : ""}</td>
          <td>${esc(u.description)}</td>
          <td>${actionsCell}</td>
        </tr>`;
      })
      .join("") || `<tr><td colspan="7" class="muted">No services match this filter.</td></tr>`;
}

async function runServiceAction(unit, action) {
  if (!state.apiToken) {
    showBanner("Enter LINUXOPS_API_TOKEN before executing service actions.", "error");
    return;
  }
  if (!window.confirm(`Execute "${action}" on ${unit}?`)) {
    return;
  }
  try {
    const res = await apiFetch(
      `/api/v1/services/${encodeURIComponent(unit)}/${encodeURIComponent(action)}`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${state.apiToken}` },
      }
    );
    showBanner(`${res.action} ${res.unit}: ${res.detail}`, "ok");
    await loadServices();
  } catch (err) {
    showBanner(err.message, "error");
  }
}

async function loadLogs() {
  const params = new URLSearchParams();
  const unit = document.getElementById("log-unit").value.trim();
  const level = document.getElementById("log-level").value;
  const since = document.getElementById("log-since").value;
  const search = document.getElementById("log-search").value.trim();
  if (unit) params.set("unit", unit);
  if (level) params.set("level", level);
  params.set("since", since);
  if (search) params.set("search", search);
  params.set("limit", "100");

  const data = await apiFetch(`/api/v1/logs?${params.toString()}`);
  document.getElementById("logs-count").textContent = `Showing ${data.count} matching entries`;
  document.getElementById("logs-body").innerHTML =
    data.entries
      .map((e) => {
        const cls = ["emerg", "alert", "crit", "err"].includes(e.level)
          ? "tag-crit"
          : e.level === "warning"
          ? "tag-warn"
          : "tag-info";
        return `
        <tr>
          <td>${esc(e.timestamp.slice(0, 19).replace("T", " "))}</td>
          <td><span class="tag ${cls}">${esc(e.level)}</span></td>
          <td>${esc(e.unit)}</td>
          <td>${esc(e.message)}</td>
        </tr>`;
      })
      .join("") || `<tr><td colspan="4" class="muted">No log entries found.</td></tr>`;
}

async function loadAlerts() {
  const data = await apiFetch(`/api/v1/alerts?status=${encodeURIComponent(state.alertFilter)}`);
  const badge = document.getElementById("alerts-badge");
  badge.textContent = String(data.open_count);
  badge.className = `badge ${data.open_count > 0 ? "hot" : ""}`;

  document.getElementById("alerts-body").innerHTML =
    data.alerts
      .map(
        (a) => `
      <tr>
        <td><span class="tag ${a.status === "OPEN" ? "tag-crit" : "tag-ok"}">${esc(a.status)}</span></td>
        <td><span class="tag ${a.severity === "critical" ? "tag-crit" : "tag-warn"}">${esc(a.severity)}</span></td>
        <td><strong>${esc(a.rule_key)}</strong></td>
        <td>${esc(a.target)}</td>
        <td>${Number(a.observed_value).toFixed(1)} (th: ${Number(a.threshold).toFixed(1)})</td>
        <td>${esc(a.consecutive_hits)}</td>
        <td>${esc(a.opened_at.slice(0, 19).replace("T", " "))}</td>
        <td>${esc(a.message)}</td>
      </tr>`
      )
      .join("") || `<tr><td colspan="8" class="muted">No alerts recorded.</td></tr>`;
}

async function loadAudit() {
  const qs = state.auditFilter ? `?outcome=${encodeURIComponent(state.auditFilter)}` : "";
  const data = await apiFetch(`/api/v1/audit${qs}`);

  document.getElementById("audit-body").innerHTML =
    data.events
      .map((ev) => {
        const cls =
          ev.outcome === "success"
            ? "tag-ok"
            : ev.outcome === "denied"
            ? "tag-warn"
            : "tag-crit";
        return `
        <tr>
          <td>${esc(ev.recorded_at.slice(0, 19).replace("T", " "))}</td>
          <td><span class="tag ${cls}">${esc(ev.outcome)}</span></td>
          <td>${esc(ev.source)}</td>
          <td>${esc(ev.client_ip)}</td>
          <td>${esc(ev.action)}</td>
          <td><strong>${esc(ev.unit)}</strong></td>
          <td>${esc(ev.detail)}</td>
        </tr>`;
      })
      .join("") || `<tr><td colspan="7" class="muted">No audit events recorded.</td></tr>`;
}

async function loadSettings() {
  const [data, peer] = await Promise.all([
    apiFetch("/api/v1/settings"),
    apiFetch("/api/v1/integrations/netwatch").catch(() => null),
  ]);

  state.lockedByEnv = data.locked_by_env || {};
  state.rules = data.alert_rules || [];
  state.controlEnabled = Boolean(data.control_enabled);
  state.controlAllowlist = new Set(data.control_allowlist || []);

  document.getElementById("meta-metrics").textContent = data.metrics_enabled
    ? "Enabled (/metrics)"
    : "Disabled";
  document.getElementById("metrics-link").classList.toggle("hidden", !data.metrics_enabled);
  updateNetWatchIndicators(peer);

  document.getElementById("meta-control").textContent = data.control_enabled
    ? "Enabled (Token + Allowlist)"
    : "Disabled (Read-Only)";
  document.getElementById("meta-allowlist").textContent =
    data.control_allowlist.length > 0 ? data.control_allowlist.join(", ") : "None";
  document.getElementById("meta-webhook").textContent = data.webhook_configured
    ? `Configured (${data.webhook_format})`
    : "Not Configured";
  document.getElementById("test-webhook-btn").disabled = !data.webhook_configured;

  const bindField = (inputId, lockId, fieldName, value) => {
    const input = document.getElementById(inputId);
    const lockTag = document.getElementById(lockId);
    const locked = Boolean(state.lockedByEnv[fieldName]);
    input.value = value;
    input.disabled = locked;
    lockTag.classList.toggle("hidden", !locked);
  };

  bindField("set-poll", "lock-poll", "poll_interval_sec", data.poll_interval_sec);
  bindField("set-retention", "lock-retention", "retention_hours", data.retention_hours);
  bindField("set-watched", "lock-watched", "watched_services", data.watched_services.join(","));

  document.getElementById("rules-body").innerHTML = state.rules
    .map(
      (r) => `
      <tr data-rule="${esc(r.rule_key)}">
        <td><strong>${esc(r.rule_key)}</strong></td>
        <td>${esc(r.metric)}</td>
        <td><span class="tag ${r.severity === "critical" ? "tag-crit" : "tag-warn"}">${esc(r.severity)}</span></td>
        <td><input type="number" step="0.5" min="0" class="rule-threshold" value="${esc(r.threshold)}" /></td>
        <td><input type="number" min="1" max="60" class="rule-sustained" value="${esc(r.sustained_polls)}" /></td>
        <td><input type="checkbox" class="rule-enabled" ${r.enabled ? "checked" : ""} /></td>
      </tr>`
    )
    .join("");
}

async function refreshActiveTab() {
  try {
    if (state.activeTab === "overview") await loadOverview();
    else if (state.activeTab === "services") await loadServices();
    else if (state.activeTab === "logs") await loadLogs();
    else if (state.activeTab === "alerts") await loadAlerts();
    else if (state.activeTab === "audit") await loadAudit();
    else if (state.activeTab === "settings") await loadSettings();
  } catch (err) {
    showBanner(err.message, "error");
  }
}

function setupEvents() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel-group").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      state.activeTab = btn.dataset.tab;
      document.getElementById(`tab-${state.activeTab}`).classList.add("active");
      refreshActiveTab();
    });
  });

  document.getElementById("api-token-input").addEventListener("input", (e) => {
    syncTokenInputs(e.target.value.trim());
  });
  document.getElementById("webhook-token-input").addEventListener("input", (e) => {
    syncTokenInputs(e.target.value.trim());
  });

  document.getElementById("services-body").addEventListener("click", (e) => {
    const btn = e.target.closest(".svc-action");
    if (!btn) return;
    runServiceAction(btn.dataset.unit, btn.dataset.action);
  });

  document.getElementById("diag-bundle-btn").addEventListener("click", () => {
    const params = new URLSearchParams({
      sanitize: String(document.getElementById("diag-sanitize").checked),
      window: document.getElementById("diag-window").value,
      log_since: document.getElementById("diag-since").value,
    });
    window.location.assign(`/api/v1/diagnostics/bundle?${params.toString()}`);
    showBanner("Generating diagnostic bundle download...", "ok");
  });

  document.getElementById("check-netwatch-btn").addEventListener("click", async () => {
    try {
      const peer = await apiFetch("/api/v1/integrations/netwatch");
      updateNetWatchIndicators(peer);
      showBanner(peer.detail, peer.reachable ? "ok" : "error");
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  document.getElementById("test-webhook-btn").addEventListener("click", async () => {
    if (!state.apiToken) {
      showBanner("Enter LINUXOPS_API_TOKEN to send a test webhook.", "error");
      return;
    }
    try {
      const res = await apiFetch("/api/v1/webhooks/test", {
        method: "POST",
        headers: { Authorization: `Bearer ${state.apiToken}` },
      });
      showBanner(`Test webhook: ${res.detail}`, "ok");
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  document.getElementById("window-selector").addEventListener("click", (e) => {
    if (!e.target.matches(".seg")) return;
    e.currentTarget.querySelectorAll(".seg").forEach((b) => b.classList.remove("active"));
    e.target.classList.add("active");
    state.historyWindow = e.target.dataset.window;
    loadOverview().catch((err) => showBanner(err.message, "error"));
  });

  document.getElementById("service-filter").addEventListener("click", (e) => {
    if (!e.target.matches(".seg")) return;
    e.currentTarget.querySelectorAll(".seg").forEach((b) => b.classList.remove("active"));
    e.target.classList.add("active");
    state.serviceFilter = e.target.dataset.state;
    loadServices().catch((err) => showBanner(err.message, "error"));
  });

  document.getElementById("alert-filter").addEventListener("click", (e) => {
    if (!e.target.matches(".seg")) return;
    e.currentTarget.querySelectorAll(".seg").forEach((b) => b.classList.remove("active"));
    e.target.classList.add("active");
    state.alertFilter = e.target.dataset.status;
    loadAlerts().catch((err) => showBanner(err.message, "error"));
  });

  document.getElementById("audit-filter").addEventListener("click", (e) => {
    if (!e.target.matches(".seg")) return;
    e.currentTarget.querySelectorAll(".seg").forEach((b) => b.classList.remove("active"));
    e.target.classList.add("active");
    state.auditFilter = e.target.dataset.outcome;
    loadAudit().catch((err) => showBanner(err.message, "error"));
  });

  document.getElementById("logs-form").addEventListener("submit", (e) => {
    e.preventDefault();
    loadLogs().catch((err) => showBanner(err.message, "error"));
  });

  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {};
    if (!state.lockedByEnv.poll_interval_sec) {
      payload.poll_interval_sec = Number(document.getElementById("set-poll").value);
    }
    if (!state.lockedByEnv.retention_hours) {
      payload.retention_hours = Number(document.getElementById("set-retention").value);
    }
    if (!state.lockedByEnv.watched_services) {
      payload.watched_services = document
        .getElementById("set-watched")
        .value.split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    }
    try {
      await apiFetch("/api/v1/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      showBanner("Runtime settings saved.", "ok");
      await loadSettings();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  document.getElementById("save-rules-btn").addEventListener("click", async () => {
    const alert_rules = Array.from(document.querySelectorAll("#rules-body tr")).map((row) => ({
      rule_key: row.dataset.rule,
      threshold: Number(row.querySelector(".rule-threshold").value),
      sustained_polls: Number(row.querySelector(".rule-sustained").value),
      enabled: row.querySelector(".rule-enabled").checked,
    }));
    try {
      await apiFetch("/api/v1/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alert_rules }),
      });
      showBanner("Alert rules saved.", "ok");
      await loadSettings();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  document.getElementById("refresh-btn").addEventListener("click", () => refreshActiveTab());

  const startAuto = () => {
    clearInterval(state.timerId);
    if (document.getElementById("auto-refresh").checked) {
      state.timerId = setInterval(() => {
        if (state.activeTab !== "settings") refreshActiveTab();
      }, 15000);
    }
  };
  document.getElementById("auto-refresh").addEventListener("change", startAuto);
  startAuto();
}

setupEvents();
refreshActiveTab();

