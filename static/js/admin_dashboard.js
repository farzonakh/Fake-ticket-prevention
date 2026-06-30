const chartState = {};

function escapeHtml(value) {
  const div = document.createElement("div");
  div.textContent = value === null || value === undefined ? "" : String(value);
  return div.innerHTML;
}

function numberText(value) {
  return Number(value || 0).toLocaleString();
}

function shortText(value, size = 18) {
  if (!value) {
    return "unknown";
  }
  return value.length > size ? `${value.slice(0, size)}...` : value;
}

function setText(id, value) {
  const element = document.getElementById(id);
  if (element) {
    element.textContent = value;
  }
}

function riskPill(score) {
  const numericScore = Number(score || 0);
  const className = numericScore >= 75 ? "danger" : numericScore >= 50 ? "warning" : "";
  return `<span class="pill ${className}">${numericScore}</span>`;
}

function statusPill(status) {
  const normalized = String(status || "").toLowerCase();
  const className = normalized === "active" ? "success" : normalized === "used" ? "warning" : "danger";
  return `<span class="pill ${className}">${escapeHtml(status)}</span>`;
}

function destroyChart(id) {
  if (chartState[id]) {
    chartState[id].destroy();
  }
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.error || data.reason || "Request failed.");
  }

  return data;
}

function renderAlerts(targetId, alerts) {
  const alertList = document.getElementById(targetId);
  if (!alertList) {
    return;
  }

  if (!alerts.length) {
    alertList.innerHTML = '<div class="alert-empty">No active fraud alerts yet.</div>';
    return;
  }

  alertList.innerHTML = alerts.map((alert) => `
    <article class="alert-item">
      <strong>${escapeHtml(alert.severity)}</strong>
      <div>
        <div>${escapeHtml(alert.event_type)}</div>
        <small>${escapeHtml(alert.description)}</small>
      </div>
      <span class="pill danger">${escapeHtml(shortText(alert.ticket_id))}</span>
    </article>
  `).join("");
}

function drawChart(id, config) {
  if (typeof Chart === "undefined" || !document.getElementById(id)) {
    return;
  }

  destroyChart(id);
  chartState[id] = new Chart(document.getElementById(id), config);
}

function renderDashboardCharts(statistics, analytics) {
  drawChart("validInvalidChart", {
    type: "doughnut",
    data: {
      labels: ["Valid", "Invalid"],
      datasets: [{
        data: [statistics.accepted_scans, statistics.rejected_scans],
        backgroundColor: ["#34d399", "#fb7185"],
        borderWidth: 0
      }]
    },
    options: { responsive: true, plugins: { legend: { position: "bottom" } } }
  });

  const buckets = analytics.ai_risk_buckets || {};
  drawChart("riskChart", {
    type: "bar",
    data: {
      labels: ["Low", "Medium", "High", "Critical"],
      datasets: [{
        data: [buckets.low || 0, buckets.medium || 0, buckets.high || 0, buckets.critical || 0],
        backgroundColor: ["#34d399", "#38bdf8", "#f59e0b", "#fb7185"],
        borderRadius: 6
      }]
    },
    options: { responsive: true, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }, plugins: { legend: { display: false } } }
  });

  drawChart("routeChart", {
    type: "bar",
    data: {
      labels: analytics.route_activity.map((row) => row.route),
      datasets: [
        { label: "Total", data: analytics.route_activity.map((row) => row.total_scans), backgroundColor: "#64748b", borderRadius: 6 },
        { label: "Suspicious", data: analytics.route_activity.map((row) => row.suspicious_scans), backgroundColor: "#fb7185", borderRadius: 6 }
      ]
    },
    options: { responsive: true, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }, plugins: { legend: { position: "bottom" } } }
  });

  drawChart("attackChart", {
    type: "bar",
    data: {
      labels: analytics.attack_events.map((row) => row.event_type),
      datasets: [{ data: analytics.attack_events.map((row) => row.count), backgroundColor: "#f97316", borderRadius: 6 }]
    },
    options: { indexAxis: "y", responsive: true, scales: { x: { beginAtZero: true, ticks: { precision: 0 } } }, plugins: { legend: { display: false } } }
  });
}

function renderActivityTable(scans) {
  const tableBody = document.getElementById("activityTable");
  if (!tableBody) {
    return;
  }

  if (!scans.length) {
    tableBody.innerHTML = '<tr><td colspan="6" class="text-muted-cell">No suspicious activity has been recorded.</td></tr>';
    return;
  }

  tableBody.innerHTML = scans.map((scan) => `
    <tr>
      <td>${escapeHtml(scan.scanned_at)}</td>
      <td>${escapeHtml(shortText(scan.ticket_id))}</td>
      <td>${escapeHtml(scan.scan_route || scan.ticket_route || "unknown")}</td>
      <td>${escapeHtml(scan.result)}</td>
      <td>${escapeHtml(scan.reason)}</td>
      <td>${riskPill(scan.ai_risk_score)}</td>
    </tr>
  `).join("");
}

async function loadActivatedTickets() {
  const tableBody = document.getElementById("activatedTable");
  if (!tableBody) return;

  try {
    const data = await fetchJson("/api/admin/tickets");
    const activated = (data.tickets || []).filter(t => t.activated_at);

    if (!activated.length) {
      tableBody.innerHTML = '<tr><td colspan="6" class="text-muted-cell">No tickets have been activated yet.</td></tr>';
      return;
    }

    tableBody.innerHTML = activated.slice(0, 10).map((t) => `
      <tr>
        <td>${escapeHtml(shortText(t.ticket_id))}</td>
        <td>${escapeHtml(t.passenger_name || "—")}</td>
        <td>${escapeHtml(t.route)}</td>
        <td>${escapeHtml(t.activated_at)}</td>
        <td>${escapeHtml(t.expires_at)}</td>
        <td>${statusPill(t.status)}</td>
      </tr>
    `).join("");
  } catch {
    tableBody.innerHTML = '<tr><td colspan="6" class="text-muted-cell">Could not load activated tickets.</td></tr>';
  }
}

async function loadDashboard() {
  if (!document.getElementById("totalScans")) {
    return;
  }

  const data = await fetchJson("/api/admin/dashboard-data");
  const statistics = data.statistics;
  const analytics = data.analytics;

  setText("totalScans",   numberText(statistics.total_scans));
  setText("validScans",   numberText(statistics.accepted_scans));
  setText("rejectedScans", numberText(statistics.rejected_scans));
  setText("attackEvents", numberText(statistics.attack_events));
  setText("lastUpdated",  `Updated ${new Date().toLocaleTimeString()}`);

  renderAlerts("alertList", analytics.latest_alerts);
  renderDashboardCharts(statistics, analytics);
  renderActivityTable(analytics.suspicious_activity);
  loadActivatedTickets();
}

async function loadTickets() {
  const tableBody = document.getElementById("ticketsTable");
  if (!tableBody) {
    return;
  }

  const data = await fetchJson("/api/admin/tickets");
  tableBody.innerHTML = data.tickets.map((ticket) => `
    <tr>
      <td>${escapeHtml(shortText(ticket.ticket_id))}</td>
      <td>${escapeHtml(ticket.passenger_name)}</td>
      <td>${escapeHtml(ticket.route)}</td>
      <td>${statusPill(ticket.status)}</td>
      <td>${escapeHtml(ticket.issued_at)}</td>
      <td>${escapeHtml(ticket.expires_at)}</td>
      <td>${ticket.qr_code_path ? `
        <div class="d-flex flex-column align-items-start gap-1">
          <img class="qr-preview" src="${escapeHtml(ticket.qr_code_path)}" alt="QR code">
          <a href="${escapeHtml(ticket.qr_code_path)}" download class="btn btn-outline-info btn-sm" style="font-size:0.7rem;">
            <i class="bi bi-download"></i> Download
          </a>
        </div>` : ""}</td>
    </tr>
  `).join("");
}

function setupTicketForm() {
  const form = document.getElementById("ticketForm");
  if (!form) {
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const result = document.getElementById("ticketResult");
    result.textContent = "Generating ticket...";

    try {
      const ticket = await fetchJson("/api/tickets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passenger_name: document.getElementById("passengerName").value,
          route: document.getElementById("ticketRoute").value,
          valid_minutes: document.getElementById("validMinutes").value
        })
      });

      result.innerHTML = `
        <div class="mb-2">${statusPill(ticket.status)} <strong>${escapeHtml(ticket.ticket_id)}</strong></div>
        <img class="qr-preview mb-2" src="${escapeHtml(ticket.qr_code_path)}" alt="QR code">
        <a href="${escapeHtml(ticket.qr_code_path)}" download class="btn btn-outline-info btn-sm w-100 mb-2">
          <i class="bi bi-download"></i> Download QR code
        </a>
        <textarea class="form-control code-input" rows="4" readonly>${escapeHtml(ticket.qr_payload)}</textarea>
      `;
      form.reset();
      document.getElementById("validMinutes").value = 60;
      document.getElementById("ticketRoute").value = "";
      loadTickets();
    } catch (error) {
      result.innerHTML = `<span class="text-danger">${escapeHtml(error.message)}</span>`;
    }
  });
}

async function loadRecentScansForScanner() {
  const tableBody = document.getElementById("scannerRecentTable");
  if (!tableBody) {
    return;
  }

  const data = await fetchJson("/api/admin/scans?limit=10");
  tableBody.innerHTML = data.scans.map((scan) => `
    <tr>
      <td>${escapeHtml(scan.scanned_at)}</td>
      <td>${escapeHtml(shortText(scan.ticket_id))}</td>
      <td>${escapeHtml(scan.result)}</td>
      <td>${escapeHtml(scan.reason)}</td>
      <td>${riskPill(scan.ai_risk_score)}</td>
    </tr>
  `).join("");
}

function setupScannerForm() {
  const form = document.getElementById("scanForm");
  if (!form) {
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const result = document.getElementById("scanResult");
    result.className = "scan-result";
    result.innerHTML = "<p>Validating ticket...</p>";

    try {
      const data = await fetchJson("/api/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          qr_payload: document.getElementById("qrPayload").value,
          scan_route: document.getElementById("scanRoute").value,
          scanner_id: document.getElementById("scannerId").value,
          scanner_location: document.getElementById("scannerLocation").value
        })
      });

      result.className = "scan-result valid";
      result.innerHTML = `<i class="bi bi-check-circle"></i><h2>Ticket accepted</h2><p>${escapeHtml(data.reason)}</p>`;
    } catch (error) {
      result.className = "scan-result invalid";
      result.innerHTML = `<i class="bi bi-x-octagon"></i><h2>Ticket rejected</h2><p>${escapeHtml(error.message)}</p>`;
    }

    loadRecentScansForScanner();
  });
}

function severityColor(severity) {
  const s = String(severity || "").toLowerCase();
  if (s === "critical") return "#fb7185";
  if (s === "high")     return "#f97316";
  if (s === "medium")   return "#f59e0b";
  return "#38bdf8";
}

async function loadFraudPage() {
  const tableBody = document.getElementById("fraudEventsTable");
  if (!tableBody) return;

  const [eventsData, statsData] = await Promise.all([
    fetchJson("/api/admin/fraud-events"),
    fetchJson("/api/admin/fraud-stats"),
  ]);

  // ── Metric cards ────────────────────────────────────────────────────────
  setText("fraudTotal",    numberText(statsData.fraud_events));
  setText("fraudOpen",     numberText(statsData.open_fraud_events));
  setText("fraudToday",    numberText(statsData.today_fraud_events));

  // Critical count — derived from fraud_by_severity
  const critRow = (statsData.fraud_by_severity || []).find(
    (r) => String(r.severity).toLowerCase() === "critical"
  );
  setText("fraudCritical", numberText(critRow ? critRow.count : 0));

  // ── Alert feed ──────────────────────────────────────────────────────────
  renderAlerts("fraudAlertList", eventsData.events.slice(0, 6));

  // ── Event log table ─────────────────────────────────────────────────────
  if (!eventsData.events.length) {
    tableBody.innerHTML = '<tr><td colspan="6" class="text-muted-cell">No fraud events recorded yet.</td></tr>';
  } else {
    tableBody.innerHTML = eventsData.events.map((event) => `
      <tr>
        <td>${escapeHtml(event.created_at)}</td>
        <td><span class="pill danger">${escapeHtml(event.severity)}</span></td>
        <td>${escapeHtml(event.event_type)}</td>
        <td>${escapeHtml(shortText(event.ticket_id))}</td>
        <td>${escapeHtml(event.description)}</td>
        <td>${escapeHtml(event.status)}</td>
      </tr>
    `).join("");
  }

  // ── Chart 1: Fraud by type (horizontal bar) ─────────────────────────────
  drawChart("fraudTypeChart", {
    type: "bar",
    data: {
      labels: statsData.fraud_by_event_type.map((r) => r.event_type),
      datasets: [{
        data: statsData.fraud_by_event_type.map((r) => r.count),
        backgroundColor: statsData.fraud_by_event_type.map((r, i) =>
          ["#fb7185","#f97316","#f59e0b","#34d399","#38bdf8","#a78bfa"][i % 6]
        ),
        borderRadius: 6,
      }],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      scales: { x: { beginAtZero: true, ticks: { precision: 0 } } },
      plugins: { legend: { display: false } },
    },
  });

  // ── Chart 2: Fraud events over time (line) ──────────────────────────────
  const byDay = statsData.fraud_by_day || [];
  drawChart("fraudTimelineChart", {
    type: "line",
    data: {
      labels: byDay.map((r) => r.day),
      datasets: [{
        label: "Fraud events",
        data: byDay.map((r) => r.count),
        borderColor: "#fb7185",
        backgroundColor: "rgba(251,113,133,0.12)",
        borderWidth: 2,
        pointBackgroundColor: "#fb7185",
        pointRadius: 4,
        fill: true,
        tension: 0.35,
      }],
    },
    options: {
      responsive: true,
      scales: {
        y: { beginAtZero: true, ticks: { precision: 0 } },
        x: { ticks: { maxTicksLimit: 7 } },
      },
      plugins: { legend: { display: false } },
    },
  });

  // ── Chart 3: Severity distribution (doughnut) ───────────────────────────
  const bySev = statsData.fraud_by_severity || [];
  drawChart("fraudSeverityChart", {
    type: "doughnut",
    data: {
      labels: bySev.map((r) => r.severity),
      datasets: [{
        data: bySev.map((r) => r.count),
        backgroundColor: bySev.map((r) => severityColor(r.severity)),
        borderWidth: 0,
      }],
    },
    options: {
      responsive: true,
      plugins: {
        legend: { position: "bottom", labels: { color: "#94a3b8", font: { size: 12 } } },
      },
    },
  });
}

async function loadAiPage() {
  const tableBody = document.getElementById("aiRiskTable");
  if (!tableBody) {
    return;
  }

  const data = await fetchJson("/api/admin/ai-analytics");
  setText("aiAlgorithm", data.model.algorithm);
  setText("aiVersion", data.model.model_version);
  setText("aiTrainingData", data.model.training_data);

  document.getElementById("aiFeatureList").innerHTML = data.model.features
    .map((feature) => `<span class="pill">${escapeHtml(feature)}</span>`)
    .join("");

  drawChart("aiRouteChart", {
    type: "bar",
    data: {
      labels: data.analytics.average_by_route.map((row) => row.route),
      datasets: [{ label: "Average AI risk", data: data.analytics.average_by_route.map((row) => row.average_ai_risk), backgroundColor: "#22d3ee", borderRadius: 6 }]
    },
    options: { responsive: true, scales: { y: { beginAtZero: true, suggestedMax: 100 } }, plugins: { legend: { display: false } } }
  });

  tableBody.innerHTML = data.analytics.high_risk_scans.map((scan) => `
    <tr>
      <td>${escapeHtml(scan.scanned_at)}</td>
      <td>${escapeHtml(shortText(scan.ticket_id))}</td>
      <td>${escapeHtml(scan.scan_route || scan.ticket_route || "unknown")}</td>
      <td>${riskPill(scan.ai_risk_score)}</td>
      <td>${scan.ai_is_anomaly ? '<span class="pill danger">yes</span>' : '<span class="pill success">no</span>'}</td>
      <td>${escapeHtml(scan.reason)}</td>
    </tr>
  `).join("");
}

async function loadDatabasePage() {
  const container = document.getElementById("databaseTables");
  if (!container) {
    return;
  }

  const tables = await fetchJson("/api/admin/database");
  container.innerHTML = Object.entries(tables).map(([tableName, tableData]) => `
    <div class="col-12">
      <div class="panel">
        <div class="section-heading">
          <h2>${escapeHtml(tableName)}</h2>
          <span>${tableData.rows.length} preview rows</span>
        </div>
        <div class="table-responsive table-preview mt-3">
          <table class="table table-dark table-hover align-middle data-table">
            <thead><tr>${tableData.columns.map((column) => `<th>${escapeHtml(column)}</th>`).join("")}</tr></thead>
            <tbody>
              ${tableData.rows.map((row) => `
                <tr>${tableData.columns.map((column) => `<td>${escapeHtml(shortText(String(row[column] ?? ""), 42))}</td>`).join("")}</tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `).join("");
}

async function simulateAttacks() {
  const button = document.querySelector('[data-action="simulate-attacks"]');
  if (button) {
    button.disabled = true;
  }

  await fetchJson("/api/admin/simulate-attacks", { method: "POST" });
  await Promise.all([loadDashboard(), loadFraudPage(), loadDatabasePage()]);

  if (button) {
    button.disabled = false;
  }
}

async function trainAiModel() {
  const button = document.querySelector('[data-action="train-ai"]');
  if (button) {
    button.disabled = true;
  }

  await fetchJson("/api/admin/ai/train", { method: "POST" });
  await loadAiPage();

  if (button) {
    button.disabled = false;
  }
}

document.addEventListener("click", (event) => {
  const action = event.target.closest("[data-action]")?.dataset.action;
  if (action === "refresh-dashboard") {
    loadDashboard();
  }
  if (action === "simulate-attacks") {
    simulateAttacks();
  }
  if (action === "reload-tickets") {
    loadTickets();
  }
  if (action === "reload-database") {
    loadDatabasePage();
  }
  if (action === "train-ai") {
    trainAiModel();
  }
});

// ── Live fraud alert poller ───────────────────────────────────────────────
//
// Every 5 seconds we ask the server for fraud events created after the last
// known server_time. Only new events are returned, so we can show a toast
// for each one without replaying history on every poll.
//
// How it works:
//   1. initFraudPoller() calls /api/admin/fraud-events/latest (no ?since)
//      → server returns empty events + current server_time as the anchor.
//   2. setInterval calls pollFraudAlerts() every 5 s.
//      → fetch ?since=<_lastFraudTime>; server returns only rows created after that.
//   3. For each new event: showFraudToast() + flashAlertPanel().
//   4. _lastFraudTime advances to the server_time from each response.

let _lastFraudTime  = null;
let _fraudPollReady = false;

async function initFraudPoller() {
  // Only run on the dashboard (alertList exists there).
  if (!document.getElementById("alertList")) return;

  try {
    const data = await fetchJson("/api/admin/fraud-events/latest");
    // Record the server's current time — toasts will only fire for events
    // that happen AFTER this point, not for historical alerts already shown.
    _lastFraudTime  = data.server_time;
    _fraudPollReady = true;
  } catch {
    // If the init fails (e.g. not logged in yet), polling stays disabled.
  }
}

async function pollFraudAlerts() {
  if (!_fraudPollReady || !_lastFraudTime) return;

  try {
    const data = await fetchJson(
      `/api/admin/fraud-events/latest?since=${encodeURIComponent(_lastFraudTime)}`
    );

    if (data.events && data.events.length > 0) {
      // Show a toast for each new event (newest last so they stack correctly).
      [...data.events].reverse().forEach(showFraudToast);
      flashAlertPanel();
    }

    // Advance the anchor so next poll only catches events after this moment.
    if (data.server_time) {
      _lastFraudTime = data.server_time;
    }
  } catch {
    // Silently skip — a failed poll doesn't break anything.
  }
}

function showFraudToast(event) {
  const container = document.getElementById("toastContainer");
  if (!container) return;

  const el = document.createElement("div");
  el.className = "fraud-toast";
  el.innerHTML = `
    <div class="fraud-toast-header">
      <i class="bi bi-exclamation-octagon-fill"></i>
      <strong>FRAUD DETECTED</strong>
      <span style="margin-left:auto;font-size:0.75rem;color:#91a0b6;">${new Date().toLocaleTimeString()}</span>
      <button class="fraud-toast-close" onclick="this.closest('.fraud-toast').remove()">×</button>
    </div>
    <div class="fraud-toast-body">
      <div style="font-weight:700;">${escapeHtml(event.event_type)}</div>
      <div style="font-size:0.82rem;color:#b0bcd0;margin-top:3px;">${escapeHtml(event.description)}</div>
      <div style="margin-top:8px;">
        <span class="pill danger">${escapeHtml(event.severity)}</span>
        <span class="pill" style="margin-left:4px;">${escapeHtml(shortText(event.ticket_id || "unknown"))}</span>
      </div>
    </div>
  `;
  container.prepend(el);

  // Two rAF calls ensure the browser has painted the initial state before
  // adding the class, so the CSS transition actually runs.
  requestAnimationFrame(() => {
    requestAnimationFrame(() => el.classList.add("fraud-toast-show"));
  });

  // Auto-dismiss after 8 seconds.
  setTimeout(() => {
    el.classList.remove("fraud-toast-show");
    setTimeout(() => el.remove(), 400);
  }, 8000);

  // Briefly turn the live dot red to signal a threat.
  const dot = document.getElementById("liveDot");
  if (dot) {
    dot.classList.add("live-dot-alert");
    setTimeout(() => dot.classList.remove("live-dot-alert"), 10000);
  }
}

function flashAlertPanel() {
  const panel = document.getElementById("alertList")?.closest(".panel");
  if (!panel) return;
  // Remove first in case a previous flash is still running.
  panel.classList.remove("panel-flash");
  void panel.offsetWidth; // force reflow to restart the animation
  panel.classList.add("panel-flash");
  setTimeout(() => panel.classList.remove("panel-flash"), 1500);
}

document.addEventListener("DOMContentLoaded", () => {
  setupTicketForm();
  setupScannerForm();
  loadDashboard();
  loadTickets();
  loadRecentScansForScanner();
  loadFraudPage();
  loadAiPage();
  loadDatabasePage();
  setInterval(loadDashboard, 30000);

  // Start live fraud poller — init first so we don't replay history as toasts.
  initFraudPoller().then(() => {
    setInterval(pollFraudAlerts, 5000);
  });
});
