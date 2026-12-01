const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
const byId = (id) => document.getElementById(id);
let monitors = [];
let selectedMonitorId = "";
let toastTimer;

function showToast(message) {
  const toast = byId("toast");
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add("is-visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("is-visible"), 4000);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    credentials: "same-origin",
    headers: {
      "X-CSRF-Token": csrfToken,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
  });
  const payload = response.headers.get("content-type")?.includes("application/json")
    ? await response.json()
    : {};
  if (response.status === 401) {
    window.location.assign("/login");
    throw new Error("Your session expired. Please sign in again.");
  }
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
  return payload;
}

function formatTime(value) {
  if (!value) return "Waiting for first check";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function statusPill(status) {
  const pill = document.createElement("span");
  pill.className = `status-pill status-${status}`;
  const dot = document.createElement("i");
  const label = document.createElement("span");
  label.textContent = status;
  pill.append(dot, label);
  return pill;
}

function updateMonitorCounts(items) {
  byId("total-monitors").textContent = items.length;
  byId("up-monitors").textContent = items.filter((item) => item.status === "up").length;
  byId("down-monitors").textContent = items.filter((item) => item.status === "down").length;
}

async function loadDashboard() {
  try {
    const [items, incidents] = await Promise.all([
      api("/api/monitors"),
      api("/api/incidents"),
    ]);
    const down = items.filter((item) => item.status === "down").length;
    const unknown = items.filter((item) => item.status === "unknown").length;
    const openIncidents = incidents.filter((incident) => incident.status === "open").length;
    updateMonitorCounts(items);
    byId("open-incidents").textContent = openIncidents;

    const banner = document.querySelector(".health-banner");
    banner.classList.toggle("is-down", down > 0);
    byId("health-symbol").textContent = down ? "!" : "✓";
    if (!items.length) {
      byId("overall-status").textContent = "Add your first website monitor";
      byId("overall-caption").textContent = "Your dashboard is ready when you are.";
    } else if (down) {
      byId("overall-status").textContent = `${down} website${down === 1 ? "" : "s"} need attention`;
      byId("overall-caption").textContent = "Review the open incidents for details.";
    } else if (unknown) {
      byId("overall-status").textContent = "Waiting for the first check";
      byId("overall-caption").textContent = "The monitoring worker will check your websites shortly.";
    } else {
      byId("overall-status").textContent = "All monitored websites are operational";
      byId("overall-caption").textContent = "Your latest checks are looking good.";
    }
    byId("last-refresh").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (error) {
    showToast(error.message);
  }
}

function renderChart(checks) {
  const points = checks.slice().reverse().filter((check) => check.response_time_ms != null);
  const line = byId("response-line");
  const empty = byId("chart-empty");
  line.setAttribute("points", "");
  if (!points.length) {
    byId("average-response").textContent = "—";
    empty.hidden = false;
    return;
  }
  empty.hidden = true;
  const width = 588;
  const height = 165;
  const max = Math.max(100, ...points.map((check) => check.response_time_ms));
  const coords = points.map((check, index) => {
    const x = 42 + (points.length === 1 ? width / 2 : (index / (points.length - 1)) * width);
    const y = 185 - (Math.min(check.response_time_ms, max) / max) * height;
    return `${x},${y}`;
  });
  line.setAttribute("points", coords.join(" "));
  line.setAttribute("aria-label", `${points.length} response-time samples`);
  const average = points.reduce((sum, check) => sum + check.response_time_ms, 0) / points.length;
  byId("average-response").textContent = Math.round(average);
  byId("chart-caption").textContent = `${points.length} recent checks · newest at the right`;
}

async function loadChecks(monitorId) {
  if (!monitorId) {
    renderChart([]);
    return;
  }
  const checks = await api(`/api/monitors/${monitorId}/checks?limit=60`);
  renderChart(checks);
}

async function selectMonitor(monitorId) {
  selectedMonitorId = String(monitorId || "");
  const select = byId("chart-monitor");
  if (select) select.value = selectedMonitorId;
  document.querySelectorAll("#monitor-rows tr").forEach((row) => {
    row.classList.toggle("selected-row", row.dataset.monitorId === selectedMonitorId);
  });
  try {
    await loadChecks(selectedMonitorId);
  } catch (error) {
    showToast(error.message);
  }
}

function renderMonitors(items) {
  const rows = byId("monitor-rows");
  const empty = byId("monitor-empty");
  rows.replaceChildren();
  empty.hidden = items.length > 0;
  const select = byId("chart-monitor");
  select.replaceChildren();
  if (!items.length) {
    const option = document.createElement("option");
    option.value = "";
    option.textContent = "No monitors";
    select.append(option);
    select.disabled = true;
    selectMonitor("");
    return;
  }

  select.disabled = false;
  for (const monitor of items) {
    const option = document.createElement("option");
    option.value = monitor.id;
    option.textContent = monitor.name;
    select.append(option);

    const row = document.createElement("tr");
    row.dataset.monitorId = monitor.id;
    row.tabIndex = 0;
    row.setAttribute("aria-label", `View response time for ${monitor.name}`);
    row.addEventListener("click", () => selectMonitor(monitor.id));
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectMonitor(monitor.id);
      }
    });

    const site = document.createElement("td");
    const name = document.createElement("strong");
    name.className = "monitor-name";
    name.textContent = monitor.name;
    const url = document.createElement("span");
    url.className = "monitor-url";
    url.textContent = monitor.url;
    site.append(name, url);

    const status = document.createElement("td");
    status.append(statusPill(monitor.status));
    const response = document.createElement("td");
    response.textContent = monitor.response_time_ms == null
      ? "—"
      : `${Math.round(monitor.response_time_ms)} ms`;
    const interval = document.createElement("td");
    interval.textContent = `${monitor.interval_seconds}s`;
    const checked = document.createElement("td");
    checked.textContent = formatTime(monitor.last_checked_at);
    const actions = document.createElement("td");
    actions.className = "row-actions";
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "icon-button";
    remove.textContent = "×";
    remove.title = `Delete ${monitor.name}`;
    remove.setAttribute("aria-label", `Delete ${monitor.name}`);
    remove.addEventListener("click", async (event) => {
      event.stopPropagation();
      if (!window.confirm(`Delete "${monitor.name}" and its history?`)) return;
      try {
        await api(`/api/monitors/${monitor.id}`, { method: "DELETE" });
        showToast("Monitor deleted.");
        await loadMonitorPage();
      } catch (error) {
        showToast(error.message);
      }
    });
    actions.append(remove);
    row.append(site, status, response, interval, checked, actions);
    rows.append(row);
  }

  if (!items.some((item) => String(item.id) === selectedMonitorId)) {
    selectedMonitorId = String(items[0].id);
  }
  select.value = selectedMonitorId;
  rows.querySelector(`[data-monitor-id="${selectedMonitorId}"]`)?.classList.add("selected-row");
  loadChecks(selectedMonitorId).catch((error) => showToast(error.message));
}

async function loadMonitorPage() {
  try {
    monitors = await api("/api/monitors");
    renderMonitors(monitors);
  } catch (error) {
    showToast(error.message);
  }
}

function renderIncidents(incidents) {
  const list = byId("incident-list");
  const filter = byId("incident-filter").value;
  const visible = incidents.filter((incident) => filter === "all" || incident.status === filter);
  list.replaceChildren();
  byId("incident-empty").hidden = visible.length > 0;

  for (const incident of visible) {
    const row = document.createElement("article");
    row.className = "incident-row incident-page-row";
    const mark = document.createElement("span");
    mark.className = incident.status === "open" ? "incident-mark is-open" : "incident-mark";
    mark.textContent = incident.status === "open" ? "!" : "✓";

    const detail = document.createElement("div");
    detail.className = "incident-detail";
    const title = document.createElement("strong");
    title.textContent = incident.monitor_name;
    const description = document.createElement("span");
    description.textContent = incident.error || (incident.status === "open"
      ? "Website is unreachable"
      : incident.resolution_source === "manual" ? "Resolved manually" : "Website recovered");
    detail.append(title, description);

    const times = document.createElement("div");
    times.className = "incident-times";
    const started = document.createElement("time");
    started.dateTime = incident.started_at;
    started.textContent = `Started ${formatTime(incident.started_at)}`;
    times.append(started);
    if (incident.acknowledged_at) {
      const acknowledged = document.createElement("span");
      acknowledged.className = "incident-acknowledged";
      acknowledged.textContent = "Acknowledged";
      times.append(acknowledged);
    }
    if (incident.resolved_at) {
      const resolved = document.createElement("time");
      resolved.dateTime = incident.resolved_at;
      resolved.textContent = `Resolved ${formatTime(incident.resolved_at)}`;
      times.append(resolved);
    }

    const actions = document.createElement("div");
    actions.className = "incident-actions";
    if (incident.status === "open") {
      if (!incident.acknowledged_at) {
        actions.append(makeIncidentAction(incident.id, "acknowledge", "Acknowledge"));
      }
      actions.append(makeIncidentAction(incident.id, "resolve", "Resolve"));
    } else {
      const badge = document.createElement("span");
      badge.className = "incident-resolved";
      badge.textContent = "Resolved";
      actions.append(badge);
    }
    row.append(mark, detail, times, actions);
    list.append(row);
  }
}

function makeIncidentAction(incidentId, action, label) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = action === "resolve" ? "button button-quiet" : "button button-primary";
  button.textContent = label;
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      await api(`/api/incidents/${incidentId}`, {
        method: "PATCH",
        body: JSON.stringify({ action }),
      });
      showToast(action === "resolve" ? "Incident resolved." : "Incident acknowledged.");
      await loadIncidentsPage();
    } catch (error) {
      showToast(error.message);
      button.disabled = false;
    }
  });
  return button;
}

async function loadIncidentsPage() {
  try {
    renderIncidents(await api("/api/incidents"));
  } catch (error) {
    showToast(error.message);
  }
}

async function loadAlertSettings() {
  const select = byId("alert-monitor");
  try {
    monitors = await api("/api/monitors");
    select.replaceChildren();
    for (const monitor of monitors) {
      const option = document.createElement("option");
      option.value = monitor.id;
      option.textContent = monitor.name;
      select.append(option);
    }
    select.disabled = !monitors.length;
    if (monitors.length) {
      await loadAlert();
    } else {
      byId("webhook-url").value = "";
      byId("webhook-url").disabled = true;
      byId("remove-alert").hidden = true;
      byId("alert-state").textContent = "Add a monitor before configuring alerts.";
    }
  } catch (error) {
    showToast(error.message);
  }
}

async function loadAlert() {
  const monitorId = byId("alert-monitor").value;
  const input = byId("webhook-url");
  const remove = byId("remove-alert");
  const state = byId("alert-state");
  if (!monitorId) {
    input.value = "";
    input.disabled = true;
    remove.hidden = true;
    state.textContent = "Add a monitor before configuring alerts.";
    return;
  }
  input.disabled = false;
  try {
    const alert = await api(`/api/monitors/${monitorId}/alerts`);
    input.value = alert.webhook_url || "";
    remove.hidden = !alert.configured;
    state.textContent = alert.configured
      ? "Webhook saved. It will be notified when this monitor goes down or recovers."
      : "No webhook configured for this monitor.";
  } catch (error) {
    showToast(error.message);
  }
}

const page = document.querySelector(".main-content").dataset.page;

if (page === "dashboard") {
  loadDashboard();
  setInterval(loadDashboard, 30000);
}

if (page === "monitors") {
  const dialog = byId("monitor-dialog");
  byId("open-monitor-form").addEventListener("click", () => dialog.showModal());
  document.querySelectorAll("[data-add-monitor]").forEach((button) => {
    button.addEventListener("click", () => dialog.showModal());
  });
  byId("cancel-monitor").addEventListener("click", () => dialog.close());
  byId("monitor-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('[type="submit"]');
    submit.disabled = true;
    try {
      const created = await api("/api/monitors", {
        method: "POST",
        body: JSON.stringify({
          name: byId("monitor-name").value,
          url: byId("monitor-url").value,
          interval_seconds: Number(byId("monitor-interval").value),
        }),
      });
      form.reset();
      dialog.close();
      selectedMonitorId = String(created.id);
      showToast("Monitor added. Its first check will arrive shortly.");
      await loadMonitorPage();
    } catch (error) {
      showToast(error.message);
    } finally {
      submit.disabled = false;
    }
  });
  byId("chart-monitor").addEventListener("change", (event) => selectMonitor(event.target.value));
  byId("refresh-button").addEventListener("click", loadMonitorPage);
  loadMonitorPage();
  setInterval(loadMonitorPage, 30000);
}

if (page === "incidents") {
  byId("incident-filter").addEventListener("change", loadIncidentsPage);
  byId("refresh-button").addEventListener("click", loadIncidentsPage);
  loadIncidentsPage();
  setInterval(loadIncidentsPage, 30000);
}

if (page === "alerts") {
  byId("alert-monitor").addEventListener("change", loadAlert);
  byId("alert-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const monitorId = byId("alert-monitor").value;
    if (!monitorId) return;
    const state = byId("alert-state");
    state.textContent = "Saving webhook…";
    try {
      await api(`/api/monitors/${monitorId}/alerts`, {
        method: "POST",
        body: JSON.stringify({ webhook_url: byId("webhook-url").value }),
      });
      state.textContent = "Webhook saved. It will be notified when this monitor goes down or recovers.";
      byId("remove-alert").hidden = false;
      showToast("Webhook alert saved.");
    } catch (error) {
      state.textContent = error.message;
      showToast(error.message);
    }
  });
  byId("remove-alert").addEventListener("click", async () => {
    const monitorId = byId("alert-monitor").value;
    if (!monitorId) return;
    try {
      await api(`/api/monitors/${monitorId}/alerts`, { method: "DELETE" });
      byId("webhook-url").value = "";
      byId("remove-alert").hidden = true;
      byId("alert-state").textContent = "Webhook alert removed.";
      showToast("Webhook alert removed.");
    } catch (error) {
      showToast(error.message);
    }
  });
  loadAlertSettings();
}
