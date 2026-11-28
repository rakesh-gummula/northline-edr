"use strict";

const $ = id => document.getElementById(id);
const names = {
  Overview: "Security overview",
  Alerts: "Alert queue",
  Hunt: "Event hunt",
  Fleet: "Endpoint fleet",
  Rules: "Detection rules",
  Audit: "Audit trail"
};
const descriptions = {
  Overview: "Endpoint activity and detections across your workspace.",
  Alerts: "Review detections, examine evidence, and record response decisions.",
  Hunt: "Search normalized events or follow a process across endpoint records.",
  Fleet: "Inspect endpoint check-ins, collection status, and offline queues.",
  Rules: "Review the conditions and first investigation step for each detection.",
  Audit: "Review credential changes, analyst decisions, and endpoint response activity."
};
const paths = {
  Overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  Alerts: "M12 3 2 20h20L12 3z M12 9v5 M12 17h.01",
  Hunt: "M16 16l5 5 M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0",
  Fleet: "M3 4h18v13H3z M8 21h8 M12 17v4",
  Rules: "M4 5h16 M4 12h16 M4 19h16 M8 3v4 M15 10v4 M9 17v4",
  Audit: "M5 3h14v18H5z M8 8h8 M8 12h8 M8 16h5",
  Refresh: "M20 5v5h-5 M20 10a8 8 0 1 0 0 6",
  Activity: "M1 12h5l3-8 5 16 3-8h6",
  High: "M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6z M12 7v6 M12 16h.01"
};
let key = "",
  me = null,
  page = "Overview",
  filters = {},
  cursors = [],
  next = null,
  lastItems = [],
  revision = 0,
  detailVersion = 0;
const num = n => new Intl.NumberFormat().format(n);
const when = ts => ts ? new Date(ts * 1000).toLocaleString([], {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit"
}) : "Never";
function node(tag, cls, value) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (value != null) e.textContent = String(value);
  return e;
}
function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  s.setAttribute("class", "ico");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", paths[name]);
  s.append(p);
  return s;
}
function btn(label, fn, cls = "btn") {
  const b = node("button", cls, label);
  b.type = "button";
  b.addEventListener("click", fn);
  return b;
}
function badge(text) {
  return node("span", "badge " + text, text);
}
function mono(text) {
  return node("span", "mono", text);
}
function status(text, fail = false) {
  $("connection").textContent = text;
  $("connection").classList.toggle("error", fail);
}
async function api(route, body) {
  const r = await fetch("/api/" + route, {
    method: body ? "POST" : "GET",
    headers: {
      "Authorization": "Bearer " + key,
      ...(body ? {
        "Content-Type": "application/json"
      } : {})
    },
    ...(body ? {
      body: JSON.stringify(body)
    } : {})
  });
  const data = await r.json();
  if (!r.ok) {
    if (r.status === 401 && me) signout();
    throw new Error(data.error || "Request failed");
  }
  return data;
}
function signout() {
  key = "";
  me = null;
  revision++;
  detailVersion++;
  $("drawer").close();
  $("key").value = "";
  $("detail").replaceChildren();
  $("view").replaceChildren();
  $("shell").hidden = true;
  $("login").hidden = false;
  $("loginMessage").textContent = "";
  lastItems = [];
  $("key").focus();
}
$("logout").onclick = signout;
$("loginForm").onsubmit = async e => {
  e.preventDefault();
  key = $("key").value.trim();
  try {
    me = await api("me");
    $("key").value = "";
    $("login").hidden = true;
    $("shell").hidden = false;
    $("username").textContent = me.name;
    $("role").textContent = me.role;
    $("avatar").textContent = me.name.slice(0, 2).toUpperCase();
    goto("Overview");
  } catch (err) {
    $("loginMessage").textContent = err.message;
  }
};
$("close").onclick = () => $("drawer").close();
$("drawer").addEventListener("close", () => {
  detailVersion++;
});
function goto(name, q = {}) {
  page = name;
  filters = q;
  cursors = [];
  next = null;
  $("drawer").close();
  $("nav").replaceChildren();
  Object.keys(names).forEach((n, i) => {
    if (i === 0 || i === 4) $("nav").append(node("div", "navlabel", i === 0 ? "Workspace" : "Operations"));
    const b = btn(n, () => goto(n), "navitem" + (n === page ? " active" : ""));
    b.prepend(icon(n));
    if (n === page) b.setAttribute("aria-current", "page");
    $("nav").append(b);
  });
  $("crumb").textContent = page;
  load();
}
function title() {
  const t = $("pageTitle").content.firstElementChild.cloneNode(true);
  t.querySelector("h1").textContent = names[page];
  t.querySelector("p").textContent = descriptions[page];
  const b = btn("Refresh", load);
  b.prepend(icon("Refresh"));
  t.querySelector(".tools").append(b);
  return t;
}
function panel(title, extra) {
  const p = node("section", "panel"),
    h = node("div", "panelhead");
  h.append(node("h2", "", title));
  if (extra) h.append(extra);
  p.append(h);
  return p;
}
function table(headers, data) {
  const wrap = node("div", "scroll"),
    el = node("table"),
    head = node("thead"),
    tr = node("tr");
  headers.forEach(h => tr.append(node("th", "", h)));
  head.append(tr);
  el.append(head);
  const body = node("tbody");
  data.forEach(cells => {
    const row = node("tr");
    cells.forEach(c => {
      const td = node("td");
      if (c instanceof Node) td.append(c);else td.textContent = String(c ?? "—");
      row.append(td);
    });
    body.append(row);
  });
  el.append(body);
  wrap.append(el);
  if (!data.length) wrap.append(node("div", "empty", "No records match this view."));
  return wrap;
}
function alertTable(items) {
  return table(["Detection", "Severity", "Endpoint", "Status", "Created"], items.map(a => [btn(a.title, () => showAlert(a.id), "alertname"), badge(a.severity), mono(a.host), badge(a.status), when(a.created)]));
}
function dot(online) {
  return node("span", "dot" + (online ? "" : " offline"), online ? "Online" : "Offline");
}
function metrics(s) {
  const m = node("div", "metrics");
  [["Active alerts", s.open, "Open or investigating", "Alerts"], ["High severity", s.high, "Active detections", "High"], ["Endpoints online", s.online + " / " + s.hosts, "Seen in the last 3 minutes", "Fleet"], ["Events collected", num(s.events), "Current and prior 23 hours", "Activity"]].forEach(([label, v, n, i]) => {
    const c = node("div", "metric"),
      line = node("div", "line", label);
    line.append(icon(i));
    c.append(line, node("strong", "", v), node("small", "", n));
    m.append(c);
  });
  return m;
}
function chart(canvas, hours) {
  const width = canvas.clientWidth,
    height = 151;
  if (!width) return;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const c = canvas.getContext("2d");
  c.scale(ratio, ratio);
  const left = 30,
    right = 12,
    top = 13,
    bottom = 26,
    w = width - left - right,
    h = height - top - bottom;
  const max = Math.max(4, Math.ceil(Math.max(...hours.map(x => x.count)) / 4) * 4);
  c.font = "10px 'Segoe UI', sans-serif";
  c.fillStyle = "#5e7164";
  c.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = top + h * i / 4;
    c.strokeStyle = "#e7ede8";
    c.beginPath();
    c.moveTo(left, y);
    c.lineTo(width - right, y);
    c.stroke();
    c.fillText(String(max - max * i / 4), 2, y + 3);
  }
  const coords = hours.map((r, i) => [left + w * i / 23, top + h - h * r.count / max]);
  const gradient = c.createLinearGradient(0, top, 0, height);
  gradient.addColorStop(0, "#b3dbbd");
  gradient.addColorStop(1, "#f4faf5");
  c.fillStyle = gradient;
  c.beginPath();
  c.moveTo(left, top + h);
  coords.forEach(p => c.lineTo(...p));
  c.lineTo(left + w, top + h);
  c.closePath();
  c.fill();
  c.beginPath();
  coords.forEach((p, i) => i ? c.lineTo(...p) : c.moveTo(...p));
  c.strokeStyle = "#438b62";
  c.lineWidth = 2.2;
  c.stroke();
  [0, 6, 12, 18, 23].forEach(i => {
    c.textAlign = i === 0 ? "left" : i === 23 ? "right" : "center";
    c.fillText(new Date(hours[i].ts * 1000).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false
    }), coords[i][0], height - 6);
  });
}
let observer = null;
function overview(s, hosts, alerts) {
  const frag = document.createDocumentFragment();
  frag.append(metrics(s));
  const mid = node("div", "mid"),
    p = panel("Event volume", node("small", "muted", "Hourly · last 24 h"));
  const box = node("div", "chartbox"),
    cv = node("canvas", "chart");
  cv.setAttribute("role", "img");
  cv.setAttribute("aria-label", "Hourly event counts: " + s.hours.map(x => x.count).join(", "));
  box.append(cv);
  p.append(box);
  const f = panel("Endpoint health", btn("View fleet →", () => goto("Fleet"), "textbtn"));
  hosts.slice(0, 4).forEach(r => {
    const b = btn("", () => showHost(r), "hostrow");
    b.append(node("strong", "", r.host), dot(r.online));
    f.append(b);
  });
  if (!hosts.length) f.append(node("div", "empty", "No endpoints enrolled."));
  mid.append(p, f);
  frag.append(mid);
  const a = panel("Recent detections", btn("View queue →", () => goto("Alerts"), "textbtn"));
  a.append(alertTable(alerts));
  frag.append(a);
  observer = new ResizeObserver(() => chart(cv, s.hours));
  observer.observe(cv);
  return frag;
}
function label(name, control) {
  const e = node("label", "", name);
  e.append(control);
  return e;
}
function select(options, initial, any) {
  const e = node("select");
  if (any) e.append(new Option(any, ""));
  options.forEach(v => e.append(new Option(v, v)));
  e.value = initial || "";
  return e;
}
function filterBar(hosts) {
  const f = node("form", "filters"),
    controls = {};
  function add(k, n, c) {
    controls[k] = c;
    f.append(label(n, c));
  }
  if (page === "Hunt") {
    const input = node("input");
    input.placeholder = "Image, account, domain…";
    input.value = filters.search || "";
    add("search", "Search fields", input);
    add("channel", "Channel", select(["sysmon", "security", "defender"], filters.channel, "All channels"));
  }
  if (page === "Alerts") {
    add("status", "Status", select(["open", "investigating", "closed"], filters.status, "All statuses"));
    add("severity", "Severity", select(["high", "medium"], filters.severity, "All severities"));
  }
  add("host", "Endpoint", select(hosts.map(h => h.host), filters.host, "All endpoints"));
  const apply = node("button", "primary", "Apply");
  apply.type = "submit";
  f.append(apply);
  if (Object.keys(filters).length) f.append(btn("Clear", () => goto(page, {})));
  f.onsubmit = ev => {
    ev.preventDefault();
    const q = {};
    for (const [k, v] of Object.entries(controls)) if (v.value.trim()) q[k] = v.value.trim();
    goto(page, q);
  };
  return f;
}
function pager() {
  const el = node("div", "pager");
  if (cursors.length) el.append(btn("← Previous", () => {
    cursors.pop();
    load();
  }));
  if (next) el.append(btn("Next page →", () => {
    cursors.push(next);
    load();
  }));
  return el;
}
function exportJSON() {
  const blob = new Blob([lastItems.map(r => JSON.stringify(r)).join("\n") + "\n"], {
    type: "application/x-ndjson"
  });
  const a = node("a");
  a.href = URL.createObjectURL(blob);
  a.download = "northline-events.jsonl";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
function fieldList(fields) {
  const d = node("dl", "fields");
  for (const [key, value] of Object.entries(fields)) {
    d.append(node("dt", "", key), node("dd", "", typeof value === "object" ? JSON.stringify(value) : value));
  }
  return d;
}
function openDrawer(type, heading) {
  $("drawerType").textContent = type;
  $("detail").replaceChildren();
  const h = node("h2", "", heading);
  h.id = "drawerTitle";
  $("detail").append(h);
  if (!$("drawer").open) $("drawer").showModal();
  return $("detail");
}
function showHost(host) {
  detailVersion++;
  const d = openDrawer("Endpoint", host.host);
  d.append(dot(host.online), node("h3", "", "Agent health"), fieldList({
    "Last seen": when(host.last_seen),
    "Agent version": host.health.agent_version || "Unknown",
    "Pending events": host.health.pending ?? "Unknown",
    "Quick scans": host.health.allow_scan ? "Enabled" : "Disabled"
  }), node("h3", "", "Event channels"), fieldList(host.health.sources || {}), btn("Hunt endpoint events", () => goto("Hunt", {
    host: host.host
  })));
}
function showEvent(row) {
  detailVersion++;
  const d = openDrawer("Event evidence", row.channel + " · " + row.code);
  d.append(fieldList({
    "Endpoint": row.host,
    "Event time": when(row.ts),
    "Windows record": row.record,
    ...row.fields
  }));
  if (row.fields.ProcessGuid) d.append(btn("Follow process and children", () => goto("Hunt", {
    host: row.host,
    process: row.fields.ProcessGuid
  })));
}
function eventTable(items) {
  return table(["Event", "Time", "Endpoint", "Observed value"], items.map(r => [btn(r.channel + " · " + r.code, () => showEvent(r), "alertname"), when(r.ts), mono(r.host), (r.fields.Image || r.fields.ThreatName || r.fields.TargetUserName || r.fields.TargetObject || Object.values(r.fields)[0] || "—").slice(0, 85)]));
}
async function load() {
  if (!me) return;
  const rev = ++revision;
  const render = node("div");
  render.append(title());
  $("flash").textContent = "";
  try {
    if (page === "Overview") {
      const [s, h, a] = await Promise.all([api("summary"), api("hosts"), api("alerts?limit=7")]);
      if (rev !== revision) return;
      if (observer) observer.disconnect();
      render.append(overview(s, h.items, a.items));
    } else if (page === "Fleet") {
      const h = await api("hosts");
      const p = panel("Enrolled endpoints", node("small", "muted", num(h.items.length) + " total"));
      p.append(table(["Endpoint", "Connection", "Last seen", "Agent version", "Outbox"], h.items.map(r => [btn(r.host, () => showHost(r), "alertname"), dot(r.online), when(r.last_seen), r.health.agent_version || "—", r.health.pending ?? "—"])));
      render.append(p);
    } else if (page === "Rules") {
      const r = await api("rules"),
        g = node("div", "rulegrid");
      r.items.forEach(x => {
        const c = node("article", "panel rulecard");
        c.append(mono(x.id), document.createTextNode("  "), badge(x.severity), node("h3", "", x.title), node("p", "", x.guidance));
        g.append(c);
      });
      render.append(g);
    } else {
      const route = {
          Alerts: "alerts",
          Hunt: "events",
          Audit: "audit"
        }[page],
        q = new URLSearchParams(filters);
      if (cursors.length) q.set("before", cursors[cursors.length - 1]);
      q.set("limit", "35");
      const [r, h] = await Promise.all([api(route + "?" + q), page === "Audit" ? Promise.resolve({
        items: []
      }) : api("hosts")]);
      if (rev !== revision) return;
      next = r.next;
      lastItems = r.items;
      if (page !== "Audit") render.append(filterBar(h.items));
      if (filters.process) render.append(node("p", "hint", "Process and direct children · " + filters.process));
      const p = panel({
        Hunt: "Event timeline",
        Alerts: "Detections",
        Audit: "Recorded actions"
      }[page], page === "Hunt" && r.items.length ? btn("Export page · JSONL", exportJSON) : null);
      if (page === "Alerts") p.append(alertTable(r.items));else if (page === "Hunt") p.append(eventTable(r.items));else p.append(table(["Time", "Actor", "Operation", "Target", "Detail"], r.items.map(x => [when(x.at), x.actor, x.operation, x.target, x.detail || "—"])));
      p.append(pager());
      render.append(p);
    }
    if (rev !== revision) return;
    $("view").replaceChildren(render);
    status("Connected");
  } catch (err) {
    if (rev === revision) {
      $("flash").textContent = err.message;
      status("Refresh failed", true);
    }
  }
}
function formAlert(a, action) {
  const f = node("form", "stack");
  let s;
  const note = node("textarea");
  note.rows = 2;
  note.required = true;
  note.maxLength = action ? 500 : 1000;
  if (action) {
    s = select(["defender_status", "defender_quick_scan"], "defender_status");
    s.options[0].text = "Collect Defender status";
    s.options[1].text = "Run Defender quick scan";
    note.minLength = 5;
    f.append(label("Action", s), label("Reason", note));
  } else {
    s = select(["open", "investigating", "closed"], a.status);
    f.append(label("Alert status", s), label("Investigation note", note));
  }
  const b = node("button", "primary", action ? "Request endpoint action" : "Save triage");
  const error = node("div", "err");
  error.setAttribute("role", "status");
  f.append(b, error);
  f.onsubmit = async e => {
    e.preventDefault();
    b.disabled = true;
    try {
      await api("alerts/" + a.id + "/" + (action ? "actions" : "triage"), action ? {
        kind: s.value,
        reason: note.value
      } : {
        status: s.value,
        expected_status: a.status,
        note: note.value
      });
      await showAlert(a.id);
      load();
    } catch (err) {
      error.textContent = err.message;
      b.disabled = false;
    }
  };
  return f;
}
async function showAlert(id) {
  const v = ++detailVersion;
  const d = openDrawer("Alert " + id, "Loading alert…");
  try {
    const a = await api("alerts/" + id);
    if (v !== detailVersion || !$("drawer").open) return;
    d.replaceChildren();
    const h = node("h2", "", a.title);
    h.id = "drawerTitle";
    const meta = node("div", "detailmeta");
    meta.append(badge(a.severity), badge(a.status), mono(a.rule));
    d.append(meta, h, node("div", "hint", a.host + " · " + when(a.created)), node("p", "", a.guidance), btn("Hunt endpoint events", () => goto("Hunt", {
      host: a.host
    })), node("h3", "", "Evidence (" + a.evidence_count + ")"));
    if (a.indicator) d.append(fieldList({
      "Indicator type": a.indicator.type,
      "Matched value": a.indicator.value
    }));
    a.evidence.forEach(r => {
      const box = node("details", "record"),
        summary = node("summary", "", r.channel + " · " + r.code + " · " + when(r.ts));
      box.append(summary, fieldList({
        "Windows record": r.record,
        ...r.fields
      }));
      if (r.fields.ProcessGuid) box.append(btn("Follow process and children", () => goto("Hunt", {
        host: a.host,
        process: r.fields.ProcessGuid
      })));
      d.append(box);
    });
    if (a.evidence_count > a.evidence.length) d.append(node("p", "hint", "Showing the latest 100 evidence records."));
    d.append(node("h3", "", "Investigation"));
    a.notes.forEach(n => {
      const r = node("article", "record");
      r.append(node("strong", "", n.actor), node("small", "hint", " · " + when(n.at)), node("p", "", n.body));
      d.append(r);
    });
    if (me.role !== "viewer") d.append(formAlert(a, false));
    d.append(node("h3", "", "Endpoint response"), btn("Refresh action status", () => showAlert(id)));
    a.actions.forEach(x => {
      const r = node("article", "record");
      r.append(badge(x.state), node("p", "", x.kind + " · " + x.actor + " · " + when(x.updated)), node("p", "", x.reason));
      if (x.result) r.append(node("p", "", x.result));
      d.append(r);
    });
    if (!a.actions.length) d.append(node("p", "hint", "No endpoint actions requested."));
    if (me.role === "responder" && a.status !== "closed") d.append(formAlert(a, true));
  } catch (err) {
    if (v === detailVersion) d.append(node("p", "err", err.message));
  }
}
setInterval(() => {
  if (me && page === "Overview" && !document.hidden && !$("drawer").open) load();
}, 45000);
