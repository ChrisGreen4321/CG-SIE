"use strict";
// All log-derived strings are attacker-controlled: always render through esc().
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const $ = (id) => document.getElementById(id);
const fmtTs = (t) => t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19) : "";
const sev = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;

async function api(path, opts = {}) {
  const tok = localStorage.getItem("cgsie_token");
  const headers = Object.assign({"Content-Type": "application/json"}, tok ? {Authorization: "Bearer " + tok} : {});
  const r = await fetch(path, Object.assign({headers}, opts));
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

function table(el, cols, rows, onClick) {
  el.innerHTML = "<tr>" + cols.map((c) => `<th>${esc(c[0])}</th>`).join("") + "</tr>" +
    rows.map((r, i) => `<tr data-i="${i}" class="${onClick ? "click" : ""}">` +
      cols.map((c) => `<td>${c[1](r)}</td>`).join("") + "</tr>").join("");
  if (onClick) el.querySelectorAll("tr[data-i]").forEach((tr) => tr.addEventListener("click", (e) => onClick(rows[+tr.dataset.i], e)));
}

function bars(el, items, globalMax) {
  globalMax = globalMax || Math.max(1, ...items.map((x) => x[1]));
  el.innerHTML = items.map(([lab, v, part, total]) => { const max = total || globalMax; return `<div class="bar"><div class="lab" title="${esc(lab)}">${esc(lab)}</div>
    <div class="track"><div class="fill" style="width:${(100 * v / max).toFixed(1)}%"></div>${part ? `<div class="fill part" style="width:${(100 * part / max).toFixed(1)}%"></div>` : ""}</div>
    <div class="num">${esc(total ? `${v}${part ? "+" + part : ""}/${total}` : v)}</div></div>`; }).join("") || '<div class="muted">no data</div>';
}

function columnChart(el, points) {
  if (!points.length) { el.innerHTML = '<div class="muted">no events yet</div>'; return; }
  const W = 600, H = 140, TOP = 16, max = Math.max(...points.map((p) => p[1])), bw = W / points.length;
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H + 16}" width="100%">` + points.map((p, i) => {
    const h = Math.max(1, (H - TOP) * p[1] / max);
    return `<rect x="${i * bw + 1}" y="${H - h}" width="${Math.max(1, bw - 2)}" height="${h}" rx="2" fill="var(--accent)"><title>${esc(fmtTs(p[0]))}: ${p[1]}</title></rect>`;
  }).join("") + `<text x="0" y="${H + 12}">${esc(fmtTs(points[0][0]).slice(11, 16))}</text><text x="${W}" y="${H + 12}" text-anchor="end">${esc(fmtTs(points.at(-1)[0]).slice(11, 16))}</text><text x="${W}" y="10" text-anchor="end">max ${max}</text></svg>`;
}

// ---------------- tabs
const loaders = {};
document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("#tabs button, .tab").forEach((x) => x.classList.remove("active"));
  b.classList.add("active"); $(b.dataset.tab).classList.add("active");
  (loaders[b.dataset.tab] || (() => {}))();
}));
$("tokenBtn").addEventListener("click", () => {
  const t = prompt("API token (blank to clear)", localStorage.getItem("cgsie_token") || "");
  if (t === null) return; t ? localStorage.setItem("cgsie_token", t) : localStorage.removeItem("cgsie_token"); loaders.overview();
});

// ---------------- overview
loaders.overview = async () => {
  try {
    const s = await api("/api/stats");
    const cov = await api("/api/capabilities").catch(() => null);
    const a = s.alerts_by_severity || {};
    $("tiles").innerHTML = [
      ["Events stored", s.events_total], ["Ingested (session)", s.ingested], ["Open alerts", (s.alerts_by_status.new || 0) + (s.alerts_by_status.in_progress || 0)],
      ["Critical / High (24h)", `${a.critical || 0} / ${a.high || 0}`], ["Detections loaded", s.rules_loaded],
      ["Market coverage", cov ? cov.score + "%" : "–"],
    ].map(([l, v]) => `<div class="tile"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");
    columnChart($("timeline"), s.events_timeline);
    bars($("datasets"), Object.entries(s.datasets));
    table($("riskTable"), [["Entity", (r) => esc(r[0])], ["Alerts", (r) => esc(r[1])], ["Risk", (r) => esc(r[2])]], s.top_alert_entities,
      (r) => openEntity(r[0]));
    const al = await api("/api/alerts?limit=8");
    table($("latestAlerts"), [["Time", (r) => esc(fmtTs(r.ts))], ["Sev", (r) => sev(r.severity)], ["Title", (r) => esc(r.title)]], al,
      (r) => { document.querySelector('[data-tab=alerts]').click(); showAlert(r.id); });
  } catch (e) { $("tiles").innerHTML = `<div class="card">Error: ${esc(e.message)}</div>`; }
};

function openEntity(ent) {
  const i = (ent || "").indexOf(":"); if (i < 0) return;
  document.querySelector('[data-tab=search]').click();
  $("q").value = `${ent.slice(0, i)}:"${ent.slice(i + 1)}"`; runSearch();
}

// ---------------- search
async function runSearch(ev) {
  if (ev) ev.preventDefault();
  const r = $("range").value, params = new URLSearchParams({q: $("q").value || "*", limit: 300});
  if (r) params.set("earliest", Date.now() / 1000 - +r);
  try {
    const res = await api("/api/search?" + params);
    $("searchMeta").textContent = `${res.count} rows in ${res.took_ms} ms`;
    const out = $("results");
    if (res.type === "events") {
      out.innerHTML = '<div class="card"><table id="evt"></table></div>';
      table($("evt"), [["Time", (e) => esc(fmtTs(e["@timestamp"]))], ["Dataset", (e) => esc(e["event.dataset"])],
        ["Summary", (e) => `<pre>${esc(e.message || "")}</pre><details><summary class="muted">fields</summary><pre>${esc(JSON.stringify(e, null, 1))}</pre></details>`]], res.rows);
    } else if (res.type === "timechart") {
      out.innerHTML = '<div class="card" id="tc"></div>';
      const k = res.columns.at(-1);
      columnChart($("tc"), res.rows.map((x) => [x._time, x[k]]));
    } else {
      out.innerHTML = '<div class="card"><table id="st"></table></div>';
      table($("st"), res.columns.map((c) => [c, (r) => esc(r[c])]), res.rows);
    }
  } catch (e) { $("searchMeta").textContent = "Error: " + e.message; $("results").innerHTML = ""; }
}
$("searchForm").addEventListener("submit", runSearch);
async function loadSaved() {
  const s = await api("/api/saved").catch(() => []);
  $("saved").innerHTML = s.map((x, i) => `<span class="chip" data-i="${i}" title="${esc(x.q)}">${esc(x.name)}</span>`).join("");
  $("saved").querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => { $("q").value = s[+c.dataset.i].q; runSearch(); }));
}
$("saveSearch").addEventListener("click", async () => {
  const name = prompt("Name for this search"); if (!name) return;
  await api("/api/saved", {method: "POST", body: JSON.stringify({name, q: $("q").value})}); loadSaved();
});
loaders.search = loadSaved;

// ---------------- alerts
const selected = new Set();
loaders.alerts = async () => {
  const st = $("alertStatus").value;
  const rows = await api("/api/alerts?limit=300" + (st ? "&status=" + st : ""));
  table($("alertTable"), [
    ["", (r) => `<input type="checkbox" data-id="${r.id}" ${selected.has(r.id) ? "checked" : ""}>`],
    ["#", (r) => esc(r.id)], ["Time", (r) => esc(fmtTs(r.ts))], ["Severity", (r) => sev(r.severity)], ["Risk", (r) => esc(r.risk)],
    ["Title", (r) => esc(r.title)], ["Entity", (r) => esc(r.entity)], ["ATT&CK", (r) => esc((r.mitre || []).join(", "))],
    ["Status", (r) => esc(r.status)], ["Case", (r) => esc(r.case_id || "")]], rows,
    (r, e) => { if (e.target.type !== "checkbox") showAlert(r.id); });
  $("alertTable").querySelectorAll("input[type=checkbox]").forEach((c) => c.addEventListener("change", () => {
    c.checked ? selected.add(+c.dataset.id) : selected.delete(+c.dataset.id); }));
};
$("alertStatus").addEventListener("change", loaders.alerts);
$("caseBtn").addEventListener("click", async () => {
  if (!selected.size) return alert("Select alerts first");
  const title = prompt("Case title"); if (!title) return;
  await api("/api/cases", {method: "POST", body: JSON.stringify({title, alert_ids: [...selected]})});
  selected.clear(); loaders.alerts();
});
async function showAlert(id) {
  const a = await api("/api/alerts/" + id), d = $("alertDetail");
  d.classList.remove("hidden");
  d.innerHTML = `<h3>Alert #${esc(a.id)} — ${esc(a.title)}</h3>
    <div class="row">${sev(a.severity)} <span>risk ${esc(a.risk)}</span> <span class="muted">${esc(a.entity)}</span>
    ${["in_progress", "closed", "false_positive"].map((s) => `<button class="ghost" data-s="${s}">${s.replace("_", " ")}</button>`).join("")}</div>
    <pre>${esc(JSON.stringify(a.details, null, 2))}</pre><h3>Events</h3>
    ${a.events.map((e) => `<pre>${esc(fmtTs(e["@timestamp"]))}  ${esc(e.raw || e.message || JSON.stringify(e))}</pre>`).join("")}`;
  d.querySelectorAll("button[data-s]").forEach((b) => b.addEventListener("click", async () => {
    await api("/api/alerts/" + id, {method: "POST", body: JSON.stringify({status: b.dataset.s})}); loaders.alerts(); showAlert(id); }));
  d.scrollIntoView({behavior: "smooth"});
}

// ---------------- rules
let allRules = [];
function renderRules() {
  const f = $("ruleFilter").value.toLowerCase();
  const rows = allRules.filter((r) => !f || JSON.stringify(r).toLowerCase().includes(f)).slice(0, 500);
  table($("ruleTable"), [["Enabled", (r) => `<input type="checkbox" data-id="${esc(r.id)}" ${r.enabled ? "checked" : ""}>`],
    ["Title", (r) => esc(r.title)], ["Level", (r) => sev(r.level)], ["Type", (r) => esc(r.type)],
    ["ATT&CK", (r) => esc((r.mitre || []).join(", "))], ["Source", (r) => `<span class="muted">${esc(r.source)}</span>`]], rows);
  $("ruleTable").querySelectorAll("input[type=checkbox]").forEach((c) => c.addEventListener("change", () =>
    api(`/api/rules/${encodeURIComponent(c.dataset.id)}/${c.checked ? "enable" : "disable"}`, {method: "POST"})));
}
loaders.rules = async () => {
  const r = await api("/api/rules"); allRules = r.rules;
  $("ruleMeta").textContent = `${r.rules.length} detections loaded · ${r.skipped_unsupported} skipped (unsupported log source) · ${r.errors.length} errors`;
  renderRules();
};
$("ruleFilter").addEventListener("input", renderRules);

// ---------------- ATT&CK
loaders.attack = async () => {
  const a = await api("/api/attack");
  $("attackMeta").textContent = a.techniques_known ? `${a.techniques_covered} techniques covered of ${a.techniques_known} known`
    : `${a.techniques_covered} techniques covered (run a market cycle to download the ATT&CK matrix for percentages)`;
  const tac = Object.entries(a.by_tactic);
  $("attackGrid").innerHTML = tac.length ? tac.map(([t, d]) => `<div class="t"><b>${esc(t)}</b><div class="muted">${d.covered}/${d.total}</div>
     <div class="track" style="height:8px;background:var(--line);border-radius:4px"><div style="height:8px;border-radius:4px;background:var(--accent);width:${(100 * d.covered / Math.max(1, d.total)).toFixed(0)}%"></div></div></div>`).join("")
    : Object.entries(a.covered).map(([t, rules]) => `<div class="t"><b>${esc(t)}</b><div class="muted">${esc(rules.length)} rule(s)</div></div>`).join("");
};

// ---------------- market
loaders.market = async () => {
  const [cov, rep, props] = await Promise.all([api("/api/capabilities"), api("/api/market/report"), api("/api/market/proposals")]);
  $("coverageTiles").innerHTML = [["Market coverage", cov.score + "%"], ["Implemented", cov.implemented], ["Partial", cov.partial], ["Missing", cov.missing]]
    .map(([l, v]) => `<div class="tile"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");
  $("marketMeta").textContent = rep.started ? `Last cycle ${fmtTs(rep.started)} UTC · ${rep.signals.items} market items scored` : (rep.message || "");
  bars($("catBars"), Object.entries(cov.by_category).map(([c, d]) => [c, d.implemented, d.partial, d.implemented + d.partial + d.missing]));
  $("actions").innerHTML = (rep.actions || []).map((a) => `<li>${esc(a.action)}: <b>${esc(a.result)}</b> ${esc(a.capability || "")} ${esc(a.reason || a.error || a.artifact || "")}</li>`).join("") || "<li class='muted'>none yet</li>";
  table($("proposals"), [["Plugin", (p) => esc(p.name)], ["Capability", (p) => esc(p.capability)], ["Tests", (p) => p.tests_passed ? "passed" : "failed"],
    ["Summary", (p) => esc(p.summary)], ["", (p) => p.enabled ? "enabled" : `<button data-n="${esc(p.name)}">Approve</button>`]], props);
  $("proposals").querySelectorAll("button[data-n]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Enable this generated code inside your SIEM? Review plugins/proposed/" + b.dataset.n + "/plugin.py first.")) return;
    const r = await api("/api/market/approve/" + b.dataset.n, {method: "POST"}); alert(r.note); loaders.market(); }));
  table($("capTable"), [["Priority", (r) => esc(r.priority)], ["Capability", (r) => `${esc(r.name)}<div class="muted">${esc(r.id)}</div>`],
    ["Category", (r) => esc(r.category)], ["Status", (r) => `<span class="st-${esc(r.status)}">${esc(r.status)}</span>`],
    ["Market prevalence", (r) => esc(Math.round((r.prevalence || 0) * 100) + "%")], ["Momentum", (r) => esc(r.momentum)],
    ["Strategy", (r) => esc(r.strategy)], ["Provided by", (r) => `<span class="muted">${esc(r.providers.join(", "))}</span>`]], cov.capabilities);
};
$("runMarket").addEventListener("click", async () => {
  $("runMarket").disabled = true; $("marketMeta").textContent = "Running market cycle… (fetches sources, may take a few minutes)";
  try { await api("/api/market/run", {method: "POST"}); } catch (e) { alert(e.message); }
  $("runMarket").disabled = false; loaders.market();
});

loaders.overview();
setInterval(() => { if ($("overview").classList.contains("active")) loaders.overview(); }, 15000);
