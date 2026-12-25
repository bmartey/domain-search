/* Domain Search front end. All data is written with textContent or DOM properties, never as HTML. */
"use strict";
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = String(text); if (cls) e.className = cls; return e; };
const fmt = n => n == null ? "" : Number(n).toLocaleString("en-GB");
const plural = (n, w) => `${fmt(n)} ${w}${n === 1 ? "" : "s"}`;

/* ---------- API ---------- */
async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opts.body); }
  let r, d;
  try { r = await fetch(path, init); } catch { throw new Error("Could not reach the app. Is the container still running?"); }
  try { d = await r.json(); } catch { throw new Error(`The server answered ${r.status}.`); }
  if (!r.ok || d.ok === false) throw new Error(d.error || `The server answered ${r.status}.`);
  return d;
}
let toastTimer;
function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 4200);
}

/* ---------- Views ---------- */
function showView(v) {
  $("#view-search").hidden = v !== "search"; $("#view-watch").hidden = v !== "watch"; $("#view-security").hidden = v !== "security";
  $("#view-beat").hidden = v !== "beat"; $("#view-status").hidden = v !== "status";
  $$(".navbtn").forEach(b => { if (b.dataset.view === v) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); });
  if (v === "watch") loadWatches();
  if (v === "security") renderSecurity();
  if (v === "beat") loadBeats();
  if (v === "status") loadStatus(); else clearTimeout(statusTimer);
}
$$(".navbtn").forEach(b => b.onclick = () => showView(b.dataset.view));

/* ---------- Search state ---------- */
const COLS = [
  { key: "target", label: "Host", cls: "host" },
  { key: "status", label: "Status", cls: "c-status" },
  { key: "grade", label: "Grade", cls: "c-grade c", health: true },
  { key: "issuer", label: "Issuer", cls: "c-issuer" },
  { key: "not_after", label: "Expires", cls: "c-exp r" },
  { key: "validity_days", label: "Duration", cls: "c-dur r" },
  { key: "days_left", label: "Days left", cls: "c-days r" },
  { key: "sources", label: "Found by", cls: "c-found" },
  { key: "sc", label: "ESC", cls: "c-sc c" },
];
const TABS = [
  { id: "all", label: "All", test: () => true },
  { id: "attention", label: "Needs attention", test: r => needsAttention(r) },
  { id: "live", label: "Serving HTTPS", test: r => r.status === "ok" },
  { id: "down", label: "Not serving", test: r => r.status !== "ok" },
];
let data = [], last = null, sortKey = "days_left", sortDir = 1, tab = "all", layout = "table", lastSearch = null;

function needsAttention(r) {
  if (r.status === "ok") return r.expired || r.trusted === false || r.days_left <= 30 || r.grade === "F" || r.grade === "C";
  return r.status === "tls_error";
}
function state(r) {
  if (r.status === "ok") {
    if (r.expired) return ["Expired", "neg"];
    if (r.trusted === false) return ["Untrusted", "neg"];
    if (r.days_left <= 30) return ["Expiring", "warn"];
    return ["Valid", "pos"];
  }
  return [{ no_dns: "No DNS", no_https: "No HTTPS", timeout: "Timeout", tls_error: "TLS error",
            wildcard: "Wildcard", not_checked: "Not checked" }[r.status] || r.status, r.status === "tls_error" ? "neg" : ""];
}
function reason(r) {
  if (r.status === "ok" && r.trusted === false && r.error) return r.error.replace(/^Not trusted:\s*/, "");
  if (r.status !== "ok" && r.error) return r.error;
  return "";
}
const SHORT = { "Common names (DNS)": "DNS", "Searched domain": "Domain", "Added by you": "You",
                "Old certificates (crt.sh)": "Old cert", "Your names (DNS)": "Your names" };
function gradeEl(g) { const s = el("span", g || "–", "grade" + (g ? " g-" + g : "")); s.title = g ? `TLS grade ${g}` : "Not graded"; return s; }

/* ---------- Table ---------- */
function cell(r, col) {
  const td = el("td", null, col.cls);
  const two = (a, b, aCls, bCls) => { td.append(el("div", a, "l1 " + (aCls || ""))); if (b) td.append(el("div", b, "l2 " + (bCls || ""))); };
  switch (col.key) {
    case "target": {
      td.append(el("div", r.target, "l1"));
      const l2 = el("div", null, "l2");
      if (r.ip) { l2.append(el("span", r.ip, "ip")); if (r.private_ip) l2.append(el("span", "internal", "tag")); }
      else l2.append(el("span", "—", "dash"));
      td.append(l2); break;
    }
    case "status": {
      const [t, c] = state(r);
      const l1 = el("div", null, "l1"); l1.append(el("span", t, "chip " + c)); td.append(l1);
      const why = reason(r); if (why) { const l2 = el("div", why, "l2"); l2.title = why; td.append(l2); }
      break;
    }
    case "grade": td.append(r.status === "ok" ? gradeEl(r.grade) : el("span", "—", "dash")); break;
    case "issuer":
      r.issuer ? two(r.issuer, r.issuer_org && r.issuer_org !== r.issuer ? r.issuer_org : "") : td.append(el("span", "—", "dash"));
      break;
    case "not_after":
      if (r.not_after) two(r.not_after, "from " + r.not_before, "num", "num");
      else if (r.ct_not_after) two("—", "logged " + r.ct_not_after, "dash", "num");
      else td.append(el("span", "—", "dash"));
      break;
    case "validity_days":
      r.validity_days != null ? td.append(el("div", fmt(r.validity_days) + " d", "l1 num")) : td.append(el("span", "—", "dash"));
      break;
    case "days_left": {
      if (r.days_left == null) { td.append(el("span", "—", "dash")); break; }
      const bad = r.expired, warn = !bad && r.days_left <= 30;
      const n = el("div", bad ? "\u2212" + fmt(-r.days_left) : fmt(r.days_left), "l1 num days " + (bad ? "v-bad" : warn ? "v-warn" : ""));
      td.append(n);
      if (bad) { n.title = `Expired ${-r.days_left} days ago`; break; }
      const frac = r.validity_days ? Math.max(0, Math.min(1, r.days_left / r.validity_days)) : 0;
      const life = el("div", null, "life" + (warn ? " warn" : "")); const i = el("i"); i.style.width = Math.max(frac * 100, 3) + "%";
      life.append(i); life.title = `${Math.round(frac * 100)}% of its ${r.validity_days}-day life left`; td.append(life); break;
    }
    case "sources": td.append(el("div", (r.sources || []).map(x => SHORT[x] || x).join(", "), "l2")); break;
    case "sc": td.append(scButton(r)); break;
  }
  return td;
}
function sortVal(r, k) {
  const v = r[k];
  if (k === "days_left") return v == null ? 1e9 : (r.expired ? -1e9 + v : v);
  if (k === "status") return state(r)[0];
  if (k === "grade") return v || "Z";
  if (k === "sc") { const s = scState.get(r.target); return s && s.status === "done" ? SEV_ORDER[worstSeverity(hostFindings(r))] ?? 9 : 10; }
  if (Array.isArray(v)) return v.join(",");
  return v == null ? "~" : v;
}
function visibleCols() { return COLS.filter(c => !c.health || (last && last.health)); }
function rows() {
  const q = $("#filter").value.trim().toLowerCase();
  const t = TABS.find(x => x.id === tab);
  return data.filter(t.test)
    .filter(r => !q || [r.target, r.ip, r.issuer, r.issuer_org].join(" ").toLowerCase().includes(q))
    .sort((a, b) => { const x = sortVal(a, sortKey), y = sortVal(b, sortKey); return (x > y ? 1 : x < y ? -1 : 0) * sortDir; });
}
function renderTabs() {
  const box = $("#tabs"); box.replaceChildren();
  for (const t of TABS) {
    const b = el("button", null, "tab"); b.type = "button"; b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", t.id === tab); b.append(el("span", t.label), el("span", data.filter(t.test).length, "n num"));
    b.onclick = () => { tab = t.id; renderTabs(); renderResults(); };
    box.append(b);
  }
}
function renderTable(list, animate) {
  const cols = visibleCols();
  const table = el("table"); const thead = el("thead"); const tr = el("tr");
  for (const c of cols) {
    const th = el("th", null, c.cls.replace("host", "")); th.scope = "col";
    const active = c.key === sortKey;
    if (active) th.setAttribute("aria-sort", sortDir > 0 ? "ascending" : "descending");
    const b = el("button"); b.type = "button"; b.append(el("span", c.label), el("span", active ? (sortDir > 0 ? "↑" : "↓") : "", "sort"));
    b.onclick = () => { sortDir = c.key === sortKey ? -sortDir : 1; sortKey = c.key; renderResults(); };
    th.append(b); tr.append(th);
  }
  thead.append(tr); table.append(thead);
  const tb = el("tbody", null, animate ? "enter" : "");
  list.forEach((r, i) => {
    const row = el("tr", null, "clickable"); row.style.setProperty("--i", i); row.tabIndex = 0;
    row.setAttribute("aria-label", `${r.target}: open details`);
    cols.forEach(c => row.append(cell(r, c)));
    row.onclick = () => openDrawer(r, row);
    row.onkeydown = e => { if (e.target === row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDrawer(r, row); } };
    tb.append(row);
  });
  table.append(tb);
  return table;
}

/* ---------- Calendar ---------- */
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function renderCalendar(list) {
  const live = list.filter(r => r.not_after);
  const today = new Date(); const y0 = today.getUTCFullYear(), m0 = today.getUTCMonth();
  const buckets = [{ title: "Expired", cls: "over", items: [] }];
  for (let i = 0; i < 12; i++) {
    const y = y0 + Math.floor((m0 + i) / 12), m = (m0 + i) % 12;
    buckets.push({ title: `${MONTHS[m]} ${y}`, key: `${y}-${String(m + 1).padStart(2, "0")}`, items: [] });
  }
  const later = { title: "Later", cls: "quiet", items: [] };
  for (const r of live) {
    if (r.expired) { buckets[0].items.push(r); continue; }
    const b = buckets.find(x => x.key === r.not_after.slice(0, 7));
    (b || later).items.push(r);
  }
  buckets.push(later);
  const grid = el("div", null, "cal");
  for (const b of buckets) {
    if (b.cls === "over" && !b.items.length) continue;
    const box = el("section", null, "month " + (b.cls || ""));
    const h = el("h3", b.title); h.append(el("span", b.items.length ? b.items.length : "", "num")); box.append(h);
    if (!b.items.length) { box.append(el("div", "Nothing expires", "none")); grid.append(box); continue; }
    const ul = el("ul");
    b.items.sort((a, c) => a.not_after.localeCompare(c.not_after)).forEach(r => {
      const li = el("li", null, r.expired || r.trusted === false ? "bad" : r.days_left <= 30 ? "warn" : "");
      const btn = el("button"); btn.type = "button";
      btn.title = `${r.target}: expires ${r.not_after}` + (r.issuer ? `, ${r.issuer}` : "");
      const [yy, mm, dd] = r.not_after.split("-").map(Number);
      const label = b.cls === "quiet" ? `${MONTHS[mm - 1]} ${yy}` : b.cls === "over" ? `${dd} ${MONTHS[mm - 1]}` : String(dd);
      btn.append(el("span", label, "d"), el("span", r.target, "h"));
      if (b.cls === "quiet" || b.cls === "over") btn.style.gridTemplateColumns = "64px 1fr";
      btn.onclick = () => openDrawer(r, btn);
      li.append(btn); ul.append(li);
    });
    box.append(ul); grid.append(box);
  }
  return grid;
}

function renderResults(animate) {
  const list = rows();
  const wrap = el("div", null, "scroll"); wrap.tabIndex = 0; wrap.setAttribute("role", "region");
  wrap.setAttribute("aria-label", layout === "table" ? "Hosts table" : "Expiry calendar");
  if (!list.length) { const e = el("div", null, "empty"); e.append(el("strong", "No hosts in this view"), el("span", "Try another tab or clear the filter.")); wrap.append(e); }
  else wrap.append(layout === "table" ? renderTable(list, animate) : renderCalendar(list));
  $("#body").replaceChildren(wrap);
  $("#foot").replaceChildren(el("span", `${list.length} of ${data.length} hosts shown`),
    el("span", layout === "table" ? "Click a host for its certificate details; press ESC for its confirmed security findings."
                                  : "Certificates grouped by the month they expire. Click one for details."));
}
$$(".segbtn[data-layout]").forEach(b => b.onclick = () => {
  layout = b.dataset.layout; $$(".segbtn[data-layout]").forEach(x => x.setAttribute("aria-pressed", x === b)); renderResults();
});

/* ---------- Summary ---------- */
function kpi(label, value, sub, cls, lead) {
  const k = el("div", null, "kpi" + (lead ? " lead" : ""));
  k.append(el("div", label, "label"));
  const v = el("div", null, "value num " + (cls || "")); value instanceof Node ? v.append(value) : v.append(String(value)); k.append(v);
  if (sub) k.append(el("div", sub, "sub"));
  return k;
}
function renderSummary(d) {
  const live = d.results.filter(r => r.status === "ok");
  const valid = live.filter(r => !r.expired);
  const soon = valid.filter(r => r.days_left <= 30 && r.trusted !== false);
  const broken = live.filter(r => r.expired || r.trusted === false);
  const next = [...valid].sort((a, b) => a.days_left - b.days_left)[0];
  const box = $("#kpis"); box.replaceChildren();
  if (next) {
    const v = document.createDocumentFragment(); v.append(fmt(next.days_left)); v.append(el("small", next.days_left === 1 ? "day" : "days"));
    box.append(kpi("Next to expire", v, `${next.target} · ${next.not_after}`, next.days_left <= 30 ? "v-warn" : "", true));
  } else box.append(kpi("Next to expire", "—", "No live certificates found", "v-dim", true));
  box.append(kpi("Hosts found", fmt(d.total_found), d.truncated ? `First ${d.results.length} checked` : "From logs, DNS and your list"));
  let gsub = `${fmt(d.results.length - live.length)} not serving`;
  if (d.health) {
    const g = {}; live.forEach(r => { if (r.grade) g[r.grade] = (g[r.grade] || 0) + 1; });
    gsub = ["A", "B", "C", "F"].filter(k => g[k]).map(k => `${k} ${g[k]}`).join(" · ") || gsub;
  }
  box.append(kpi("Serving HTTPS", fmt(live.length), gsub));
  box.append(kpi("Expiring in 30 days", fmt(soon.length), soon.length ? soon.slice(0, 2).map(r => r.target).join(", ") : "None", soon.length ? "v-warn" : ""));
  box.append(kpi("Expired or untrusted", fmt(broken.length), broken.length ? broken.slice(0, 2).map(r => r.target).join(", ") : "None", broken.length ? "v-bad" : ""));

  $("#title").textContent = d.domain;
  const f = $("#finding"); f.replaceChildren();
  const weak = d.health ? live.filter(r => r.grade === "F" && !r.expired && r.trusted !== false).length : 0;
  if (broken.length) {
    f.append(el("b", `${plural(broken.length, "certificate")} ${broken.length > 1 ? "need" : "needs"} attention now`),
      ` (${broken.filter(r => r.expired).length} expired, ${broken.filter(r => !r.expired).length} untrusted)` + (weak ? `, and ${plural(weak, "host")} graded F.` : "."));
  } else if (weak) {
    f.append(el("b", `${plural(weak, "host")} graded F`), " for TLS set-up, though every certificate is valid.");
  } else if (next) {
    f.append("Every live certificate is valid. ", el("b", next.target), ` expires first, on ${next.not_after}.`);
  } else f.append("No host answered on HTTPS. Logged expiry dates are shown where certificate logs have them.");

  const s = $("#sources"); s.replaceChildren();
  s.append(`Sources: ${d.sources.filter(x => x.ok).map(x => `${x.source} ${x.count}`).join(" · ") || "none answered"}`);
  for (const x of d.sources.filter(x => !x.ok)) { const sp = el("span", `${x.source} unavailable`, "fail"); sp.title = x.error; s.append(sp); }
  $("#fresh").textContent = d.run_at ? `Snapshot ${d.checked_at}` : `Checked ${d.checked_at}`;
}

function showResults(d, animate) {
  resetSecurity();
  last = d; data = d.results; tab = data.some(needsAttention) ? "attention" : "all";
  renderSummary(d); renderTabs(); renderResults(animate);
  updateSecCount(); scheduleSecurity();
  $("#phead").hidden = false; $("#foot").hidden = false;
  $("#watchbtn").hidden = !!d.run_at;
  const snap = $("#snapshot");
  if (d.run_at) {
    snap.replaceChildren(el("span", `Snapshot from the watchlist, checked ${d.checked_at}. These results aren't live.`));
    const b = el("button", "Run a live search", "linkbtn"); b.type = "button";
    b.onclick = () => { $("#domain").value = d.domain; $("#f").requestSubmit(); }; snap.append(b); snap.hidden = false;
  } else snap.hidden = true;
}

/* ---------- States ---------- */
function skeleton() {
  $("#kpis").replaceChildren(...["Next to expire", "Hosts found", "Serving HTTPS", "Expiring in 30 days", "Expired or untrusted"].map((l, i) => {
    const k = el("div", null, "kpi" + (i ? "" : " lead")); k.append(el("div", l, "label"));
    const v = el("div", null, "value"); const b = el("span", null, "sk"); b.style.width = (i ? 48 : 96) + "px"; b.style.height = (i ? 22 : 30) + "px"; v.append(b); k.append(v); return k;
  }));
  const table = el("table"); const tb = el("tbody");
  for (let i = 0; i < 8; i++) {
    const tr = el("tr");
    [160, 56, 24, 110, 80, 40, 36, 70, 34].forEach((w, j) => { const td = el("td", null, COLS[j].cls); const b = el("span", null, "sk"); b.style.width = w + "px"; td.append(b); tr.append(td); });
    tb.append(tr);
  }
  table.append(tb); const wrap = el("div", null, "scroll"); wrap.append(table);
  $("#body").replaceChildren(wrap); $("#phead").hidden = true; $("#foot").hidden = true; $("#sources").replaceChildren(); $("#snapshot").hidden = true;
}
function showEmpty() {
  const e = el("div", null, "empty");
  e.append(el("strong", "No search yet"), el("span", "Results appear here: every hostname found, its certificate, expiry date, days left and TLS grade."));
  $("#body").replaceChildren(e);
}
function showError(msg) {
  const box = el("div", null, "error"); box.setAttribute("role", "alert");
  box.append(el("span", msg)); const b = el("button", "Try again"); b.type = "button"; b.onclick = () => $("#f").requestSubmit(); box.append(b);
  $("#body").replaceChildren(box); $("#kpis").replaceChildren(); $("#phead").hidden = true; $("#foot").hidden = true;
}

/* ---------- Search ---------- */
function options() {
  return { domain: $("#domain").value, check_tls: $("#tls").checked, health: $("#health").checked && $("#tls").checked,
           extra_targets: $("#extra").value, names: $("#names").value,
           sources: $$("input[name=src]:checked").map(x => x.value) };
}
function countLines(text) { return text.split(/[\s,;]+/).filter(l => l.trim() && !l.trim().startsWith("#")).length; }
function syncMoreCount() {
  const n = countLines($("#extra").value), m = countLines($("#names").value);
  const parts = [n ? `${n} host${n > 1 ? "s" : ""}` : "", m ? `${m} name${m > 1 ? "s" : ""}` : "",
                 $("#loginpage").checked ? "login page on" : ""].filter(Boolean);
  $("#morecount").textContent = parts.length ? `· ${parts.join(", ")}` : "";
}
// The names list is a per-browser convenience; it is also saved with a watch on the server.
try { $("#names").value = localStorage.getItem("ds-names") || ""; } catch (e) { /* storage blocked */ }
$("#names").oninput = () => {
  syncMoreCount();
  try { localStorage.setItem("ds-names", $("#names").value); } catch (e) { /* storage blocked */ }
};
syncMoreCount();
$("#morebtn").onclick = () => { const m = $("#more"); m.hidden = !m.hidden; $("#morebtn").setAttribute("aria-expanded", !m.hidden); if (!m.hidden) $("#extra").focus(); };
$("#extra").oninput = syncMoreCount;
$("#loginpage").onchange = syncMoreCount;
$("#tls").onchange = () => { $("#health").disabled = !$("#tls").checked; };

$("#f").onsubmit = async e => {
  e.preventDefault();
  const go = $("#go"); const started = Date.now();
  go.disabled = true; go.replaceChildren(el("span", null, "spin"), el("span", "Searching"));
  const tick = setInterval(() => { go.lastChild.textContent = `Searching ${Math.round((Date.now() - started) / 1000)}s`; }, 1000);
  $("#finding").textContent = "Reading certificate logs, then checking each host. Large domains take a minute or two.";
  skeleton();
  try {
    lastSearch = options();
    const d = await api("/search", { method: "POST", body: lastSearch });
    showResults(d, true);
  } catch (err) {
    showError(err.message); $("#finding").textContent = "The search did not complete.";
  } finally {
    clearInterval(tick); go.disabled = false; go.replaceChildren("Search");
  }
};
$("#filter").oninput = () => renderResults();

/* ---------- Exports ---------- */
function download(name, text, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const safeName = () => (last ? last.domain : "export").replace(/[^a-z0-9.-]/gi, "_");
$("#exportbtn").onclick = e => {
  e.stopPropagation(); const m = $("#exportmenu"); m.hidden = !m.hidden; $("#exportbtn").setAttribute("aria-expanded", !m.hidden);
  if (!m.hidden) m.querySelector("button").focus();
};
document.addEventListener("click", () => {
  $$(".menu").forEach(m => { m.hidden = true; });
  $$("[aria-haspopup=menu]").forEach(b => b.setAttribute("aria-expanded", "false"));
});
$("#csv").onclick = () => {
  const keys = ["target","host","port","ip","private_ip","status","trusted","grade","subject","issuer","issuer_org","not_before","not_after",
                "validity_days","days_left","key_type","key_bits","signature","tls_version","hsts","fingerprint","ct_not_after","sources","error"];
  const q = v => { let s = Array.isArray(v) ? v.join("; ") : (v == null ? "" : String(v));
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;           // stop spreadsheet formula injection
    return '"' + s.replace(/"/g, '""') + '"'; };
  download(`domains-${safeName()}.csv`, [keys.join(",")].concat(data.map(r => keys.map(k => q(r[k])).join(","))).join("\r\n"), "text/csv");
};
/* RFC 5545 calendar of renewal dates, with reminders 30 and 7 days before each expiry. */
function icsText(s) { return String(s ?? "").replace(/\\/g, "\\\\").replace(/;/g, "\\;").replace(/,/g, "\\,").replace(/\r?\n/g, "\\n"); }
function icsFold(line) {                                // RFC 5545: lines at most 75 octets, continuation lines start with a space
  const enc = new TextEncoder(), out = []; let cur = "";
  for (const ch of line) {
    if (enc.encode(cur + ch).length > 75) { out.push(cur); cur = " "; }
    cur += ch;
  }
  out.push(cur); return out.join("\r\n");
}
$("#ics").onclick = () => {
  const live = data.filter(r => r.status === "ok" && r.not_after && !r.expired);
  if (!live.length) { toast("No live certificates to export."); return; }
  const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15) + "Z";
  const lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Domain Search//EN", "CALSCALE:GREGORIAN", "METHOD:PUBLISH",
                 `X-WR-CALNAME:${icsText("SSL renewals: " + last.domain)}`];
  for (const r of live) {
    const d = r.not_after.replace(/-/g, "");
    const end = new Date(r.not_after + "T00:00:00Z"); end.setUTCDate(end.getUTCDate() + 1);
    lines.push("BEGIN:VEVENT", `UID:${(r.fingerprint || r.target).slice(0, 64)}-${r.target.replace(/[^a-z0-9.-]/gi, "")}@domain-search`,
      `DTSTAMP:${stamp}`, `DTSTART;VALUE=DATE:${d}`, `DTEND;VALUE=DATE:${end.toISOString().slice(0, 10).replace(/-/g, "")}`,
      `SUMMARY:${icsText("SSL certificate expires: " + r.target)}`,
      `DESCRIPTION:${icsText(`Issuer: ${r.issuer || "?"}\nValid from ${r.not_before} to ${r.not_after}\nSHA-256: ${r.fingerprint || "?"}`)}`,
      "TRANSP:TRANSPARENT",
      "BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-P30D", `DESCRIPTION:${icsText("Renew " + r.target + " (30 days left)")}`, "END:VALARM",
      "BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-P7D", `DESCRIPTION:${icsText("Renew " + r.target + " (7 days left)")}`, "END:VALARM",
      "END:VEVENT");
  }
  lines.push("END:VCALENDAR");
  download(`ssl-renewals-${safeName()}.ics`, lines.map(icsFold).join("\r\n") + "\r\n", "text/calendar");
  toast(`${plural(live.length, "renewal date")} exported. Open the file to add them to Outlook.`);
};

/* ---------- Host detail drawer ---------- */
let drawerReturn = null;
function kv(pairs) {
  const dl = el("dl", null, "kv");
  for (const [k, v, cls] of pairs) {
    if (v == null || v === "") continue;
    dl.append(el("dt", k)); const dd = el("dd", null, cls || ""); v instanceof Node ? dd.append(v) : dd.append(String(v)); dl.append(dd);
  }
  return dl;
}
function section(title, ...kids) { const s = el("section", null, "dsec"); s.append(el("h3", title), ...kids); return s; }
function copyBtn(text, label) {
  const b = el("button", "Copy", "linkbtn copy"); b.type = "button"; b.setAttribute("aria-label", `Copy ${label}`);
  b.onclick = async () => { try { await navigator.clipboard.writeText(text); toast(`${label} copied.`); } catch { toast("Copy isn't allowed here."); } };
  return b;
}
function openDrawer(r, from) {
  drawerReturn = from || null;
  $("#dtitle").textContent = r.target;
  const sub = $("#dsub"); sub.replaceChildren();
  const [t, c] = state(r); sub.append(el("span", t, "chip " + c));
  if (r.grade) { const g = gradeEl(r.grade); sub.append(g, el("span", `TLS grade ${r.grade}`)); }
  if (r.ip) sub.append(el("span", r.ip + (r.private_ip ? " (internal)" : ""), "mono"));
  const body = $("#dbody"); body.replaceChildren();

  if (r.findings) {
    const ul = el("ul", null, "findings");
    if (!r.findings.length) ul.append(el("li", "No problems found.", "ok"));
    for (const f of r.findings) {
      const li = el("li"); const sev = { high: ["Serious", "neg"], medium: ["Fix soon", "warn"], low: ["Minor", ""], info: ["Note", ""] }[f.severity] || [f.severity, ""];
      li.append(el("span", sev[0], "chip " + sev[1]), el("span", f.text)); ul.append(li);
    }
    body.append(section("Health", ul));
  } else if (r.error) body.append(section("Problem", el("p", r.error)));

  if (r.status === "ok") {
    const fp = document.createDocumentFragment(); fp.append(el("span", (r.fingerprint || "").match(/.{1,2}/g)?.join(":") || "", "mono"));
    if (r.fingerprint) fp.append(copyBtn(r.fingerprint, "Fingerprint"));
    body.append(section("Certificate", kv([
      ["Subject", r.subject], ["Issuer", r.issuer_org && r.issuer_org !== r.issuer ? `${r.issuer} (${r.issuer_org})` : r.issuer],
      ["Valid from", r.not_before, "num"], ["Expires", `${r.not_after}  ·  ${r.expired ? `expired ${-r.days_left} days ago` : `${plural(r.days_left, "day")} left`}`, "num"],
      ["Duration", r.validity_days != null ? plural(r.validity_days, "day") : ""], ["Key", r.key_type ? `${r.key_type} ${r.key_bits}-bit` : ""],
      ["Signature", r.signature ? r.signature.toUpperCase() : ""], ["Serial", r.serial, "mono"], ["SHA-256", fp],
    ])));
    if (r.sans && r.sans.length) {
      const box = el("div", null, "sans"); r.sans.forEach(n => box.append(el("span", n)));
      const more = r.san_count > r.sans.length ? el("p", `and ${r.san_count - r.sans.length} more`, "hint") : "";
      body.append(section(`Names on this certificate (${r.san_count || r.sans.length})`, box, more));
    }
    if (r.chain && r.chain.length) {
      const ol = el("ol", null, "chain");
      r.chain.forEach((cert, i) => {
        const li = el("li"); li.append(el("div", cert.subject),
          el("div", `${i === 0 ? "Server certificate" : cert.self_signed ? "Root" : "Intermediate"} · issued by ${cert.issuer} · expires ${cert.not_after}`, "meta"));
        ol.append(li);
      });
      body.append(section(`Chain sent by the server (${r.chain.length})`, ol));
    }
    const legacy = r.legacy && Object.keys(r.legacy).length
      ? Object.entries(r.legacy).map(([k, v]) => `${k} ${v === true ? "on" : v === false ? "off" : "not tested"}`).join(" · ") : "";
    body.append(section("Connection", kv([
      ["Address", r.ip ? `${r.ip}${r.port && r.port !== 443 ? ":" + r.port : ""}` : "", "mono"], ["Protocol", r.tls_version], ["Cipher", r.cipher, "mono"],
      ["Old TLS", legacy], ["HSTS", r.http === false ? "Not an HTTP service" : r.hsts || (r.findings ? "Not sent" : "")],
    ])));
  }
  body.append(section("Discovery", kv([
    ["Found by", (r.sources || []).join(", ")], ["Logged expiry", r.ct_not_after, "num"],
  ])));
  $("#scrim").hidden = false; $("#drawer").hidden = false; $("#dclose").focus();
  document.body.style.overflow = "hidden";
}
function closeDrawer() {
  $("#scrim").hidden = true; $("#drawer").hidden = true; document.body.style.overflow = "";
  if (drawerReturn && document.contains(drawerReturn)) drawerReturn.focus();
}
$("#dclose").onclick = closeDrawer; $("#scrim").onclick = closeDrawer;
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer();
  if (e.key === "Tab" && !$("#drawer").hidden) {   // keep focus inside the open drawer
    const f = $$("#drawer button, #drawer [tabindex='0']"); if (!f.length) return;
    if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f.at(-1).focus(); }
    else if (!e.shiftKey && document.activeElement === f.at(-1)) { e.preventDefault(); f[0].focus(); }
  }
});

/* ---------- Watch dialog ---------- */
let watchOptions = { every_hours: [6, 12, 24, 168], thresholds: [90, 60, 30, 14, 7, 3, 1] }, alertStatus = null;
function channelsText() {
  if (!alertStatus) return "";
  const parts = [];
  if (alertStatus.email) parts.push(`email to ${alertStatus.email_to.join(", ")}`);
  if (alertStatus.teams) parts.push("Microsoft Teams");
  return parts.length ? `Alerts go by ${parts.join(" and ")}.` : "No alert channel is set up yet, so changes will only show here. See the README to add email or Teams.";
}
$("#watchbtn").onclick = async () => {
  if (!last) return;
  try { const d = await api("/api/watches"); watchOptions = d.options; alertStatus = d.alerts; } catch { /* keep defaults */ }
  $("#wddomain").textContent = last.domain;
  const box = $("#wthresholds"); box.replaceChildren();
  watchOptions.thresholds.forEach(t => {
    const l = el("label"); const i = el("input"); i.type = "checkbox"; i.value = t; i.checked = [30, 14, 7].includes(t);
    l.append(i, `${t} day${t > 1 ? "s" : ""}`); box.append(l);
  });
  $("#wchannels").textContent = channelsText();
  $("#wdialog").showModal();
};
$("#wcancel").onclick = () => $("#wdialog").close();
$("#wform").onsubmit = async e => {
  e.preventDefault();
  const thresholds = $$("#wthresholds input:checked").map(i => Number(i.value));
  if (!thresholds.length) { toast("Choose at least one alert point."); return; }
  const o = lastSearch || options();
  try {
    await api("/api/watches", { method: "POST", body: { ...o, domain: last.domain, every_hours: Number($("#wevery").value), thresholds } });
    $("#wdialog").close(); toast(`Watching ${last.domain}. The first check runs within a minute.`); refreshCount();
  } catch (err) { toast(err.message); }
};

/* ---------- Watchlist ---------- */
const EVERY = { 6: "Every 6 h", 12: "Every 12 h", 24: "Daily", 168: "Weekly" };
let pollTimer = null, openHistory = new Set();
function ago(iso) {
  if (!iso) return "Never";
  const s = (Date.now() - Date.parse(iso)) / 1000;
  if (s < 0) { const m = Math.round(-s / 60); return m < 60 ? `in ${m} min` : m < 2880 ? `in ${Math.round(m / 60)} h` : `in ${Math.round(m / 1440)} days`; }
  if (s < 90) return "just now"; if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`; return `${Math.round(s / 86400)} days ago`;
}
function changeText(ch) {
  if (!ch) return "";
  if (ch.first_run) return "First check";
  const p = [];
  if (ch.new) p.push(`+${ch.new.length} new`); if (ch.gone) p.push(`${ch.gone.length} gone`);
  if (ch.renewed) p.push(`${ch.renewed.length} renewed`); if (ch.grade) p.push(`${ch.grade.length} grade change${ch.grade.length > 1 ? "s" : ""}`);
  if (ch.status) p.push(`${ch.status.length} status change${ch.status.length > 1 ? "s" : ""}`);
  return p.join(" · ") || "No changes";
}
async function refreshCount() {
  try { const d = await api("/api/watches"); $("#watchcount").textContent = d.watches.length || ""; } catch { /* ignore */ }
}
async function openRun(id) {
  try { const d = await api(`/api/runs/${id}`); showView("search"); $("#domain").value = d.domain; showResults(d, true); window.scrollTo(0, 0); }
  catch (err) { toast(err.message); }
}
async function toggleHistory(w, row) {
  const key = w.id;
  const next = row.nextElementSibling;
  if (next && next.classList.contains("history")) { next.remove(); openHistory.delete(key); return; }
  openHistory.add(key);
  const tr = el("tr", null, "history"); const td = el("td"); td.colSpan = 6; tr.append(td); row.after(tr);
  td.append(el("div", "Loading history…", "hint"));
  try {
    const d = await api(`/api/watches/${w.id}/runs`);
    const ol = el("ol");
    if (!d.runs.length) ol.append(el("li", "No checks yet."));
    d.runs.forEach(r => {
      const li = el("li");
      li.append(el("span", new Date(r.at).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }), "num"));
      const ch = el("span", null, "changes");
      const s = r.summary;
      ch.append(el("b", `${fmt(s.live)} live`), ` · ${fmt(s.expiring30)} expiring · ${fmt(s.broken)} expired or untrusted · ${changeText(r.changes)}`);
      if (r.alerts && r.alerts.lines && r.alerts.lines.length) ch.append(` · ${Object.keys(r.alerts.channels || {}).length ? "alert sent" : "alert not sent (no channel)"}`);
      const b = el("button", "Open", "linkbtn"); b.type = "button"; b.onclick = () => openRun(r.id);
      li.append(ch, b); ol.append(li);
    });
    td.replaceChildren(ol);
  } catch (err) { td.replaceChildren(el("div", err.message, "hint")); }
}
function renderWatches(d) {
  alertStatus = d.alerts;
  const as = $("#alertstate"); as.replaceChildren();
  as.append(el("span", "Alerts:"), el("span", d.alerts.email ? "Email on" : "Email off", "chip " + (d.alerts.email ? "pos" : "")),
            el("span", d.alerts.teams ? "Teams on" : "Teams off", "chip " + (d.alerts.teams ? "pos" : "")));
  const tb = el("button", "Send test alert", "ghost"); tb.type = "button"; tb.disabled = !(d.alerts.email || d.alerts.teams);
  tb.onclick = async () => {
    tb.disabled = true;
    try { const r = await api("/api/alerts/test", { method: "POST", body: {} }); toast(Object.entries(r.channels).map(([k, v]) => `${k}: ${v}`).join(" · ")); }
    catch (err) { toast(err.message); } finally { tb.disabled = false; }
  };
  as.append(tb);
  $("#watchcount").textContent = d.watches.length || "";
  const wf = $("#wfinding"); wf.replaceChildren();
  const attention = d.watches.filter(w => w.latest && (w.latest.summary.broken || w.latest.summary.expiring30));
  if (!d.watches.length) wf.append("Saved domains are re-checked on a schedule, and you're alerted before certificates expire.");
  else if (attention.length) wf.append(el("b", `${plural(attention.length, "watched domain")} ${attention.length > 1 ? "have" : "has"} certificates needing attention.`), ` ${plural(d.watches.length, "domain")} watched.`);
  else wf.append(`${plural(d.watches.length, "domain")} watched. Nothing needs attention right now.`);

  const body = $("#wbody");
  if (!d.watches.length) {
    const e = el("div", null, "empty"); e.append(el("strong", "No watched domains yet"), el("span", "Run a search, then choose Watch to re-check that domain on a schedule."));
    body.replaceChildren(e); return false;
  }
  const table = el("table"); const head = el("tr");
  [["Domain", "w-domain"], ["Last check", "w-last"], ["Next to expire", "w-next r"], ["Needs attention", "w-att r"], ["Last changes", "w-changes"], ["", "w-actions r"]]
    .forEach(([t, c]) => { const th = el("th", t, c); th.scope = "col"; head.append(th); });
  const thead = el("thead"); thead.append(head); table.append(thead);
  const tbody = el("tbody"); let busy = false;
  for (const w of d.watches) {
    const s = w.latest && w.latest.summary;
    const due = w.enabled && Date.parse(w.next_run) <= Date.now() + 5000;
    const running = !!w.running_since || due; busy = busy || running;
    const tr = el("tr");
    const c1 = el("td", null, "w-domain"); const l1 = el("div", w.domain, "l1"); l1.style.fontWeight = 550;
    if (!w.enabled) l1.append(el("span", "paused", "tag")); c1.append(l1);
    const l2 = el("div", null, "l2");
    if (running) { const r = el("span", null, "running"); r.append(el("span", null, "spin"), "Checking now"); l2.append(r); }
    else if (w.last_error) { l2.textContent = "Last check failed"; l2.title = w.last_error; }
    else {
      l2.textContent = `${EVERY[w.every_hours] || w.every_hours + " h"} · alerts at ${w.thresholds.join(", ")} days`;
      l2.title = `${plural(w.sources.length, "source")}${w.extra.length ? `, ${plural(w.extra.length, "extra host")}` : ""}${(w.names || []).length ? `, ${plural(w.names.length, "name")} to try` : ""}${w.health ? ", health checks on" : ""}`;
    }
    c1.append(l2); tr.append(c1);
    const c3 = el("td", null, "w-last"); c3.append(el("div", ago(w.last_run), "l1"), el("div", w.enabled ? `next ${ago(w.next_run)}` : "paused", "l2")); tr.append(c3);
    const c4 = el("td", null, "w-next r");
    if (s && s.next) { c4.append(el("div", plural(s.next.days, "day"), "l1 num days " + (s.next.days <= 30 ? "v-warn" : "")), el("div", s.next.target, "l2")); }
    else c4.append(el("span", "—", "dash"));
    tr.append(c4);
    const c5 = el("td", null, "w-att r"); const att = s ? s.broken + s.expiring30 : null;
    c5.append(att == null ? el("span", "—", "dash") : el("div", fmt(att), "l1 num days " + (s.broken ? "v-bad" : att ? "v-warn" : "")));
    if (s) c5.append(el("div", `${fmt(s.live)} live`, "l2")); tr.append(c5);
    const c6 = el("td", null, "w-changes"); c6.append(el("div", w.latest ? changeText(w.latest.changes) : "Not checked yet", "l2")); tr.append(c6);
    const c7 = el("td", null, "w-actions"); const acts = el("div", null, "wactions");
    const mk = (label, fn, cls) => { const b = el("button", label, "ghost " + (cls || "")); b.type = "button"; b.onclick = fn; acts.append(b); return b; };
    if (w.latest) mk("Open", () => openRun(w.latest.run_id));
    mk("History", () => toggleHistory(w, tr));
    mk("Check now", async () => { try { await api(`/api/watches/${w.id}/run`, { method: "POST", body: {} }); toast(`${w.domain} queued. It starts within 30 seconds.`); loadWatches(); } catch (err) { toast(err.message); } }).disabled = running;
    const mw = el("div", null, "menuwrap"); const mb = el("button", "\u22EF", "ghost"); mb.type = "button";
    mb.setAttribute("aria-haspopup", "menu"); mb.setAttribute("aria-expanded", "false"); mb.setAttribute("aria-label", `More actions for ${w.domain}`);
    const menu = el("div", null, "menu"); menu.setAttribute("role", "menu"); menu.hidden = true;
    const mi = (label, fn, cls) => { const b = el("button", label, cls || ""); b.type = "button"; b.setAttribute("role", "menuitem"); b.onclick = fn; menu.append(b); };
    mi(w.enabled ? "Pause checks" : "Resume checks", async () => { try { await api(`/api/watches/${w.id}`, { method: "PATCH", body: { enabled: !w.enabled } }); loadWatches(); } catch (err) { toast(err.message); } });
    mi("Remove and delete history", async () => {
      if (!confirm(`Stop watching ${w.domain} and delete its history?`)) return;
      try { await api(`/api/watches/${w.id}`, { method: "DELETE", body: {} }); toast(`${w.domain} removed.`); loadWatches(); } catch (err) { toast(err.message); }
    }, "v-bad");
    mb.onclick = e => { e.stopPropagation(); const open = menu.hidden; $$(".menu").forEach(m => { m.hidden = true; }); menu.hidden = !open; mb.setAttribute("aria-expanded", open); if (open) menu.querySelector("button").focus(); };
    mw.append(mb, menu); acts.append(mw);
    c7.append(acts); tr.append(c7);
    tbody.append(tr);
    if (openHistory.has(w.id)) { openHistory.delete(w.id); toggleHistory(w, tr); }
  }
  table.append(tbody);
  const wrap = el("div", null, "scroll"); wrap.append(table); body.replaceChildren(wrap);
  return busy;
}
async function loadWatches() {
  clearTimeout(pollTimer);
  try {
    const busy = renderWatches(await api("/api/watches"));
    if (busy && !$("#view-watch").hidden) pollTimer = setTimeout(loadWatches, 8000);
  } catch (err) {
    const box = el("div", null, "error"); box.append(el("span", err.message)); $("#wbody").replaceChildren(box);
  }
}

/* ---------- ESC: external security checks (read-only, from outside) ----------
   Per host: the TLS findings from the search plus ESC's web checks. For the searched domain: email DNS.
   Everything stays in this tab's memory; a new search starts again. */
const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const SEV_LABEL = { high: ["Serious", "neg"], medium: ["Fix soon", "warn"], low: ["Minor", ""], info: ["Note", ""] };
const SC_SCANNABLE = new Set(["ok", "no_https", "timeout", "tls_error", "not_checked"]);
const SC_WORKERS = 4;
let scState = new Map();          // target -> { status: "running" | "done" | "error", data, error }
let scDomain = null;              // { status, data, error } for the searched domain's email DNS
let scOpen = null, scReturn = null, scBatch = null, secSev = "all", secGroup = "host", secTimer = null;

const scannable = r => SC_SCANNABLE.has(r.status);
const usesHttps = r => !["no_https", "timeout"].includes(r.status);

function resetSecurity() {
  if (scBatch) scBatch.stop = true;
  scBatch = null; scState = new Map(); scDomain = null;
  if ($("#scdialog").open) $("#scdialog").close();
  updateSecCount();
}

const TLS_FIX = [
  [/^Expired/, "Renew the certificate now and install it on the server."],
  [/^Expires in/, "Renew the certificate before it expires."],
  [/isn't valid for/, "Reissue the certificate with this host name in it, or serve the right certificate for this name."],
  [/chain doesn't lead|intermediate is missing/i,"Install the full chain: the server certificate plus its intermediate."],
  [/Self-signed/, "Use a certificate from a trusted CA (or your internal CA for internal hosts)."],
  [/TLS 1\.[01] is still enabled|Negotiated TLS|Only offers TLS 1\.0/, "Turn off TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only."],
  [/SHA1|MD5/i, "Reissue the certificate with a SHA-256 signature."],
  [/Weak key/, "Reissue with an RSA 2048-bit (or larger) or ECDSA P-256 key."],
  [/browsers only accept public certificates up to 398/, "Public certificates may be valid for 398 days at most; reissue with a shorter term."],
  [/at most 200 days/, "Reissue the certificate for 200 days or less, and automate renewal (ACME)."],
  [/lifetimes drop to 100 days/, "Automate certificate renewal (ACME, e.g. certbot, win-acme or the CA's agent) before March 2027."],
  [/TLS 1\.3 isn't offered/, "Enable TLS 1.3 on the web server (alongside TLS 1.2)."],
  [/NULL, export or anonymous/, "Remove NULL, EXPORT and anonymous suites from the cipher list (start from Mozilla's intermediate configuration)."],
  [/RC4 cipher/, "Remove RC4 from the server's cipher list."],
  [/3DES/, "Remove 3DES (DES-CBC3) suites from the server's cipher list."],
  [/without forward secrecy/, "Allow only ECDHE (or DHE) key exchange: drop the plain-RSA suites such as AES128-SHA and AES256-GCM-SHA384."],
  [/CBC-mode/, "Offer only AEAD suites (ECDHE with AES-GCM or ChaCha20-Poly1305), as in Mozilla's intermediate profile."],
  [/post-quantum key exchange/, "Move the web server to OpenSSL 3.5+ (nginx/Apache) or Windows Server 2025 and enable the X25519MLKEM768 group, or serve the site through a CDN that offers it."],
  [/Not trusted/, "Fix the certificate so browsers trust it."],
];
function tlsFindings(r, scDone) {
  const out = [];
  for (const f of r.findings || []) {
    if (/HSTS/.test(f.text)) {   // ESC checks HSTS itself (with max-age); keep the TLS note until ESC has run
      if (!scDone) out.push({ severity: f.severity, category: "Security headers", title: f.text, detail: "",
                              fix: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains", source: "TLS" });
      continue;
    }
    const fix = (TLS_FIX.find(([re]) => re.test(f.text)) || [null, ""])[1];
    out.push({ severity: f.severity, category: "Certificate and TLS", title: f.text, detail: "", fix, source: "TLS" });
  }
  if (r.status === "tls_error" && r.error)
    out.push({ severity: "high", category: "Certificate and TLS", title: "TLS error", detail: r.error,
               fix: "Check the server's certificate and TLS set-up.", source: "TLS" });
  return out;
}
/* Where a fix is made, as in an ESC reply: what the WordPress admin portal (snippets plugin) can do,
   and what needs server, hosting, certificate or DNS access. */
const WHERE = {
  wp:        { short: "WordPress admin", head: "In the WordPress admin (snippets plugin)", note: "Doable from the admin portal, no server access needed." },
  iis:       { short: "IIS / web.config", head: "Needs IIS access", note: "IIS Manager or the site's web.config (customHeaders, removeServerHeader, httpCookies requireSSL); TLS versions in the Windows registry (e.g. IIS Crypto)." },
  app:       { short: "App or reverse proxy", head: "In the application or the reverse proxy in front of it", note: "" },
  appliance: { short: "Device admin", head: "On the device itself", note: "Update to the latest firmware and change what the admin console allows. Many device portals can't change their headers: limit who can reach the portal instead (VPN only or allowed IPs)." },
  server:    { short: "Web server", head: "Needs web server access", note: "" },
  azure:     { short: "Azure hosting", head: "Needs the Azure portal", note: "App Service settings for the site (e.g. turn off ARR affinity if the app doesn't need sticky sessions, HTTPS only)." },
  cert:      { short: "Certificate", head: "Certificate", note: "Renew or reissue the certificate, then install it on the server." },
  dns:       { short: "DNS", head: "Needs DNS access", note: "The DNS zone or the domain registrar." },
  provider:  { short: "Registrar / ISP", head: "Needs the domain registrar or the network provider", note: "Renewal and transfer lock are set at the registrar; IPv6 addresses and RPKI route records (ROAs) by the provider that owns the IP addresses." },
};
const WHERE_ORDER = ["wp", "iis", "app", "appliance", "server", "azure", "cert", "dns", "provider"];
/* Item 12: which standard each finding relates to (chapter / control level, for audit evidence). */
const STANDARD_RULES = [
  [f => /post-quantum/.test(f.title), ["NIST IR 8547", "FIPS 203", "NSA CNSA 2.0", "ISO 27001 A.8.24"]],
  [f => /200 days|100 days/.test(f.title), ["CA/B Forum SC-081", "ISO 27001 A.8.24"]],
  [f => f.category === "Certificate and TLS", ["NIST SP 800-52r2", "OWASP ASVS 5.0 V12", "ISO 27001 A.8.24", "CIS 3.10", "GDPR Art. 32 security of processing"]],
  [f => f.category === "Transport", ["NIST SP 800-52r2", "OWASP ASVS 5.0 V12", "ISO 27001 A.8.24", "GDPR Art. 32 security of processing"]],
  [f => f.category === "Security headers", ["OWASP Secure Headers", "OWASP ASVS 5.0 V3", "ISO 27001 A.8.26"]],
  [f => f.category === "Cookies", ["OWASP ASVS 5.0 V7", "ISO 27001 A.8.26", "GDPR Art. 32 security of processing"]],
  [f => f.category === "Version disclosure", ["OWASP ASVS 5.0 V13", "ISO 27001 A.8.9", "CIS 4"]],
  [f => f.category === "Exposed files", ["OWASP ASVS 5.0 V13", "ISO 27001 A.8.9", "ISO 27001 A.8.12", "GDPR Art. 32 security of processing"]],
  [f => f.category === "Known vulnerabilities", ["OWASP Top 10 A06", "CISA BOD 22-01", "ISO 27001 A.8.8", "CIS 7", "GDPR Art. 32 security of processing"]],
  [f => f.category === "Third-party scripts", ["PCI DSS 4.0 6.4.3 / 11.6.1", "OWASP ASVS 5.0 V3", "ISO 27001 A.8.26"]],
  [f => f.category === "Email DNS", ["NIST SP 800-177r1", "ISO 27001 A.5.14", "CIS 9.5"]],
  [f => f.category === "Email transport", ["RFC 8461 / 8460 / 7672", "NIST SP 800-177r1", "ISO 27001 A.5.14"]],
  [f => f.category === "DNSSEC", ["NIST SP 800-81-2", "ISO 27001 A.8.20", "Internet.nl"]],
  [f => /CAA/.test(f.title), ["RFC 8659", "ISO 27001 A.8.24"]],
  [f => f.category === "DNS", ["NIST SP 800-81-2", "ISO 27001 A.8.20"]],
  [f => f.category === "Subdomain takeover", ["OWASP WSTG-CONF-10", "ISO 27001 A.8.9", "CIS 12"]],
  [f => f.category === "Domain registration", ["ICANN", "ISO 27001 A.5.30", "CIS 12"]],
  [f => f.category === "Network", ["MANRS", "Internet.nl", "ISO 27001 A.8.20"]],
  [f => f.category === "Disclosure policy", ["RFC 9116", "ISO 27001 A.8.8"]],
  [f => f.category === "Availability", ["ISO 27001 A.5.30", "ISO 27001 A.8.6"]],
  [f => /CORS/.test(f.category), ["OWASP ASVS 5.0 V3", "ISO 27001 A.8.26"]],
  [f => /WordPress|Drupal|Joomla|Laravel|Tomcat|Login|XML-RPC/i.test(f.category), ["OWASP ASVS 5.0 V13", "ISO 27001 A.8.9", "CIS 4"]],
];
function refsFor(f) {
  if (f.category === "Scan") return [];
  const hit = STANDARD_RULES.find(([test]) => test(f));
  return hit ? hit[1] : ["ISO 27001 A.8.9"];
}
const APP_NOTE = {
  java: "Spring Security headers or a servlet filter, or the reverse proxy (nginx/Apache) in front of it.",
  node: "helmet middleware (Express) or headers in next.config.js, or the reverse proxy in front of it.",
  php: "php.ini (expose_php = Off, session.cookie_secure / cookie_httponly), the app's middleware, or the web server.",
  cms: "The CMS's security modules or extensions, or the web server configuration.",
  dotnet: "ASP.NET Core middleware (UseHsts, header middleware, cookie options) or the reverse proxy in front of Kestrel.",
};
const PLACE_BY_KIND = { wordpress: "wp", iis: "iis", java: "app", node: "app", php: "app", cms: "app", dotnet: "app", appliance: "appliance" };
function platformOf(data) {   // older results without platform fall back to the WordPress flag
  if (!data) return null;
  return data.platform || { app: data.wordpress ? "WordPress" : "", web: "", hosting: "", kind: data.wordpress ? "wordpress" : "" };
}
function platLabel(p) { return p ? [p.app, p.web, p.hosting].filter(Boolean).join(" · ") : ""; }
function placeNote(w, p) {
  if (w === "app") return APP_NOTE[p && p.kind] || "The application's own settings or the reverse proxy in front of it.";
  if (w === "server") return p && p.web ? `${p.web} configuration or files on the server.` : "Server configuration or files, outside the application.";
  return WHERE[w].note;
}
function fixWhere(f, p) {
  const t = f.title, c = f.category, kind = (p && p.kind) || "";
  const tlsVersion = /TLS 1\.|Negotiated TLS|TLS error|cipher suites|key exchange/.test(t);
  if (c === "Email DNS" || c === "DNS" || c === "Email transport" || c === "DNSSEC" || c === "Subdomain takeover" || /CAA/.test(t)) return "dns";
  if (c === "Domain registration" || c === "Network") return "provider";
  if (c === "Known vulnerabilities" && /WordPress/.test(t)) return "wp";
  if (c === "Scan") return "";
  if (c === "Certificate and TLS" && !tlsVersion) return "cert";
  if (kind === "appliance") return "appliance";
  const box = kind === "iis" ? "iis" : "server";   // where server-level settings live
  if (c === "Certificate and TLS") return box;
  if (c === "Cookies" && /ARRAffinity/i.test(f.detail || "")) return "azure";
  if (c === "Exposed files" || c === "Disclosure policy" || /^Server header|^Plugin versions|readme\.html|Uploads folder/.test(t)) return box;
  if (c === "Transport") return /mixed content/.test(t) ? (PLACE_BY_KIND[kind] || box) : box;
  return PLACE_BY_KIND[kind] || box;
}
function bySeverity(a, b) { return (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9) || a.category.localeCompare(b.category); }
function hostFindings(r, withDomain = true) {
  const s = scState.get(r.target), done = !!(s && s.status === "done");
  let all = tlsFindings(r, done).concat(done ? s.data.findings.map(f => ({ ...f, source: "ESC" })) : []);
  if (withDomain && last && r.host === last.domain && r.port === 443 && scDomain && scDomain.status === "done")
    all = all.concat(scDomain.data.findings.map(f => ({ ...f, source: "DNS" })));
  const plat = done ? platformOf(s.data) : null;
  return all.map(f => ({ ...f, where: fixWhere(f, plat) })).sort(bySeverity);
}
function worstSeverity(list) { let w = null; for (const f of list) if (w == null || SEV_ORDER[f.severity] < SEV_ORDER[w]) w = f.severity; return w; }
function counts(list) { const c = { high: 0, medium: 0, low: 0, info: 0 }; list.forEach(f => { c[f.severity] = (c[f.severity] || 0) + 1; }); return c; }
const issueCount = c => c.high + c.medium + c.low;

/* row button */
function scButton(r) {
  const s = scState.get(r.target);
  const b = el("button", null, "scbtn"); b.type = "button"; b.dataset.sc = r.target;
  b.setAttribute("aria-label", `External security check (ESC) for ${r.target}`);
  if (!scannable(r)) {
    b.disabled = true; b.append("ESC");
    b.title = r.status === "wildcard" ? "A wildcard name isn't a single host" : "Nothing answers on this host"; return b;
  }
  if (s && s.status === "running") { b.append(el("span", null, "spin"), el("span", "ESC")); b.title = "Checking…"; }
  else if (s && s.status === "done") {
    const c = counts(hostFindings(r)), n = issueCount(c), silent = !s.data.reachable;
    b.classList.add("done", c.high ? "neg" : c.medium ? "warn" : n || silent ? "minor" : "ok");
    b.append(el("span", "ESC"), el("span", n ? fmt(n) : silent ? "–" : "✓", "n num"));
    b.title = n ? `${c.high} serious, ${c.medium} fix soon, ${c.low} minor` + (silent ? " (from TLS only: the site didn't answer)" : "")
                : silent ? `Didn't answer, so nothing could be checked (${s.data.error || "no reply"})` : "No problems found";
  } else if (s && s.status === "error") { b.append("ESC"); b.classList.add("err"); b.title = s.error; }
  else { b.append("ESC"); b.title = "Run the external security check (ESC) on this host"; }
  b.onclick = e => { e.stopPropagation(); openSC(r, b); };
  b.onkeydown = e => e.stopPropagation();
  return b;
}
function refreshRowButton(r) {
  const old = $$("button.scbtn").find(x => x.dataset.sc === r.target);
  if (!old) return;
  const fresh = scButton(r), had = document.activeElement === old;
  old.replaceWith(fresh); if (had) fresh.focus();
  if (scReturn === old) scReturn = fresh;
}

/* running checks */
async function runSC(r, withDomain = false) {
  const gen = last, key = r.target;
  scState.set(key, { status: "running" }); afterSC(r);
  const domainJob = (withDomain || (r.host === gen.domain && r.port === 443 && !scDomain)) ? runDomain() : null;
  try {
    const d = await api("/api/sc/host", { method: "POST", body: { host: r.host, port: r.port, https: usesHttps(r), login_page: $("#loginpage").checked } });
    if (last !== gen) return;   // a new search replaced these results
    scState.set(key, { status: "done", data: d });
  } catch (err) {
    if (last !== gen) return;
    scState.set(key, { status: "error", error: err.message });
  }
  if (domainJob) await domainJob;
  if (last === gen) afterSC(r);
}
async function runDomain() {
  const gen = last; scDomain = { status: "running" }; scheduleSecurity();
  try {
    const d = await api("/api/sc/domain", { method: "POST", body: { domain: gen.domain,
      hosts: [...new Set((gen.results || []).map(r => r.host).filter(h => h && !h.startsWith("*.")))].slice(0, 500) } });
    if (last === gen) scDomain = { status: "done", data: d };
  } catch (err) { if (last === gen) scDomain = { status: "error", error: err.message }; }
  if (last === gen) { scheduleSecurity(); updateSecCount(); if (scOpen && scOpen.host === gen.domain) renderSCDialog(); }
}
function afterSC(r) {
  refreshRowButton(r); updateSecCount(); scheduleSecurity();
  if (scOpen && scOpen.target === r.target) renderSCDialog();
}

/* dialog */
function openSC(r, from) {
  scOpen = r; scReturn = from || null;
  const s = scState.get(r.target);
  if (!s || s.status === "error") runSC(r);
  renderSCDialog();
  if (!$("#scdialog").open) $("#scdialog").showModal();
}
function findingItem(f, extra) {
  const li = el("li", null, "scitem");
  const [lab, cls] = SEV_LABEL[f.severity] || [f.severity, ""];
  li.append(el("span", lab, "chip " + cls));
  const main = el("div", null, "scmain"); main.append(el("div", f.title, "sct"));
  if (f.detail) main.append(el("div", f.detail, "scd"));
  if (f.fix) { const fx = el("div", null, "scfix"); fx.append(el("b", "Fix"), " ", f.fix); if (WHERE[f.where]) fx.append(" ", el("span", WHERE[f.where].short, "tag where")); main.append(fx); }
  const refs = refsFor(f);
  if (refs.length) main.append(el("div", refs.join(" · "), "scref"));
  if (extra) main.append(extra);
  li.append(main); return li;
}
function escReport(list, plat) {
  const box = document.createDocumentFragment();
  const confirmed = list.filter(f => f.severity !== "info"), notes = list.filter(f => f.severity === "info");
  const sec1 = el("section", null, "dsec"); sec1.append(el("h3", "Confirmed findings"));
  if (confirmed.length) {
    const wrap = el("div", null, "esctable-wrap"), tbl = el("table", null, "esctable");
    const hr = el("tr"); ["#", "Severity", "Finding", "Fix in"].forEach(h => { const th = el("th", h); th.scope = "col"; hr.append(th); });
    const thead = el("thead"); thead.append(hr); tbl.append(thead);
    const tb = el("tbody");
    confirmed.forEach((f, i) => {
      const tr = el("tr"), [lab, cls] = SEV_LABEL[f.severity] || [f.severity, ""];
      const sev = el("td"); sev.append(el("span", lab, "chip " + cls));
      const what = el("td"); what.append(el("div", f.title, "sct"));
      if (f.detail) what.append(el("div", f.detail, "scd"));
      what.append(el("div", f.category, "esccat"));
      const refs = refsFor(f);
      if (refs.length) what.append(el("div", refs.join(" · "), "scref"));
      tr.append(el("td", String(i + 1), "num escn"), sev, what, el("td", (WHERE[f.where] || {}).short || "\u2014", "escwhere"));
      tb.append(tr);
    });
    tbl.append(tb); wrap.append(tbl); sec1.append(wrap);
  } else sec1.append(el("p", "No confirmed findings.", "scok"));
  box.append(sec1);
  const withFix = confirmed.map((f, i) => ({ f, n: i + 1 })).filter(x => x.f.fix);
  if (withFix.length) {
    const sec2 = el("section", null, "dsec"); sec2.append(el("h3", "Workarounds"));
    for (const w of WHERE_ORDER.concat([""])) {
      const xs = withFix.filter(x => (WHERE[x.f.where] ? x.f.where : "") === w);
      if (!xs.length) continue;
      const g = el("div", null, "escgroup");
      g.append(el("h4", w ? WHERE[w].head : "Other"));
      if (w) g.append(el("p", placeNote(w, plat), "hint"));
      const ul = el("ul", null, "escfixes");
      xs.forEach(x => {
        const li = el("li"), txt = el("span");
        txt.append(el("b", x.f.title), " ", x.f.fix);
        li.append(el("span", `#${x.n}`, "escref num"), txt); ul.append(li);
      });
      g.append(ul); sec2.append(g);
    }
    box.append(sec2);
  }
  if (notes.length) {
    const sec3 = el("section", null, "dsec"); sec3.append(el("h3", "Notes"));
    const ul = el("ul", null, "sclist"); notes.forEach(f => ul.append(findingItem(f))); sec3.append(ul); box.append(sec3);
  }
  return box;
}
function renderSCDialog() {
  const r = scOpen; if (!r) return;
  const s = scState.get(r.target);
  $("#sctitle").textContent = `ESC \u00b7 ${r.target}`;
  const sub = $("#scsub"); sub.replaceChildren();
  const [t, c] = state(r); sub.append(el("span", t, "chip " + c));
  if (r.grade) sub.append(gradeEl(r.grade), el("span", `TLS grade ${r.grade}`));
  if (s && s.status === "done") {
    sub.append(el("span", [platLabel(platformOf(s.data)) || (s.data.reachable ? "Platform not identified" : ""), s.data.https ? "" : "plain HTTP",
                           `checked ${s.data.checked_at}` + (s.data.seconds != null ? ` in ${s.data.seconds}s` : "")].filter(Boolean).join(" · ")));
  }
  const body = $("#scbody"); body.replaceChildren();
  const list = hostFindings(r), cnt = counts(list);
  if (s && s.status === "running") {
    const p = el("div", null, "scloading"); p.append(el("span", null, "spin"), el("span", "Running the external security check. This takes up to 40 seconds.")); body.append(p);
  }
  if (s && s.status === "error") { const e = el("div", null, "error"); e.append(el("span", s.error)); body.append(e); }
  if (s && s.status === "done" && !s.data.reachable) body.append(el("p", `${s.data.error || "The host didn't answer"}, so only the TLS findings are shown.`, "hint"));
  if (r.host === (last && last.domain) && r.port === 443 && scDomain && scDomain.status === "running")
    body.append(el("p", "Checking the domain's email DNS (SPF, DMARC, DKIM)…", "hint"));
  if (list.length) {
    const strip = el("div", null, "scstrip");
    [["high", "serious"], ["medium", "fix soon"], ["low", "minor"], ["info", cnt.info === 1 ? "note" : "notes"]].forEach(([k, w]) => {
      if (cnt[k]) strip.append(el("span", `${cnt[k]} ${w}`, "chip " + (SEV_LABEL[k][1] || "")));
    });
    body.append(strip, escReport(list, s && s.status === "done" ? platformOf(s.data) : null));
  } else if (s && s.status === "done") body.append(el("p", "No problems found.", "scok"));
  else if (!s || s.status === "running") body.append(el("p", "No TLS problems on this host. The other checks are still running.", "hint"));
  $("#screrun").disabled = !!(s && s.status === "running") || !scannable(r);
}
function closeSC() { if ($("#scdialog").open) $("#scdialog").close(); }
$("#scclose").onclick = closeSC; $("#scdone").onclick = closeSC;
$("#scdialog").addEventListener("click", e => { if (e.target === $("#scdialog")) closeSC(); });   // click on the backdrop
$("#scdialog").addEventListener("close", () => {
  scOpen = null;
  if (scReturn && document.contains(scReturn)) scReturn.focus();
});
$("#screrun").onclick = () => { if (scOpen) runSC(scOpen, scOpen.host === last.domain && scOpen.port === 443); };

/* Security view */
const SEC_TABS = [
  { id: "all", label: "All issues", test: f => f.severity !== "info" },
  { id: "high", label: "Serious", test: f => f.severity === "high" },
  { id: "medium", label: "Fix soon", test: f => f.severity === "medium" },
  { id: "low", label: "Minor", test: f => f.severity === "low" },
  { id: "info", label: "Notes", test: f => f.severity === "info" },
];
function secItems() {
  const items = [];
  for (const r of data) for (const f of hostFindings(r, false)) items.push({ target: r.target, r, f });
  if (scDomain && scDomain.status === "done")
    for (const f of scDomain.data.findings) items.push({ target: last.domain, r: null, f: { ...f, source: "DNS", where: fixWhere(f, null) }, domain: true });
  return items;
}
function updateSecCount() {
  if (!last) { $("#seccount").textContent = ""; return; }
  const n = secItems().filter(x => x.f.severity === "high" || x.f.severity === "medium").length;
  $("#seccount").textContent = n || "";
  $("#seccount").title = n ? `${n} serious or fix-soon findings` : "";
}
function scheduleSecurity() {
  if ($("#view-security").hidden) return;
  clearTimeout(secTimer); secTimer = setTimeout(renderSecurity, 200);
}
function secProgressText() {
  const hosts = data.filter(scannable);
  const done = hosts.filter(r => (scState.get(r.target) || {}).status === "done").length;
  if (scBatch) return `Checking ${fmt(scBatch.done)} of ${fmt(scBatch.total)}…`;
  return hosts.length ? `${fmt(done)} of ${fmt(hosts.length)} hosts checked` : "";
}
function renderSecurity() {
  clearTimeout(secTimer);
  if (!last) {
    $("#stitle").textContent = "Security"; $("#scactions").hidden = true; $("#skpis").replaceChildren(); $("#shead").hidden = true; $("#sfoot").hidden = true;
    $("#sfinding").textContent = "Run a search first. Its hosts' security findings appear here.";
    const e = el("div", null, "empty"); e.append(el("strong", "No search yet"), el("span", "Search a domain, then come back here to run ESC on every host it found."));
    $("#sbody").replaceChildren(e); return;
  }
  const hosts = data.filter(scannable);
  const done = hosts.filter(r => (scState.get(r.target) || {}).status === "done");
  const items = secItems(), all = items.map(x => x.f), c = counts(all);
  $("#stitle").textContent = `Security · ${last.domain}`;
  $("#scactions").hidden = false;
  $("#scprogress").textContent = secProgressText();
  $("#scall").hidden = !!scBatch; $("#scstop").hidden = !scBatch; $("#scstop").disabled = !!(scBatch && scBatch.stop);
  $("#scall").textContent = done.length === hosts.length && hosts.length ? "Scan all again" : done.length ? `Scan the other ${fmt(hosts.length - done.length)}` : `Scan all ${fmt(hosts.length)} hosts`;
  $("#scall").disabled = !hosts.length;

  // summary
  const k = $("#skpis"); k.replaceChildren();
  const v = document.createDocumentFragment(); v.append(fmt(done.length)); v.append(el("small", `of ${fmt(hosts.length)}`));
  k.append(kpi("Hosts checked by ESC", v, last.run_at ? "On a watchlist snapshot" : "TLS findings come from the search", "", true));
  k.append(kpi("Serious", fmt(c.high), c.high ? "Fix first" : "None", c.high ? "v-bad" : ""));
  k.append(kpi("Fix soon", fmt(c.medium), c.medium ? "Plan a fix" : "None", c.medium ? "v-warn" : ""));
  k.append(kpi("Minor", fmt(c.low), `${fmt(c.info)} notes`));
  const dn = scDomain && scDomain.status === "done" ? issueCount(counts(scDomain.data.findings)) : null;
  k.append(kpi("Email DNS", dn == null ? "—" : fmt(dn), scDomain ? (scDomain.status === "running" ? "Checking…" : scDomain.status === "error" ? scDomain.error : dn ? "SPF, DMARC, DKIM, CAA issues" : "SPF, DMARC, DKIM, CAA fine")
                                              : "Checked with Scan all", dn ? "v-warn" : dn == null ? "v-dim" : ""));
  const f = $("#sfinding"); f.replaceChildren();
  const badHosts = new Set(items.filter(x => x.f.severity === "high").map(x => x.target)).size;
  if (c.high) f.append(el("b", `${plural(c.high, "serious issue")} on ${plural(badHosts, "host")}`), ` and ${fmt(c.medium)} to fix soon.`);
  else if (c.medium) f.append(el("b", `${plural(c.medium, "issue")} to fix soon`), ", nothing serious.");
  else if (done.length) f.append("Nothing serious or urgent on the hosts checked so far.");
  else f.append("TLS findings from the search are shown. Run ESC to add headers, disclosure, exposed files, cookies, WordPress and email DNS checks.");
  if (!done.length && issueCount(c)) f.append(" Run ESC to check the rest.");

  // tabs
  const tb = $("#stabs"); tb.replaceChildren();
  for (const t of SEC_TABS) {
    const b = el("button", null, "tab"); b.type = "button"; b.setAttribute("role", "tab"); b.setAttribute("aria-selected", t.id === secSev);
    b.append(el("span", t.label), el("span", all.filter(t.test).length, "n num"));
    b.onclick = () => { secSev = t.id; renderSecurity(); };
    tb.append(b);
  }
  $("#shead").hidden = false;

  // list
  const q = $("#sfilter").value.trim().toLowerCase(), test = SEC_TABS.find(t => t.id === secSev).test;
  const shown = items.filter(x => test(x.f)).filter(x => !q || [x.target, x.f.title, x.f.category, x.f.detail].join(" ").toLowerCase().includes(q));
  const old = $("#sbody .scroll"), top = old ? old.scrollTop : 0;
  const wrap = el("div", null, "scroll"); wrap.tabIndex = 0; wrap.setAttribute("role", "region"); wrap.setAttribute("aria-label", "Security findings");
  if (!shown.length) {
    const e = el("div", null, "empty");
    e.append(el("strong", items.length ? "No findings in this view" : "No findings yet"),
             el("span", items.length ? "Try another tab or clear the filter." : hosts.length ? "Run ESC to check the hosts." : "No host answered, so there is nothing to check."));
    wrap.append(e);
  } else wrap.append(secGroup === "host" ? secByHost(shown) : secByIssue(shown));
  $("#sbody").replaceChildren(wrap); wrap.scrollTop = top;

  const reached = r => scState.get(r.target).data.reachable;
  const clean = done.filter(r => reached(r) && !issueCount(counts(hostFindings(r, false)))).length;
  const silent = done.filter(r => !reached(r)).length;
  const notRun = hosts.length - done.length;
  $("#sfoot").replaceChildren(el("span", `${fmt(shown.length)} findings shown` + (clean ? ` · ${plural(clean, "host")} with no issues` : "")
                                          + (silent ? ` · ${plural(silent, "host")} didn't answer` : "")),
                              el("span", notRun ? `${plural(notRun, "host")} not checked by ESC yet: only TLS findings are shown for them.` : "Every host that answers has been checked."));
  $("#sfoot").hidden = false;
}
function secHostHead(target, list, r, domain) {
  const head = el("div", null, "sgh");
  const t = el("div", null, "sgt"); t.append(el("span", target, "sgname"));
  if (domain) t.append(el("span", "Email and DNS", "tag"));
  else if (r && (scState.get(r.target) || {}).status === "running") { const run = el("span", null, "running"); run.append(el("span", null, "spin"), "Checking"); t.append(run); }
  else if (r && (scState.get(r.target) || {}).status !== "done") t.append(el("span", "TLS only, ESC not run", "tag"));
  else if (r) { const pl = platLabel(platformOf(scState.get(r.target).data)); if (pl) t.append(el("span", pl, "tag")); }
  const c = counts(list), chips = el("div", null, "sgc");
  [["high", "serious"], ["medium", "fix soon"], ["low", "minor"], ["info", "notes"]].forEach(([k, w]) => { if (c[k]) chips.append(el("span", `${c[k]} ${w}`, "chip " + (SEV_LABEL[k][1] || ""))); });
  head.append(t, chips);
  if (r) { const b = el("button", "Details", "ghost"); b.type = "button"; b.onclick = () => openSC(r, b); head.append(b); }
  else if (domain) { const b = el("button", "Check again", "ghost"); b.type = "button"; b.disabled = !!(scDomain && scDomain.status === "running"); b.onclick = () => runDomain(); head.append(b); }
  return head;
}
function secByHost(shown) {
  const groups = new Map();
  for (const x of shown) { const key = x.domain ? "\u0000dns" : x.target; if (!groups.has(key)) groups.set(key, { target: x.target, r: x.r, domain: !!x.domain, list: [] }); groups.get(key).list.push(x.f); }
  const order = [...groups.values()].sort((a, b) => (a.domain ? -1 : 0) - (b.domain ? -1 : 0)
    || (SEV_ORDER[worstSeverity(a.list)] - SEV_ORDER[worstSeverity(b.list)]) || issueCount(counts(b.list)) - issueCount(counts(a.list)) || a.target.localeCompare(b.target));
  const box = el("div", null, "sgroups");
  for (const g of order) {
    const sec = el("section", null, "sgroup"); sec.append(secHostHead(g.target, g.list, g.r, g.domain));
    const ul = el("ul", null, "sclist"); g.list.forEach(f => ul.append(findingItem(f))); sec.append(ul); box.append(sec);
  }
  return box;
}
function secByIssue(shown) {
  const norm = t => t.replace(/\b\d+ days\b/g, "N days").replace(/^Expired \d+/, "Expired N");
  const groups = new Map();
  for (const x of shown) {
    const key = x.f.category + "|" + norm(x.f.title);
    if (!groups.has(key)) groups.set(key, { f: { ...x.f, title: norm(x.f.title) }, hosts: [] });
    groups.get(key).hosts.push(x);
  }
  const order = [...groups.values()].sort((a, b) => bySeverity(a.f, b.f) || b.hosts.length - a.hosts.length);
  const box = el("div", null, "sgroups");
  for (const g of order) {
    const sec = el("section", null, "sgroup");
    const chips = el("div", null, "hostchips");
    g.hosts.slice(0, 60).forEach(x => {
      const b = el("button", x.domain ? `${x.target} (DNS)` : x.target, "hostchip"); b.type = "button";
      if (x.f.detail) b.title = x.f.detail;
      if (x.r) b.onclick = () => openSC(x.r, b); else b.disabled = true;
      chips.append(b);
    });
    if (g.hosts.length > 60) chips.append(el("span", `and ${g.hosts.length - 60} more`, "hint"));
    const f = { ...g.f, detail: `${plural(g.hosts.length, "host")} · ${g.f.category}` };
    const ul = el("ul", null, "sclist"); ul.append(findingItem(f, chips)); sec.append(ul); box.append(sec);
  }
  return box;
}
$$(".segbtn[data-group]").forEach(b => b.onclick = () => {
  secGroup = b.dataset.group; $$(".segbtn[data-group]").forEach(x => x.setAttribute("aria-pressed", x === b)); renderSecurity();
});
$("#sfilter").oninput = () => renderSecurity();
$("#scall").onclick = async () => {
  if (!last || scBatch) return;
  const gen = last, hosts = data.filter(scannable);
  const pending = hosts.filter(r => (scState.get(r.target) || {}).status !== "done");
  const todo = pending.length ? pending : hosts;
  if (!todo.length) return;
  if (!confirm(`Run ESC on ${plural(todo.length, "host")}?\n\nEach host gets about 30 ordinary read-only requests (pages, well-known file paths, `
               + `and for WordPress sites a few user and XML-RPC checks). No logins. It can take a few minutes.`)) return;
  const batch = { queue: [...todo], total: todo.length, done: 0, stop: false }; scBatch = batch;
  if (!scDomain || scDomain.status === "error" || !pending.length) runDomain();
  renderSecurity();
  const worker = async () => {
    while (!batch.stop && batch.queue.length && last === gen) {
      const r = batch.queue.shift();
      await runSC(r); batch.done++;
      if (!$("#view-security").hidden) $("#scprogress").textContent = secProgressText();
    }
  };
  await Promise.all(Array.from({ length: SC_WORKERS }, worker));
  if (scBatch === batch) scBatch = null;
  if (last === gen) { renderSecurity(); toast(batch.stop ? "Stopped. The results so far are shown." : `ESC finished on ${plural(batch.done, "host")}.`); }
};
$("#scstop").onclick = () => { if (scBatch) { scBatch.stop = true; $("#scstop").disabled = true; $("#scprogress").textContent = "Stopping after the hosts in progress…"; } };
$("#scsv").onclick = () => {
  const items = secItems();
  if (!items.length) { toast("No findings to export."); return; }
  const q = v => { let s = v == null ? "" : String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const rows = [["host", "platform", "severity", "category", "issue", "detail", "fix", "fix in", "from", "standards"].join(",")]
    .concat(items.sort((a, b) => bySeverity(a.f, b.f) || a.target.localeCompare(b.target))
      .map(x => [x.domain ? `${x.target} (domain DNS)` : x.target, x.r && (scState.get(x.r.target) || {}).status === "done" ? platLabel(platformOf(scState.get(x.r.target).data)) : "", x.f.severity, x.f.category, x.f.title, x.f.detail, x.f.fix, (WHERE[x.f.where] || {}).short || "", x.f.source, refsFor(x.f).join("; ")].map(q).join(",")));
  download(`security-${safeName()}.csv`, rows.join("\r\n"), "text/csv");
};

/* ---------- Theme ---------- */
function paintThemeButton() {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  const b = $("#theme"), label = `Switch to ${next} theme`;
  b.setAttribute("aria-label", label); b.title = label;
}
$("#theme").onclick = () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("ds-theme", next); } catch (e) { /* storage blocked: theme lasts this visit */ }
  paintThemeButton();
};
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", e => {
  let saved = null; try { saved = localStorage.getItem("ds-theme"); } catch (err) { /* ignore */ }
  if (!saved) { document.documentElement.dataset.theme = e.matches ? "dark" : "light"; paintThemeButton(); }
});

paintThemeButton();
showEmpty();
refreshCount();

/* ---------- Heartbeat: is each site up and answering correctly? ---------- */
const BEAT_EVERY = { 1: "Every minute", 2: "Every 2 min", 5: "Every 5 min", 10: "Every 10 min", 15: "Every 15 min", 30: "Every 30 min", 60: "Hourly" };
let beatOptions = null, beatTimer = null, beatEditing = null, beatOpenHist = new Set();
const pct = v => v == null ? "—" : `${v >= 99.995 ? "100" : v.toFixed(2)}%`;
const msText = v => v == null ? "—" : v >= 10000 ? `${(v / 1000).toFixed(1)} s` : `${fmt(v)} ms`;
const when = iso => iso ? new Date(iso).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }) : "—";
const CACHE_AGE = { 0: "Don't warn", 1: "1 hour", 6: "6 hours", 12: "12 hours", 24: "1 day", 72: "3 days" };
function ageText(s) {
  if (s == null) return "";
  if (s < 90) return `${s} s`; if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${(s / 3600).toFixed(1)} h`; return `${(s / 86400).toFixed(1)} days`;
}
function cacheLine(c) {   // [headline, detail, class]
  if (!c) return ["—", "", ""];
  const src = c.source || "";
  if (c.hit) return ["From cache", `${c.age_s != null ? ageText(c.age_s) + " old · " : ""}${src}`, "pos"];
  if (c.hit === false) {
    if (/not caching/.test(src)) return ["Not cached", "Cache on, page not stored", "warn"];
    return ["Built fresh", `Cache miss, copy refreshed · ${src}`, ""];
  }
  return ["No cache", "No cache marker or header", ""];
}

function beatState(m) {
  if (!m.enabled) return ["Paused", "warn"];
  if (m.running_since) return ["Checking", ""];
  if (m.state === "down") return ["Down", "neg"];
  if (!m.last_check) return ["Waiting", ""];
  if (m.fails > 0) return [`Failing (${m.fails} of ${m.fail_after})`, "warn"];
  if ((m.warnings || []).length) return ["Up, with warnings", "warn"];
  return ["Up", "pos"];
}
async function refreshBeatCount() {
  try { const d = await api("/api/monitors"); const down = d.monitors.filter(m => m.enabled && m.state === "down").length; $("#beatcount").textContent = down ? `${down} down` : (d.monitors.length || ""); } catch { /* ignore */ }
}
function beatBar(recent) {
  const b = el("div", null, "beats"); b.setAttribute("role", "img");
  const pad = Math.max(0, 30 - recent.length), shown = recent.slice(-30);
  for (let i = 0; i < pad; i++) b.append(el("i", null, "none"));
  shown.forEach(x => { const i = el("i", null, x.ok ? (x.slow ? "slow" : "") : "bad"); i.title = `${when(x.at)} · ${x.ok ? "OK" : x.problem} · ${x.status ?? "no answer"} · ${msText(x.ms)}${x.cache ? ` · cache ${x.cache}` : ""}`; b.append(i); });
  const bad = shown.filter(x => !x.ok).length;
  b.setAttribute("aria-label", shown.length ? `Last ${shown.length} checks: ${bad} failed` : "No checks yet");
  return b;
}
async function toggleBeatHistory(m, row) {
  const next = row.nextElementSibling;
  if (next && next.classList.contains("history")) { next.remove(); beatOpenHist.delete(m.id); return; }
  beatOpenHist.add(m.id);
  const tr = el("tr", null, "history"); const td = el("td"); td.colSpan = 7; tr.append(td); row.after(tr);
  td.append(el("div", "Loading history…", "hint"));
  try {
    const d = await api(`/api/monitors/${m.id}/history`);
    const box = el("div", null, "bhist");
    const days = el("div");
    days.append(el("h3", "Uptime by day (UTC)"));
    const dl = el("div", null, "bdays");
    if (!d.daily.length) dl.append(el("span", "No checks yet"));
    d.daily.forEach(x => { const s = el("span", `${x.day.slice(5)} · ${pct(100 * x.up / x.checks)} · ${msText(x.avg_ms)}${x.cache_checks ? ` · cache hits ${Math.round(100 * x.cache_hits / x.cache_checks)}%` : ""}`); if (x.up < x.checks) s.className = "v-warn"; dl.append(s); });
    days.append(dl); box.append(days);
    const inc = el("div"); inc.append(el("h3", "Outages"));
    const ol = el("ol");
    if (!d.incidents.length) ol.append(el("li", "No outages recorded."));
    d.incidents.forEach(i => {
      const li = el("li");
      li.append(el("span", when(i.started), "num"));
      const t = el("span", null, "changes");
      t.append(el("b", i.ended ? `Down until ${when(i.ended)}` : "Still down"), ` · ${i.reason}`);
      const sent = i.alert_down ? Object.entries(i.alert_down).map(([k, v]) => `${k}: ${v}`).join(", ") : "";
      if (sent) t.append(` · alert ${sent}`);
      li.append(t, el("span", "")); ol.append(li);
    });
    inc.append(ol); box.append(inc);
    if (d.failures.length) {
      const f = el("div"); f.append(el("h3", "Recent failed checks"));
      const fl = el("ol");
      d.failures.slice(0, 15).forEach(x => { const li = el("li"); li.append(el("span", when(x.at), "num"), el("span", `${x.status ?? "no answer"} · ${msText(x.ms)} · ${x.problem}`, "changes"), el("span", "")); fl.append(li); });
      f.append(fl); box.append(f);
    }
    td.replaceChildren(box);
  } catch (err) { td.replaceChildren(el("div", err.message, "hint")); }
}
function renderBeats(d) {
  beatOptions = d.options; alertStatus = d.alerts;
  const as = $("#balertstate"); as.replaceChildren(el("span", "Alerts:"),
    el("span", d.alerts.email ? "Email on" : "Email off", "chip " + (d.alerts.email ? "pos" : "")),
    el("span", d.alerts.teams ? "Teams on" : "Teams off", "chip " + (d.alerts.teams ? "pos" : "")));
  const ms = d.monitors, on = ms.filter(m => m.enabled);
  const down = on.filter(m => m.state === "down"), warn = on.filter(m => m.state !== "down" && (m.fails > 0 || (m.warnings || []).length));
  $("#beatcount").textContent = down.length ? `${down.length} down` : (ms.length || "");
  const bf = $("#bfinding"); bf.replaceChildren();
  if (!ms.length) bf.append("Sites added here are loaded every few minutes, the way a visitor's browser would, and you're alerted when one stops answering correctly and when it recovers.");
  else if (down.length) bf.append(el("b", `${down.map(m => m.name).join(", ")} ${down.length > 1 ? "are" : "is"} down.`), ` ${plural(on.length, "site")} monitored.`);
  else if (warn.length) bf.append(el("b", warn.length === 1 ? `${warn[0].name} needs a look.` : `${plural(warn.length, "site")} need a look.`),
    on.length > warn.length ? ` The other ${plural(on.length - warn.length, "site")} ${on.length - warn.length > 1 ? "are" : "is"} up.` : " All sites are answering.");
  else if (!on.length) bf.append("All monitors are paused.");
  else bf.append(on.length === 1 ? `${on[0].name} is up.` : `All ${plural(on.length, "monitored site")} are up.`);

  const k = $("#bkpis"); k.replaceChildren();
  if (ms.length) {
    const days = on.map(m => m.uptime_day).filter(v => v != null);
    const avg = days.length ? days.reduce((a, b) => a + b, 0) / days.length : null;
    k.append(kpi("Down now", fmt(down.length), down.length ? "Alert sent when it went down" : "All answering", down.length ? "v-bad" : "", true),
             kpi("Up", fmt(on.length - down.length), `of ${plural(on.length, "active site")}`),
             kpi("Need a look", fmt(warn.length), "Failing checks, slow or missing headers", warn.length ? "v-warn" : ""),
             kpi("Average uptime, 24 h", pct(avg), "Across active sites"));
  }
  const body = $("#bbody");
  if (!ms.length) {
    const e = el("div", null, "empty"); e.append(el("strong", "No sites monitored yet"), el("span", "Choose Add site to start checking a web address every few minutes."));
    body.replaceChildren(e); return false;
  }
  const table = el("table"); const head = el("tr");
  [["Site", "b-site"], ["Status", "b-status"], ["Last 30 checks", "b-bar"], ["Response", "b-ms r"], ["Cache / service", "b-cache"], ["Uptime 24 h", "b-up r"], ["", "w-actions r"]]
    .forEach(([t, c]) => { const th = el("th", t, c); th.scope = "col"; head.append(th); });
  const thead = el("thead"); thead.append(head); table.append(thead);
  const tbody = el("tbody"); let busy = false;
  for (const m of ms) {
    const [label, cls] = beatState(m);
    const due = m.enabled && Date.parse(m.next_run) <= Date.now() + 3000;
    busy = busy || !!m.running_since || due || (m.enabled && !m.last_check);
    const tr = el("tr");
    const c1 = el("td", null, "b-site"); const l1 = el("div", m.name, "l1"); l1.style.fontWeight = 550; c1.append(l1);
    const addr = m.kind === "tcp" ? m.url.replace(/^tcp:\/\//, "") : m.url;
    const l2 = el("div", (m.group_name ? `${m.group_name} · ` : "") + addr, "l2"); l2.title = `${addr}\n${BEAT_EVERY[m.every_minutes] || m.every_minutes + " min"} · expects ${m.expect_status}${m.expect_text ? ` · must contain "${m.expect_text}"` : ""} · alert after ${plural(m.fail_after, "failed check")}`;
    c1.append(l2); tr.append(c1);
    const c2 = el("td", null, "b-status");
    const chip = el("span", null, "chip " + cls);
    if (label === "Checking") chip.append(el("span", null, "spin"), " Checking"); else chip.textContent = label;
    c2.append(el("div", null, "l1")); c2.firstChild.append(chip);
    const lr = m.last_result || {};
    const why = m.state === "down" ? `Since ${when(m.down_since)} · ${(lr.problems || []).join("; ")}`
      : (lr.problems || []).length ? lr.problems.join("; ")
      : (m.warnings || []).length ? m.warnings.join("; ")
      : m.last_check ? `Checked ${ago(m.last_check)}` : m.enabled ? "First check within a few seconds" : "Paused";
    const pausedWhy = m.paused_at ? `Paused since ${when(m.paused_at)} · no checks or alerts until resumed` : "Paused · no checks or alerts until resumed";
    const shown = m.enabled ? why : pausedWhy;
    const w = el("div", shown, "l2"); w.title = shown; c2.append(w); tr.append(c2);
    if (!m.enabled) tr.classList.add("paused");
    const c3 = el("td", null, "b-bar"); c3.append(beatBar(m.recent || [])); tr.append(c3);
    const c4 = el("td", null, "b-ms r");
    c4.append(el("div", msText(lr.ms), "l1 num " + (lr.ms > m.max_ms ? "v-warn" : "")), el("div", `avg ${msText(m.avg_ms_day)}`, "l2"));
    tr.append(c4);
    const [ch, cd, ccls] = m.kind === "tcp"
      ? [lr.service || "Server", !m.last_check ? "" : (lr.problems || []).length ? "No connection" : lr.detail || "Connected", ""]
      : cacheLine(lr.cache);
    const cc = el("td", null, "b-cache");
    const cl1 = el("div", null, "l1"); cl1.append(el("span", ch, "chip " + ccls)); cc.append(cl1);
    const cl2 = el("div", [cd, m.cache_hits_day != null ? `hits ${m.cache_hits_day}% (24 h)` : ""].filter(Boolean).join(" · "), "l2");
    cl2.title = (lr.cache && lr.cache.layers || []).join(" | ") || cd; cc.append(cl2); tr.append(cc);
    const c5 = el("td", null, "b-up r");
    c5.append(el("div", pct(m.uptime_day), "l1 num " + (m.uptime_day != null && m.uptime_day < 99 ? "v-warn" : "")), el("div", `7 d ${pct(m.uptime_week)}`, "l2"));
    tr.append(c5);
    const c6 = el("td", null, "w-actions"); const acts = el("div", null, "wactions");
    const mk = (lbl, fn) => { const b = el("button", lbl, "ghost"); b.type = "button"; b.onclick = fn; acts.append(b); return b; };
    mk("History", () => toggleBeatHistory(m, tr));
    const pb = mk(m.enabled ? "Pause" : "Resume", async () => {
      pb.disabled = true;
      try { await api(`/api/monitors/${m.id}`, { method: "PATCH", body: { enabled: !m.enabled } }); toast(m.enabled ? `${m.name} paused.` : `${m.name} resumed; checking now.`); loadBeats(); }
      catch (err) { pb.disabled = false; toast(err.message); }
    });
    pb.setAttribute("aria-label", `${m.enabled ? "Pause" : "Resume"} checks for ${m.name}`);
    const mw = el("div", null, "menuwrap"); const mb = el("button", "⋯", "ghost"); mb.type = "button";
    mb.setAttribute("aria-haspopup", "menu"); mb.setAttribute("aria-expanded", "false"); mb.setAttribute("aria-label", `More actions for ${m.name}`);
    const menu = el("div", null, "menu"); menu.setAttribute("role", "menu"); menu.hidden = true;
    const mi = (lbl, fn, cls2) => { const b = el("button", lbl, cls2 || ""); b.type = "button"; b.setAttribute("role", "menuitem"); b.onclick = fn; menu.append(b); };
    if (m.enabled && !m.running_since)
      mi("Check now", async () => { try { await api(`/api/monitors/${m.id}/run`, { method: "POST", body: {} }); toast(`${m.name} queued.`); loadBeats(); } catch (err) { toast(err.message); } });
    mi("Edit settings", () => openBeatDialog(m));
    if (m.watch_scripts && (m.warnings || []).some(x => x.startsWith("Page scripts changed")))
      mi("Accept current scripts", async () => {
        if (!confirm(`Accept the scripts ${m.name} loads now as the approved set? Do this only once you know the change was intended.`)) return;
        try { await api(`/api/monitors/${m.id}`, { method: "PATCH", body: { accept_scripts: true } }); toast("Scripts accepted."); loadBeats(); } catch (err) { toast(err.message); }
      });
    mi("Remove and delete history", async () => {
      if (!confirm(`Stop monitoring ${m.name} and delete its history?`)) return;
      try { await api(`/api/monitors/${m.id}`, { method: "DELETE", body: {} }); toast(`${m.name} removed.`); loadBeats(); } catch (err) { toast(err.message); }
    }, "v-bad");
    mb.onclick = e => { e.stopPropagation(); const open = menu.hidden; $$(".menu").forEach(x => { x.hidden = true; }); menu.hidden = !open; mb.setAttribute("aria-expanded", open); if (open) menu.querySelector("button").focus(); };
    mw.append(mb, menu); acts.append(mw); c6.append(acts); tr.append(c6);
    tbody.append(tr);
    if (beatOpenHist.has(m.id)) { beatOpenHist.delete(m.id); toggleBeatHistory(m, tr); }
  }
  table.append(tbody);
  const wrap = el("div", null, "scroll"); wrap.append(table); body.replaceChildren(wrap);
  return busy;
}
async function loadBeats() {
  clearTimeout(beatTimer);
  try {
    const busy = renderBeats(await api("/api/monitors"));
    if (!$("#view-beat").hidden) beatTimer = setTimeout(loadBeats, busy ? 4000 : 20000);
  } catch (err) {
    const box = el("div", null, "error"); box.append(el("span", err.message)); $("#bbody").replaceChildren(box);
  }
}
function beatForm() {
  return { url: $("#burl").value, name: $("#bname").value, every_minutes: Number($("#bevery").value), fail_after: Number($("#bfail").value),
           expect_status: $("#bstatus").value, max_ms: Number($("#bms").value), expect_text: $("#btext").value,
           headers: $$("#bheaders input:checked").map(i => i.value),
           expect_cache: $("#bcache").checked, cache_max_hours: Number($("#bcacheage").value),
           watch_scripts: $("#bscripts").checked, group_name: $("#bgroup").value };
}
const SERVER_RE = /^(tcp:\/\/)?(\[[0-9a-f:.]+\]|[^\s:/\[\]]+):\d{1,5}\/?$/i;
const isServerAddr = s => SERVER_RE.test(s.trim()) && !/^https?:\/\//i.test(s.trim());
function beatKindUI() {
  const server = isServerAddr($("#burl").value);
  $$("#bdialog .webonly").forEach(x => { x.hidden = server; });
  const min = (beatOptions && beatOptions.server_min_every) || 5;
  $$("#bevery option").forEach(o => { o.disabled = server && Number(o.value) < min; });
  if (server && Number($("#bevery").value) < min) $("#bevery").value = String(min);
  const port = server ? Number($("#burl").value.trim().replace(/\/$/, "").split(":").pop()) : null;
  $("#bkind").textContent = !$("#burl").value.trim() ? "" : server
    ? `Server check: connects to port ${port}${SERVICE_HINT[port] ? ` (${SERVICE_HINT[port]})` : ""}, reads the greeting and disconnects. No sign-in. At most every ${min} minutes.`
    : "Web check: loads the page like a visitor's browser.";
}
const SERVICE_HINT = { 21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 110: "POP3", 143: "IMAP", 389: "LDAP", 443: "TLS: certificate expiry is read", 445: "SMB",
  465: "SMTPS, certificate expiry is read", 587: "SMTP", 636: "LDAPS, certificate expiry is read", 993: "IMAPS, certificate expiry is read", 995: "POP3S, certificate expiry is read",
  1433: "SQL Server", 1521: "Oracle", 2375: "Docker API without TLS: will warn", 2376: "Docker API, TLS", 3306: "MySQL/MariaDB: can't be checked", 3389: "Remote Desktop",
  5432: "PostgreSQL", 5985: "WinRM", 5986: "WinRM, TLS", 6379: "Redis", 8443: "TLS: certificate expiry is read", 27017: "MongoDB" };
$("#burl").addEventListener("input", beatKindUI);
async function openBeatDialog(m) {
  if (!beatOptions) { try { const d = await api("/api/monitors"); beatOptions = d.options; alertStatus = d.alerts; } catch (err) { toast(err.message); return; } }
  beatEditing = m ? m.id : null;
  const v = m || { ...beatOptions.defaults, url: "", name: "" };
  $("#bdtitle").textContent = m ? `Edit ${m.name}` : "Add site or server";
  $("#bsave").textContent = m ? "Save changes" : "Start monitoring";
  $("#burl").value = v.url; $("#bname").value = v.name; $("#bstatus").value = v.expect_status; $("#bms").value = v.max_ms; $("#btext").value = v.expect_text || "";
  const ev = $("#bevery"); ev.replaceChildren(...beatOptions.every_minutes.map(n => { const o = el("option", BEAT_EVERY[n] || `Every ${n} min`); o.value = n; o.selected = n === v.every_minutes; return o; }));
  const fa = $("#bfail"); fa.replaceChildren(...beatOptions.fail_after.map(n => { const o = el("option", n === 1 ? "1 failed check" : `${n} failed checks in a row`); o.value = n; o.selected = n === v.fail_after; return o; }));
  const hb = $("#bheaders"); hb.replaceChildren();
  Object.entries(beatOptions.headers).forEach(([key, lbl]) => { const l = el("label"); const i = el("input"); i.type = "checkbox"; i.value = key; i.checked = (v.headers || []).includes(key); l.append(i, lbl); hb.append(l); });
  $("#bcache").checked = !!v.expect_cache;
  $("#bscripts").checked = !!v.watch_scripts;
  const ca = $("#bcacheage"); ca.replaceChildren(...(beatOptions.cache_max_hours || [0]).map(n => { const o = el("option", CACHE_AGE[n] || `${n} h`); o.value = n; o.selected = n === (v.cache_max_hours || 0); return o; }));
  $("#bgroup").value = v.group_name || "";
  $("#bgroups").replaceChildren(...(beatOptions.groups || []).map(g => { const o = el("option"); o.value = g; return o; }));
  if (m && m.kind === "tcp") $("#burl").value = m.url.replace(/^tcp:\/\//, "");
  beatKindUI();
  $("#btest").hidden = true;
  $("#bchannels").textContent = channelsText().replace("changes will only show here", "outages will only show here");
  $("#bdialog").showModal(); $("#burl").focus();
}
$("#badd").onclick = () => openBeatDialog(null);
$("#bimport").onclick = () => openImport();
$("#bcancel").onclick = () => $("#bdialog").close();
$("#btestbtn").onclick = async () => {
  const box = $("#btest"), b = $("#btestbtn");
  box.hidden = false; box.className = "btest"; box.replaceChildren(el("span", "Checking…"));
  b.disabled = true;
  try {
    const { result: r } = await api("/api/monitors/test", { method: "POST", body: beatForm() });
    const pass = !r.problems.length;
    box.className = "btest " + (pass ? "pass" : "fail");
    const head = el("b", pass ? "Passed" : "Would count as down");
    if (r.kind === "tcp") box.replaceChildren(head, ` · ${r.service} · ${msText(r.ms)}${r.detail ? ` · ${r.detail}` : ""}`);
    else box.replaceChildren(head, ` · ${r.status ?? "no answer"} · ${msText(r.ms)} · ${fmt(r.bytes)} bytes${r.final_url ? ` · ended at ${r.final_url}` : ""}`);
    if (r.cache) { const [ch, cd] = cacheLine(r.cache); box.append(el("div", `Page cache: ${ch}${cd ? ` · ${cd}` : ""}`)); }
    const list = [...r.problems, ...r.warnings];
    if (list.length) { const ul = el("ul"); list.forEach(x => ul.append(el("li", x))); box.append(ul); }
  } catch (err) { box.className = "btest fail"; box.replaceChildren(el("span", err.message)); }
  finally { b.disabled = false; }
};
$("#bform").onsubmit = async e => {
  e.preventDefault();
  try {
    if (beatEditing) await api(`/api/monitors/${beatEditing}`, { method: "PATCH", body: beatForm() });
    else await api("/api/monitors", { method: "POST", body: beatForm() });
    $("#bdialog").close(); toast(beatEditing ? "Saved." : "Monitoring started. The first check runs within a few seconds."); loadBeats();
  } catch (err) { toast(err.message); }
};
refreshBeatCount();


/* ---------- Import a list ---------- */
async function openImport() {
  if (!beatOptions) { try { const d = await api("/api/monitors"); beatOptions = d.options; alertStatus = d.alerts; } catch (err) { toast(err.message); return; } }
  $("#ievery").replaceChildren(...beatOptions.every_minutes.map(n => { const o = el("option", BEAT_EVERY[n] || `Every ${n} min`); o.value = n; o.selected = n === 5; return o; }));
  $("#ifail").replaceChildren(...beatOptions.fail_after.map(n => { const o = el("option", n === 1 ? "1 failed check" : `${n} failed checks in a row`); o.value = n; o.selected = n === 2; return o; }));
  $("#bgroups").replaceChildren(...(beatOptions.groups || []).map(g => { const o = el("option"); o.value = g; return o; }));
  $("#ipreview").replaceChildren(); $("#iadd").disabled = true; $("#iadd").textContent = "Add";
  $("#idialog").showModal(); $("#itext").focus();
}
function importBody(apply) {
  return { text: $("#itext").value, every_minutes: Number($("#ievery").value), fail_after: Number($("#ifail").value),
           group_name: $("#igroup").value, apply };
}
const IMPORT_STATUS = { ready: ["Ready", "pos"], added: ["Added", "pos"], duplicate: ["Already there", ""], error: ["Needs fixing", "neg"], skipped: ["Skipped", "warn"] };
function renderImport(items, done) {
  const n = s => items.filter(i => i.status === s).length;
  const ready = n("ready"), kinds = k => items.filter(i => i.status === "ready" && i.kind === k).length;
  const box = $("#ipreview"); box.replaceChildren();
  const sum = el("p", null, "ires");
  if (done) sum.append(el("b", `${plural(n("added"), "item")} added.`), " First checks start within a few seconds.");
  else sum.append(el("b", `${fmt(ready)} ready to add`), ready ? ` (${[kinds("web") && plural(kinds("web"), "web check"), kinds("server") && plural(kinds("server"), "server check"), kinds("domain") && plural(kinds("domain"), "domain")].filter(Boolean).join(", ")})` : "");
  const extra = [n("duplicate") && `${fmt(n("duplicate"))} already monitored`, n("error") && `${fmt(n("error"))} need fixing`, n("skipped") && `${fmt(n("skipped"))} skipped`].filter(Boolean);
  if (extra.length) sum.append(` · ${extra.join(" · ")}`);
  box.append(sum);
  const table = el("table", null, "itable"); const head = el("tr");
  ["Row", "Type", "Name", "Address", "Group", "Result"].forEach(h => { const th = el("th", h); th.scope = "col"; head.append(th); });
  const thead = el("thead"); thead.append(head); table.append(thead);
  const tb = el("tbody");
  const order = { error: 0, skipped: 1, ready: 2, added: 2, duplicate: 3 };
  [...items].sort((a, b) => order[a.status] - order[b.status] || a.line - b.line).forEach(i => {
    const tr = el("tr");
    const [lbl, cls] = IMPORT_STATUS[i.status] || [i.status, ""];
    tr.append(el("td", i.line, "num"), el("td", { web: "Web", server: "Server", domain: "Domain" }[i.kind] || "—"),
              el("td", i.name || "—"), el("td", i.address || "—", "mono"), el("td", i.group_name || "—"));
    const r = el("td"); r.append(el("span", lbl, "chip " + cls)); if (i.message) r.append(el("div", i.message, "l2 wrap")); tr.append(r);
    tb.append(tr);
  });
  table.append(tb); box.append(table);
  $("#iadd").disabled = done || !ready; $("#iadd").textContent = !done && ready ? `Add ${fmt(ready)}` : "Add";
}
async function importPreview() {
  if (!$("#itext").value.trim()) { toast("Paste the rows from Excel, or choose a CSV file."); return; }
  try { renderImport((await api("/api/monitors/import", { method: "POST", body: importBody(false) })).items, false); }
  catch (err) { $("#ipreview").replaceChildren(el("p", err.message, "ires v-bad")); $("#iadd").disabled = true; }
}
$("#ifile").onchange = async () => {
  const f = $("#ifile").files[0]; if (!f) return;
  if (f.size > 60000) { toast("That file is larger than about 60 KB. Split it into parts and import each."); $("#ifile").value = ""; return; }
  $("#itext").value = await f.text(); $("#ifilename").textContent = f.name; $("#ifile").value = "";
  importPreview();
};
$("#ipreviewbtn").onclick = importPreview;
["#ievery", "#ifail", "#igroup"].forEach(s => $(s).addEventListener("change", () => { if ($("#ipreview").childElementCount) importPreview(); }));
$("#iadd").onclick = async () => {
  const b = $("#iadd"); b.disabled = true;
  try {
    const d = await api("/api/monitors/import", { method: "POST", body: importBody(true) });
    renderImport(d.items, true); toast(`${plural(d.created, "item")} added.`);
    beatOptions = null; refreshBeatCount(); if (!$("#view-beat").hidden) loadBeats(); if (!$("#view-status").hidden) loadStatus();
  } catch (err) { toast(err.message); b.disabled = false; }
};
$("#icancel").onclick = () => $("#idialog").close();
$("#iclose").onclick = () => $("#idialog").close();

/* ---------- Status board ---------- */
var statusTimer = null, statusOkAt = 0, statusErr = "";
const ST_ORDER = { down: 0, warn: 1, wait: 2, up: 3, paused: 4 };
const ST_STALE_S = 45;   // the board refreshes every 15 s; three missed refreshes means it is no longer up to date
function dur(iso) {
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 90) return `${Math.max(1, Math.round(s))} s`; const m = Math.round(s / 60);
  if (m < 60) return `${m} min`; if (m < 2880) return `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ""}`;
  return `${Math.round(m / 1440)} days`;
}
// A check is overdue when it is more than two intervals (plus 3 minutes) late: the app's checker has probably stopped.
function overdue(m) {
  return m.enabled && m.last_check && Date.now() - Date.parse(m.last_check) > ((m.every_minutes || 5) * 120 + 180) * 1000;
}
function monitorTile(m) {
  const lr = m.last_result || {};
  const tcp = m.kind === "tcp";
  const addr = tcp ? m.url.replace(/^tcp:\/\//, "") : m.url.replace(/^https?:\/\//, "").replace(/\/$/, "");
  const checked = m.last_check ? ` · checked ${ago(m.last_check)}` : "";
  const late = overdue(m);
  let st;
  if (!m.enabled) st = ["paused", "Paused", m.paused_at ? `Paused since ${when(m.paused_at)}` : "Paused"];
  else if (m.state === "down") st = ["down", m.down_since ? `Down ${dur(m.down_since)}` : "Down",
    `${(lr.problems || []).join("; ") || "Not answering"}${m.down_since ? ` · since ${when(m.down_since)}` : ""}${checked}`];
  else if (!m.last_check) st = ["wait", "Waiting", "First check within a few seconds"];
  else if (late) st = ["warn", "Not checked recently", `Last checked ${ago(m.last_check)}; checks may have stopped`];
  else if (m.fails > 0) st = ["warn", `Failing ${m.fails}/${m.fail_after}`, `${(lr.problems || []).join("; ")}${checked}`];
  else if ((m.warnings || []).length) st = ["warn", "Up · needs a look", `${m.warnings.join("; ")}${checked}`];
  else st = ["up", "Up", `${msText(lr.ms)}${checked}`];
  return { key: "m" + m.id, kind: tcp ? (lr.service || "Server") : "Web", name: m.name, addr, uptime: m.enabled ? m.uptime_day : null,
           group: m.group_name || (tcp ? "Servers" : "Web sites"), cls: st[0], label: st[1], detail: st[2], late };
}
function watchTile(w) {
  const s = w.latest && w.latest.summary;
  let st;
  if (!w.enabled) st = ["paused", "Paused", "Watch paused"];
  else if (!s) st = ["wait", w.last_error ? "Check failed" : "Waiting", w.last_error ? "The last check failed" : "Not checked yet"];
  else if (s.next && s.next.days < 0) st = ["down", "Certificate expired", `${s.next.target} expired ${plural(-s.next.days, "day")} ago`];
  else if (s.broken) st = ["warn", `${plural(s.broken, "certificate")} need${s.broken === 1 ? "s" : ""} attention`, s.next ? `Next expiry ${s.next.target} in ${plural(s.next.days, "day")}` : ""];
  else if (s.next && s.next.days <= 30) st = ["warn", `Expires in ${plural(s.next.days, "day")}`, `${s.next.target}${s.expiring30 > 1 ? ` and ${fmt(s.expiring30 - 1)} more within 30 days` : ""}`];
  else st = ["up", "OK", s.next ? `Next expiry in ${plural(s.next.days, "day")}` : `${fmt(s.live)} live hosts`];
  return { key: "w" + w.id, kind: "Domain", name: w.domain, addr: `checked ${ago(w.last_run)}`, uptime: undefined,
           group: "Domains (certificates)", cls: st[0], label: st[1], detail: st[2] };
}
function renderStatus(mons, watches) {
  const all = [...mons.map(monitorTile), ...watches.map(watchTile)];
  const count = c => all.filter(t => t.cls === c).length;
  $("#statuscount").textContent = count("down") ? `${count("down")} down` : (all.length || "");
  const f = $("#stfinding"); f.replaceChildren();
  const down = all.filter(t => t.cls === "down");
  const live = mons.filter(m => m.enabled && m.last_check), late = live.filter(overdue);
  if (live.length && late.length === live.length) {
    const newest = live.map(m => m.last_check).sort().pop();
    f.append(el("b", `Checks have stopped: nothing has been checked since ${when(newest)}.`, "v-bad"), " The statuses below are out of date. Restart Domain Search (docker compose up -d).");
  } else if (!all.length) f.append("Nothing to show yet. Add web sites and servers on the Heartbeat tab, or import your list there.");
  else if (down.length) f.append(el("b", `${down.length} down: ${down.slice(0, 6).map(t => t.name).join(", ")}${down.length > 6 ? "…" : ""}.`), ` ${plural(all.length, "item")} on the board.`);
  else if (count("warn")) f.append(el("b", `${plural(count("warn"), "item")} need${count("warn") === 1 ? "s" : ""} a look.`), " Nothing is down.");
  else f.append(`All ${plural(all.length - count("paused") - count("wait"), "item")} are up.`);
  const k = $("#stkpis"); k.replaceChildren();
  if (all.length) k.append(kpi("Down now", fmt(count("down")), count("down") ? "Alerts go out when set up" : "Nothing down", count("down") ? "v-bad" : "", true),
                           kpi("Needs a look", fmt(count("warn")), "Failing, slow, warnings or expiring", count("warn") ? "v-warn" : ""),
                           kpi("Up", fmt(count("up")), `of ${plural(all.length, "item")}`),
                           kpi("Waiting", fmt(count("wait")), "Not checked yet"),
                           kpi("Paused", fmt(count("paused")), "No checks or alerts"));
  const q = $("#stfilter").value.trim().toLowerCase(), probs = $("#stproblems").checked;
  const shown = all.filter(t => (!probs || t.cls === "down" || t.cls === "warn")
    && (!q || `${t.name} ${t.addr} ${t.group} ${t.kind}`.toLowerCase().includes(q)));
  const groups = new Map();
  shown.forEach(t => { if (!groups.has(t.group)) groups.set(t.group, []); groups.get(t.group).push(t); });
  const names = [...groups.keys()].sort((a, b) => (a.startsWith("Domains") - b.startsWith("Domains"))
    || (groups.get(b).some(t => t.cls === "down") - groups.get(a).some(t => t.cls === "down")) || a.localeCompare(b));
  const body = $("#stbody"); body.replaceChildren();
  if (all.length && !shown.length) body.append(el("div", probs ? "Nothing needs attention." : "Nothing matches the filter.", "empty stempty"));
  for (const g of names) {
    const list = groups.get(g).sort((a, b) => ST_ORDER[a.cls] - ST_ORDER[b.cls] || a.name.localeCompare(b.name));
    const sec = el("section", null, "stgroup"); sec.setAttribute("aria-label", g);
    const h = el("h2", g); const n = c => list.filter(t => t.cls === c).length;
    const d = n("down"), w = n("warn"), u = n("up"), active = list.length - n("paused");
    const hc = el("span", null, "stcount");
    if (d) hc.append(el("b", `${d} down`, "v-bad"), " · ");
    if (w) hc.append(el("b", `${w} need${w === 1 ? "s" : ""} a look`, "v-warn"), " · ");
    hc.append(`${u} of ${active} OK`); if (list.length > active) hc.append(` · ${n("paused")} paused`);
    const bar = el("span", null, "stbar"); bar.setAttribute("aria-hidden", "true");
    [["down", d], ["warn", w], ["up", u], ["wait", n("wait")], ["paused", n("paused")]].forEach(([c, k]) => {
      if (k) { const s = el("i", null, c); s.style.flexGrow = k; bar.append(s); }
    });
    h.append(hc, bar);
    sec.append(h);
    const grid = el("div", null, "tiles");
    list.forEach(t => {
      const tile = el("div", null, "tile " + t.cls + (t.late ? " late" : "")); tile.title = `${t.name}\n${t.addr}\n${t.label}${t.detail ? `\n${t.detail}` : ""}${t.uptime != null ? `\n${pct(t.uptime)} up in 24 h` : ""}`;
      tile.setAttribute("role", "group"); tile.setAttribute("aria-label", `${t.name}: ${t.label}`);
      tile.append(el("div", t.name, "tn"), el("div", `${t.kind} · ${t.addr}`, "ta"));
      const row = el("div", null, "trow");
      row.append(el("span", t.label, "chip " + ({ down: "neg", warn: "warn", up: "pos" }[t.cls] || "")));
      if (t.uptime !== undefined) row.append(el("span", t.uptime == null ? "" : `${pct(t.uptime)} 24 h`, "num tup"));
      tile.append(row, el("div", t.detail, "td"));
      grid.append(tile);
    });
    sec.append(grid); body.append(sec);
  }
}
async function loadStatus() {
  clearTimeout(statusTimer);
  try {
    const [m, w] = await Promise.all([api("/api/monitors"), api("/api/watches")]);
    renderStatus(m.monitors, w.watches); statusOkAt = Date.now(); statusErr = "";
  } catch (err) {
    statusErr = err.message || "No answer";
    if (!statusOkAt) $("#stbody").replaceChildren(el("div", statusErr, "empty"));
  }
  statusClock();
  if (!$("#view-status").hidden) statusTimer = setTimeout(loadStatus, 15000);
}
// "Updated 12 s ago", turning red when the board itself has stopped updating (app stopped, PC off the network …).
function statusClock() {
  const c = $("#stclock"); if (!c || $("#view-status").hidden) return;
  if (!statusOkAt) { c.textContent = statusErr ? `Can't reach Domain Search: ${statusErr}` : ""; c.className = "stclock" + (statusErr ? " stale" : ""); return; }
  const s = (Date.now() - statusOkAt) / 1000, at = new Date(statusOkAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const stale = s > ST_STALE_S;
  c.className = "stclock" + (stale ? " stale" : "");
  c.textContent = stale ? `Not updated since ${at} (${dur(new Date(statusOkAt).toISOString())} ago)${statusErr ? `: ${statusErr}` : ""}. The board is out of date.`
                        : `Updated ${at} · ${Math.round(s)} s ago`;
}
setInterval(statusClock, 1000);
$("#stfilter").addEventListener("input", () => loadStatus());
$("#stproblems").addEventListener("change", () => loadStatus());
function statusCompact(on) { $("#stbody").classList.toggle("compact", on); $("#stcompact").checked = on; }
$("#stcompact").addEventListener("change", e => { statusCompact(e.target.checked); try { localStorage.setItem("ds-status-compact", e.target.checked ? "1" : ""); } catch { /* ignore */ } });
try { statusCompact(localStorage.getItem("ds-status-compact") === "1"); } catch { /* ignore */ }
$("#stfull").onclick = () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else $("#view-status").requestFullscreen().catch(() => toast("Full screen isn't available here."));
};
document.addEventListener("fullscreenchange", () => { $("#stfull").textContent = document.fullscreenElement ? "Exit full screen" : "Full screen"; });

/* ---------- Start on the Status board ---------- */
showView("status");
