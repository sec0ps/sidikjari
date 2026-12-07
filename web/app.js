/* =============================================================================
   Sidikjari web console - app.js
   Red Cell Security, LLC - MIT License
   Vanilla JS single-page app. Talks to webui.py over fetch + Server-Sent
   Events. The HttpOnly cookie set on first load carries the token, so fetch
   and EventSource are same-origin and need no extra header. All server data
   is rendered with textContent / DOM APIs, never innerHTML.
   ========================================================================== */
"use strict";

const S = {
  clients: [],
  typeCats: [],            // [{key,label,extensions}] from /api/status
  types: null,             // Set of selected extensions
  selected: null,          // "client/run"
  refreshTimer: null,
  lastRefresh: 0,
};

/* ---- helpers ---- */
async function api(path, opts) {
  const r = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" }, credentials: "same-origin" }, opts || {}));
  let body = null;
  try { body = await r.json(); } catch (e) { body = null; }
  if (!r.ok) throw new Error((body && body.error) || (r.status + " " + r.statusText));
  return body;
}
const get = (p) => api(p);
const post = (p, data) => api(p, { method: "POST", body: JSON.stringify(data || {}) });
const $ = (id) => document.getElementById(id);

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}

function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast " + (kind || "");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.className = "toast hidden"; }, kind === "err" ? 7000 : 3500);
}

const enc = encodeURIComponent;
const runUrl = (key) => { const [c, r] = key.split("/"); return `/api/runs/${enc(c)}/${enc(r)}`; };
const fmtTime = (iso) => iso ? iso.replace("T", " ") : "";
const ACTIVE = new Set(["running", "queued", "cancelling"]);

/* ---- status ---- */
async function loadStatus() {
  try {
    const st = await get("/api/status");
    $("ver").textContent = "v" + st.version;
    const banner = $("staleBanner");
    let stale = "";
    if (!st.api || !st.file_types) {
      stale = "The web interface process is older than these console files (no file-type data from the server). " +
              "Restart it: stop python3 sidikjari.py --web and start it again.";
    } else if (st.disk_version && st.disk_version !== st.version) {
      stale = `Sidikjari v${st.disk_version} is installed on disk but this web interface is still running v${st.version}. ` +
              "Restart it to load the update.";
    }
    banner.textContent = stale;
    banner.hidden = !stale;
    $("dotExif").className = "dot " + (st.exiftool ? "on" : "err");
    $("dotChrome").className = "dot " + (st.chrome ? "on" : "err");
    $("dotChrome").title = st.chrome ? "Chrome found" : "Chrome not found - screenshots disabled";
    $("running").textContent = st.running + " / " + st.max_jobs;
    $("outDir").textContent = st.output_dir;
    const ua = $("fUA");
    if (!ua.options.length) {
      for (const name of st.user_agents) ua.append(el("option", { value: name, text: name }));
    }
    if (!S.typeCats.length && st.file_types) buildTypes(st.file_types);
  } catch (e) { toast(e.message, "err"); }
}

/* ---- runs list ---- */
async function loadRuns() {
  try {
    const data = await get("/api/runs");
    S.clients = data.clients;
    renderRuns();
    const dl = $("clientList");
    dl.replaceChildren(...S.clients.map(c => el("option", { value: c.client })));
  } catch (e) { toast(e.message, "err"); }
}

function renderRuns() {
  const filter = $("runFilter").value.trim().toLowerCase();
  const list = $("runList");
  const collapsed = new Set([...list.querySelectorAll(".client.collapsed")].map(n => n.dataset.client));
  list.replaceChildren();
  let shown = 0;
  for (const c of S.clients) {
    const runs = c.runs.filter(r => !filter ||
      [c.client, c.client_slug, r.target, r.run, r.status].join(" ").toLowerCase().includes(filter));
    if (!runs.length) continue;
    shown++;
    const box = el("div", { class: "client" + (collapsed.has(c.client_slug) ? " collapsed" : "") });
    box.dataset.client = c.client_slug;
    const del = el("button", { class: "btn danger del", title: "Delete this client and all of its runs", text: "Delete" });
    del.addEventListener("click", (e) => { e.stopPropagation(); deleteClient(c); });
    box.append(el("div", { class: "client-h", onclick: () => box.classList.toggle("collapsed") },
      el("span", { text: c.client }), el("span", { class: "count", text: c.runs.length + " run" + (c.runs.length === 1 ? "" : "s") }), del));
    for (const r of runs) {
      const key = c.client_slug + "/" + r.run;
      const row = el("div", { class: "run" + (S.selected === key ? " sel" : ""), onclick: () => selectRun(key) },
        el("div", { class: "rt", text: r.target || r.run }),
        el("div", { class: "rm" },
          el("span", { class: "chip st-" + r.status, text: r.status }),
          el("span", { text: fmtTime(r.started) }),
          r.counts ? el("span", { text: `${r.counts.documents_analyzed || r.counts.documents_found || 0} docs` }) : null));
      box.append(row);
    }
    list.append(box);
  }
  if (!shown) list.append(el("p", { class: "muted pad", text: filter ? "No matching runs." : "No runs yet." }));
}

/* ---- run detail ---- */
async function selectRun(key) {
  S.selected = key;
  renderRuns();
  await loadDetail(true);
}

async function loadDetail(replaceLog) {
  if (!S.selected) return;
  const key = S.selected;
  let info;
  try { info = await get(runUrl(key) + (replaceLog ? "" : "?log=0")); }
  catch (e) {
    if (/not found/i.test(e.message)) { if (S.selected === key) clearDetail(); return; }
    toast(e.message, "err"); return;
  }
  if (S.selected !== key) return;
  $("detailKey").textContent = key;

  const head = $("detailHead");
  head.replaceChildren(
    el("div", { class: "tgt", text: info.target || "" }),
    el("div", { class: "meta" },
      el("span", { class: "chip st-" + info.status, text: info.status }),
      el("span", { text: "client: " + (info.client || info.client_slug) }),
      el("span", { text: info.mode === "local" ? "local folder" : "url" }),
      el("span", { text: "started " + fmtTime(info.started) }),
      info.finished ? el("span", { text: "finished " + fmtTime(info.finished) }) : null));
  if (info.error) head.append(el("div", { class: "err", text: info.error }));
  const c = info.counts || {};
  const tiles = [["pages", c.pages_visited], ["docs found", c.documents_found], ["docs analyzed", c.documents_analyzed],
                 ["forms", c.forms], ["users", c.users], ["emails", c.emails], ["software", c.software],
                 ["paths", c.paths], ["domains", c.domains], ["IPs", c.ip_addresses]];
  const extra = {comment_and_revision_authors: "comment authors", account_ids: "account IDs", printers: "printers",
                 external_references: "external refs", saved_from_paths: "save paths", sensitivity_labels: "labels / tenants",
                 files_with_macros: "macro files", mail_servers: "mail servers", signing_certificates: "signers",
                 debug_paths: "PDB paths", build_hosts: "build hosts"};
  for (const [key, label] of Object.entries(extra)) if (c[key]) tiles.push([label, c[key]]);
  head.append(el("div", { class: "counts" },
    ...tiles.filter(([, v]) => v != null).map(([l, v]) => el("div", { class: "count" }, el("b", { text: v }), el("label", { text: l })))));

  const [client, run] = key.split("/");
  const active = ACTIVE.has(info.status);
  $("btnReport").hidden = !info.has_report;
  $("btnReport").href = `/runs/${enc(client)}/${enc(run)}/report`;
  $("btnZip").hidden = active;
  $("btnZip").href = runUrl(key) + "/download";
  $("btnCancel").hidden = !active || info.status === "cancelling";
  $("btnDelete").hidden = active;

  if (replaceLog) {
    const log = $("log");
    log.replaceChildren();
    for (const line of (info.log || "").split("\n")) if (line) appendLogLine(line, false);
    scrollLog(true);
  }
}

function appendLogLine(line, scroll) {
  const cls = / - (WARNING) - /.test(line) ? "w" : / - (ERROR|CRITICAL) - /.test(line) ? "e" : "";
  $("log").append(el("span", { class: cls, text: line + "\n" }));
  if (scroll !== false) scrollLog(false);
}

function scrollLog(force) {
  const log = $("log");
  if (force || $("followLog").checked) log.scrollTop = log.scrollHeight;
}

/* ---- file-type selector ---- */
const TYPES_KEY = "sidikjari.fileTypes";

function buildTypes(cats) {
  S.typeCats = cats;
  const all = cats.flatMap(c => c.extensions);
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(TYPES_KEY) || "null"); } catch (e) { saved = null; }
  S.types = new Set(Array.isArray(saved) ? saved.filter(x => all.includes(x)) : all);

  const box = $("typeCats");
  box.replaceChildren();
  for (const cat of cats) {
    const master = el("input", { type: "checkbox", title: "Select all / none in " + cat.label });
    const count = el("span", { class: "cat-count" });
    const btnAll = el("button", { type: "button", class: "mini", text: "All" });
    const btnNone = el("button", { type: "button", class: "mini", text: "None" });
    const summary = el("summary", {}, master, el("span", { class: "cat-label", text: cat.label }), count,
                       el("span", { class: "cat-btns" }, btnAll, btnNone));
    const body = el("div", { class: "cat-body" });
    for (const ext of cat.extensions) {
      const cb = el("input", { type: "checkbox" });
      const chip = el("label", { class: "chip-x", title: "." + ext }, cb, el("span", { text: ext }));
      chip.dataset.ext = ext;
      cb.addEventListener("change", () => { cb.checked ? S.types.add(ext) : S.types.delete(ext); syncTypes(); });
      body.append(chip);
    }
    const det = el("details", { class: "cat" }, summary, body);
    det.dataset.key = cat.key;
    // clicking controls in the summary must not toggle the <details>
    for (const ctl of [master, btnAll, btnNone]) ctl.addEventListener("click", (e) => e.stopPropagation());
    master.addEventListener("change", () => setCat(cat, master.checked));
    btnAll.addEventListener("click", () => setCat(cat, true));
    btnNone.addEventListener("click", () => setCat(cat, false));
    // accordion: opening one category closes the others
    det.addEventListener("toggle", () => {
      if (det.open) box.querySelectorAll("details.cat[open]").forEach(d => { if (d !== det) d.open = false; });
    });
    box.append(det);
  }
  syncTypes();
}

function setCat(cat, on) {
  for (const ext of cat.extensions) on ? S.types.add(ext) : S.types.delete(ext);
  syncTypes();
}

function setAllTypes(on) {
  for (const cat of S.typeCats) for (const ext of cat.extensions) on ? S.types.add(ext) : S.types.delete(ext);
  syncTypes();
}

function syncTypes() {
  let total = 0;
  for (const det of $("typeCats").querySelectorAll("details.cat")) {
    const cat = S.typeCats.find(c => c.key === det.dataset.key);
    const n = cat.extensions.filter(e => S.types.has(e)).length;
    total += cat.extensions.length;
    const master = det.querySelector("summary input");
    master.checked = n === cat.extensions.length;
    master.indeterminate = n > 0 && n < cat.extensions.length;
    det.querySelector(".cat-count").textContent = n + "/" + cat.extensions.length;
    for (const chip of det.querySelectorAll(".chip-x")) {
      const on = S.types.has(chip.dataset.ext);
      chip.classList.toggle("on", on);
      chip.querySelector("input").checked = on;
    }
  }
  const counter = $("typesCount");
  const n = S.types.size;
  counter.textContent = n === total ? `all ${total}` : `${n} of ${total}`;
  counter.className = "types-count" + (n === 0 ? " empty" : n < total ? " partial" : "");
  try { localStorage.setItem(TYPES_KEY, JSON.stringify([...S.types])); } catch (e) { /* storage unavailable */ }
}

function collapseCategories() {
  $("typeCats").querySelectorAll("details.cat[open]").forEach(d => { d.open = false; });
}

/* ---- scan form ---- */
function syncMode() {
  const mode = document.querySelector('input[name="mode"]:checked').value;
  $("scanForm").classList.toggle("hide-url", mode === "local");
  $("targetLabel").textContent = mode === "url" ? "Target URL" : "Folder on this server";
  $("fTarget").placeholder = mode === "url" ? "https://example.com" : "/path/to/documents";
}

async function startScan(ev) {
  ev.preventDefault();
  const btn = $("btnStart");
  btn.disabled = true;
  const body = {
    client: $("fClient").value.trim(),
    mode: document.querySelector('input[name="mode"]:checked').value,
    target: $("fTarget").value.trim(),
    depth: Number($("fDepth").value),
    threads: Number($("fThreads").value),
    time_delay: Number($("fDelay").value),
    user_agent: $("fUA").value || "default",
    timeout: Number($("fTimeout").value),
    screenshot_timeout: Number($("fShotTimeout").value),
    max_file_size: Number($("fMaxFile").value),
    verify_tls: $("fVerifyTls").checked,
    map_tiles: $("fMapTiles").checked,
  };
  const total = S.typeCats.reduce((n, c) => n + c.extensions.length, 0);
  if (S.types && S.types.size === 0) { toast("Select at least one file type", "err"); btn.disabled = false; return; }
  if (S.types && S.types.size < total) body.file_types = [...S.types];
  try {
    const r = await post("/api/scan", body);
    toast("Scan started: " + r.client_slug + "/" + r.run, "ok");
    collapseCategories();
    $("fTarget").value = "";
    await loadRuns();
    await selectRun(r.client_slug + "/" + r.run);
    loadStatus();
  } catch (e) {
    toast(e.message, "err");
  } finally {
    btn.disabled = false;
  }
}

async function deleteRun() {
  if (!S.selected) return;
  const key = S.selected;
  if (!confirm(`Delete run ${key}?\n\nThis permanently removes the report, downloaded documents, ` +
               `extracted files, screenshots, log and run record.`)) return;
  try {
    await post(runUrl(key) + "/delete");
    toast("Deleted " + key, "ok");
    clearDetail();
    loadRuns();
  } catch (e) { toast(e.message, "err"); }
}

async function deleteClient(c) {
  const runs = c.runs.length;
  const typed = prompt(`Delete client "${c.client}" and all ${runs} run${runs === 1 ? "" : "s"}?\n\n` +
                       `Every report, document, screenshot and log for this client is permanently removed.\n\n` +
                       `Type the folder name to confirm:  ${c.client_slug}`);
  if (typed === null) return;
  if (typed.trim() !== c.client_slug) { toast("Name did not match; nothing deleted", "err"); return; }
  try {
    const r = await post(`/api/clients/${enc(c.client_slug)}/delete`, { confirm: c.client_slug });
    toast(`Deleted client ${c.client} (${r.runs} run${r.runs === 1 ? "" : "s"})`, "ok");
    if (S.selected && S.selected.startsWith(c.client_slug + "/")) clearDetail();
    loadRuns();
  } catch (e) { toast(e.message, "err"); }
}

function clearDetail() {
  S.selected = null;
  $("detailKey").textContent = "";
  $("detailHead").replaceChildren(el("p", { class: "muted", text: "Select a run, or start a scan." }));
  for (const id of ["btnReport", "btnZip", "btnCancel", "btnDelete"]) $(id).hidden = true;
  $("log").replaceChildren();
}

async function cancelRun() {
  if (!S.selected) return;
  try {
    await post(runUrl(S.selected) + "/cancel");
    toast("Cancelling " + S.selected);
    loadDetail(false);
  } catch (e) { toast(e.message, "err"); }
}

/* ---- live stream ---- */
function scheduleRefresh() {
  const now = Date.now();
  if (now - S.lastRefresh > 1500) { S.lastRefresh = now; refresh(); return; }
  if (S.refreshTimer) return;
  S.refreshTimer = setTimeout(() => { S.refreshTimer = null; S.lastRefresh = Date.now(); refresh(); }, 1500);
}

function refresh() {
  loadRuns();
  loadStatus();
  loadDetail(false);
}

function startStream() {
  const es = new EventSource("/api/stream");
  es.addEventListener("log", (e) => {
    try {
      const d = JSON.parse(e.data);
      if (d.run === S.selected) appendLogLine(d.line);
    } catch (x) { /* ignore */ }
    scheduleRefresh();
  });
  es.addEventListener("run", () => scheduleRefresh());
  es.addEventListener("hello", () => {});
  es.addEventListener("ping", () => {});
  es.onerror = () => { /* browser reconnects automatically */ };
}

/* ---- boot ---- */
document.addEventListener("DOMContentLoaded", () => {
  // Drop ?token= from the address bar once the cookie has been planted
  if (location.search.includes("token=")) history.replaceState(null, "", location.pathname);
  document.querySelectorAll('input[name="mode"]').forEach(r => r.addEventListener("change", syncMode));
  $("scanForm").addEventListener("submit", startScan);
  $("btnCancel").addEventListener("click", cancelRun);
  $("btnDelete").addEventListener("click", deleteRun);
  $("runFilter").addEventListener("input", renderRuns);
  $("typesAll").addEventListener("click", () => setAllTypes(true));
  $("typesNone").addEventListener("click", () => setAllTypes(false));
  // the panel stays open; an expanded category folds back when you click elsewhere
  document.addEventListener("click", (e) => {
    if (!$("typesPanel").contains(e.target)) collapseCategories();
  });
  syncMode();
  loadStatus();
  loadRuns();
  startStream();
  setInterval(() => { loadStatus(); loadRuns(); }, 15000);
});
