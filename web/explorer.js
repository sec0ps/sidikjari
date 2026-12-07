/* =============================================================================
   Sidikjari web console - explorer.js
   Red Cell Security, LLC - MIT License
   Run explorer: overview tiles, findings browser, document table and drawer,
   pages & forms. Reads /api/runs/<client>/<run>/results (results.json) and
   loads per-document metadata on demand. Every value shown here comes from
   target-controlled documents and pages, so everything is rendered with
   textContent / DOM APIs and links are limited to http(s).
   ========================================================================== */
"use strict";

const Explorer = (() => {
  const X = {
    key: null, info: null, results: null, loading: false, missing: null,
    tab: null, cat: null, catFilter: "", catLimit: 500,
    docSort: { col: "filename", dir: 1 }, docFilter: "", docFamily: "", docLimit: 500,
    docsById: {}, drawerDoc: null,
  };

  // Tile layout: group -> [count key, label, category key | special target]
  const TILE_GROUPS = [
    ["Collection", "c-coll", [["pages_visited", "pages", "@pages"], ["documents_found", "docs found", "@pages"],
                              ["documents_analyzed", "docs analyzed", "@documents"], ["forms", "forms", "@pages"]]],
    ["People", "c-people", [["users", "users / authors", "users"], ["emails", "emails", "emails"],
                            ["comment_and_revision_authors", "comment authors", "comment_and_revision_authors"],
                            ["account_ids", "account IDs", "account_ids"]]],
    ["Infrastructure", "c-infra", [["domains", "domains", "domains"], ["ip_addresses", "IPs", "ips"],
                                   ["paths", "file paths", "paths"], ["printers", "printers", "printers"],
                                   ["mail_servers", "mail servers", "mail_servers"],
                                   ["saved_from_paths", "save locations", "saved_from_paths"],
                                   ["build_hosts", "build hosts", "build_hosts"], ["debug_paths", "PDB paths", "debug_paths"]]],
    ["Software & Exposure", "c-risk", [["software", "software", "software"],
                                       ["external_references", "external refs", "external_references"],
                                       ["sensitivity_labels", "labels / tenants", "sensitivity_labels"],
                                       ["files_with_macros", "macro files", "files_with_macros"],
                                       ["signing_certificates", "signers", "signing_certificates"]]],
  ];
  const HIGHLIGHTS = [["users", "Top users / authors"], ["emails", "Email addresses"], ["domains", "Domains"],
                      ["paths", "File paths"], ["software", "Software"], ["external_references", "External references"]];

  /* ---------- helpers ---------- */
  const $ = (id) => document.getElementById(id);
  const fmtN = (n) => (n == null ? "–" : Number(n).toLocaleString());
  const fmtSize = (b) => b == null ? "" : b < 1024 ? b + " B" : b < 1048576 ? (b / 1024).toFixed(1) + " KB" : (b / 1048576).toFixed(1) + " MB";
  function h(tag, attrs, ...kids) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return node;
  }
  function httpUrl(url) {
    try { const u = new URL(url); return (u.protocol === "http:" || u.protocol === "https:") ? u.href : null; }
    catch (e) { return null; }
  }
  function extLink(url, text) {
    const href = httpUrl(url);
    return href ? h("a", { href, target: "_blank", rel: "noopener noreferrer", class: "ext", text: text || url })
                : h("span", { class: "mono", text: text || url });
  }
  const enc = encodeURIComponent;
  const base = () => { const [c, r] = X.key.split("/"); return `/api/runs/${enc(c)}/${enc(r)}`; };
  const fileUrl = (rel) => base() + "/files/" + rel.split("/").map(enc).join("/");
  const osm = (lat, lon) => `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=16/${lat}/${lon}`;
  // stored files carry a uniqueness prefix (sha1 of the URL or member path); show the original name
  const dname = (d) => d ? String(d.filename).replace(/^[0-9a-f]{8,10}_/, "") : "";
  const category = (key) => X.results && X.results.categories.find(c => c.key === key);

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    const ta = h("textarea", { style: "position:fixed;opacity:0" });
    ta.value = text; document.body.append(ta); ta.select();
    try { document.execCommand("copy"); } finally { ta.remove(); }
    return Promise.resolve();
  }
  function downloadCsv(name, rows) {
    const esc = (v) => { const s = String(v == null ? "" : v); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    const csv = rows.map(r => r.map(esc).join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob(["﻿" + csv], { type: "text/csv" }));
    const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
  function note(text) { return h("p", { class: "muted pad", text }); }

  /* ---------- lifecycle ---------- */
  function reset() {
    Object.assign(X, { key: null, info: null, results: null, missing: null, cat: null, drawerDoc: null, docsById: {} });
    $("tabs").hidden = true;
    for (const v of document.querySelectorAll(".tabview")) v.hidden = true;
    closeDrawer();
  }

  async function update(key, info, fresh) {
    const changedRun = key !== X.key;
    const wasActive = X.info && ACTIVE_STATES.has(X.info.status);
    X.info = info;
    if (changedRun) {
      reset(); X.key = key; X.info = info;
      X.cat = null; X.catFilter = ""; X.docFilter = ""; X.docFamily = "";
      X.tab = ACTIVE_STATES.has(info.status) ? "log" : "overview";
    }
    $("tabs").hidden = false;
    const nowDone = !ACTIVE_STATES.has(info.status);
    let reloaded = false;
    if (changedRun || fresh || (wasActive && nowDone) || (nowDone && !X.results && !X.missing)) {
      await loadResults();
      reloaded = true;
    }
    if (X.key !== key) return;
    if (wasActive && nowDone && X.tab === "log" && X.results) X.tab = "overview";
    renderTabs();
    // Redraw only when something the open tab shows has changed, so scrolling, filters
    // and expanded rows survive the live refreshes.
    showTab(X.tab, changedRun || reloaded || (X.tab === "overview" && !X.results));
  }

  async function loadResults() {
    if (X.loading) return;
    X.loading = true;
    const key = X.key;
    try {
      const r = await fetch(base() + "/results", { credentials: "same-origin" });
      const body = await r.json().catch(() => null);
      if (X.key !== key) return;
      if (r.ok) {
        X.results = body; X.missing = null;
        X.docsById = Object.fromEntries(body.documents.map(d => [d.id, d]));
      } else {
        X.results = null; X.missing = (body && body.error) || "No structured results for this run.";
      }
    } catch (e) {
      X.missing = e.message;
    } finally { X.loading = false; }
  }

  /* ---------- tabs ---------- */
  function renderTabs() {
    const docs = X.results ? X.results.documents.length : null;
    $("nDocs").textContent = docs != null ? fmtN(docs) : "";
    const nf = X.results ? X.results.categories.filter(c => c.group !== "details").reduce((n, c) => n + c.items.length, 0) : null;
    $("nFindings").textContent = nf != null ? fmtN(nf) : "";
  }

  function showTab(tab, rerender) {
    X.tab = tab;
    for (const b of document.querySelectorAll("#tabs .tab")) b.classList.toggle("on", b.dataset.tab === tab);
    for (const v of document.querySelectorAll(".tabview")) v.hidden = v.id !== "tab-" + tab;
    if (tab === "log") { if (typeof scrollLog === "function") scrollLog(true); return; }
    if (rerender || tab !== X.renderedTab || X.renderedKey !== X.key || X.renderedResults !== X.results) {
      ({ overview: renderOverview, findings: renderFindings, documents: renderDocuments, pages: renderPages }[tab])();
      X.renderedTab = tab; X.renderedKey = X.key; X.renderedResults = X.results;
    }
  }

  function goCategory(key) {
    if (key === "@documents") return showTab("documents", true);
    if (key === "@pages") return showTab("pages", true);
    X.cat = key; X.catFilter = ""; X.catLimit = 500;
    showTab("findings", true);
  }

  /* ---------- overview ---------- */
  function renderOverview() {
    const view = $("tab-overview");
    const counts = (X.info && X.info.counts) || (X.results && X.results.counts) || {};
    const browsable = !!X.results;
    const groups = TILE_GROUPS.map(([title, cls, tiles]) => {
      const local = X.info && X.info.mode === "local";
      const cells = tiles.filter(([k]) => !(local && ["pages_visited", "documents_found", "forms"].includes(k)))
        .filter(([k]) => counts[k] != null || ["pages_visited", "documents_found", "documents_analyzed", "users", "emails", "software", "paths", "domains", "ip_addresses", "forms"].includes(k))
        .map(([k, label, target]) => {
          const n = counts[k] || 0;
          const clickable = browsable && n > 0 && (target.startsWith("@") || category(target));
          return h(clickable ? "button" : "div", {
            class: "tile " + cls + (n ? "" : " zero") + (clickable ? " go" : ""),
            title: clickable ? "Show " + label : null,
            onclick: clickable ? () => goCategory(target) : null,
          }, h("b", { text: fmtN(n) }), h("span", { text: label }));
        });
      return cells.length ? h("div", { class: "tile-group" }, h("div", { class: "tg-h", text: title }), h("div", { class: "tiles" }, cells)) : null;
    });
    const parts = [h("div", { class: "tile-groups" }, groups)];
    if (!browsable) {
      parts.push(note(X.missing && !ACTIVE_STATES.has(X.info.status) ? X.missing
                      : "Findings become browsable when the run finishes. Live counts above update as it runs."));
    } else {
      const cards = HIGHLIGHTS.map(([key, title]) => {
        const cat = category(key);
        if (!cat || !cat.items.length) return null;
        const max = Math.max(...cat.items.slice(0, 6).map(i => i.docs.length), 1);
        return h("div", { class: "hl" },
          h("div", { class: "hl-h" }, h("span", { text: title }),
            h("button", { class: "mini", text: `All ${fmtN(cat.items.length)} →`, onclick: () => goCategory(key) })),
          h("ul", {}, cat.items.slice(0, 6).map(item => h("li", { title: item.value },
            h("span", { class: "hl-v", text: item.value }),
            h("span", { class: "hl-bar" }, h("i", { style: `width:${Math.max(6, 100 * item.docs.length / max)}%` })),
            h("span", { class: "hl-n", text: item.docs.length ? fmtN(item.docs.length) : "–" })))));
      }).filter(Boolean);
      if (cards.length) parts.push(h("div", { class: "hl-grid" }, cards));
    }
    view.replaceChildren(...parts);
  }

  /* ---------- findings ---------- */
  function renderFindings() {
    const view = $("tab-findings");
    if (!X.results) { view.replaceChildren(note(X.missing || "Findings become browsable when the run finishes.")); return; }
    const cats = X.results.categories.filter(c => c.items.length);
    if (!cats.length) { view.replaceChildren(note("Nothing was found in this run.")); return; }
    if (!X.cat || !cats.find(c => c.key === X.cat)) X.cat = cats[0].key;
    const groups = [["entities", "Discovered"], ["findings", "Key findings"], ["details", "Format details"]];
    const nav = h("aside", { class: "catnav" }, groups.map(([g, title]) => {
      const list = cats.filter(c => c.group === g);
      if (!list.length) return null;
      return [h("div", { class: "cn-h", text: title }), list.map(c => h("button", {
        class: "cn" + (c.key === X.cat ? " on" : ""), onclick: () => { X.cat = c.key; X.catFilter = ""; X.catLimit = 500; renderFindings(); },
      }, h("span", { text: c.label }), h("span", { class: "cn-n", text: fmtN(c.items.length) })))];
    }));
    const cat = cats.find(c => c.key === X.cat);
    const search = h("input", { type: "text", class: "search", placeholder: `Filter ${cat.label.toLowerCase()}`, value: X.catFilter,
                                autocorrect: "off", autocapitalize: "off", spellcheck: "false" });
    const count = h("span", { class: "muted small-n" });
    const tableBox = h("div", { class: "tablewrap" });
    const filtered = () => {
      const q = X.catFilter.trim().toLowerCase();
      return q ? cat.items.filter(i => i.value.toLowerCase().includes(q)) : cat.items;
    };
    const draw = () => {
      const items = filtered();
      count.textContent = items.length === cat.items.length ? `${fmtN(items.length)} values` : `${fmtN(items.length)} of ${fmtN(cat.items.length)}`;
      tableBox.replaceChildren(findingsTable(cat, items));
    };
    search.addEventListener("input", () => { X.catFilter = search.value; X.catLimit = 500; draw(); });
    const tools = h("div", { class: "toolbar" }, search, count,
      h("button", { class: "mini", text: "Copy", title: "Copy the listed values", onclick: () => copyText(filtered().map(i => i.value).join("\n")).then(() => toast(`Copied ${fmtN(filtered().length)} values`, "ok")) }),
      h("button", { class: "mini", text: "CSV", title: "Download the listed values with their source documents", onclick: () => {
        const rows = [["value", "documents", "document names"].concat(cat.key === "domains" ? ["resolves to"] : [])];
        for (const i of filtered()) rows.push([i.value, i.docs.length, i.docs.map(d => dname(X.docsById[d]) || d).join("; ")]
          .concat(cat.key === "domains" ? [(i.resolves || []).join(" ")] : []));
        downloadCsv(`${X.key.replace("/", "_")}_${cat.key}.csv`, rows);
      } }));
    view.replaceChildren(h("div", { class: "split" }, nav, h("div", { class: "catmain" }, h("div", { class: "cat-title", text: cat.label }), tools, tableBox)));
    draw();
  }

  function findingsTable(cat, items) {
    const extra = cat.key === "domains" ? "Resolves to" : cat.key === "gps" ? "Map" : null;
    const head = h("tr", {}, h("th", { text: "Value" }), extra ? h("th", { text: extra }) : null, h("th", { class: "num", text: "Docs" }));
    const max = Math.max(1, ...items.slice(0, 200).map(i => i.docs.length));
    const rows = [];
    for (const item of items.slice(0, X.catLimit)) {
      const tr = h("tr", { class: item.docs.length ? "click" : "" },
        h("td", { class: "val", text: item.value }),
        extra === "Resolves to" ? h("td", { class: "mono", text: (item.resolves || []).join(", ") }) : null,
        extra === "Map" ? h("td", {}, extLink(osm(item.lat, item.lon), "OpenStreetMap ↗")) : null,
        h("td", { class: "num" }, h("span", { class: "bar" }, h("i", { style: `width:${item.docs.length ? Math.max(8, 100 * item.docs.length / max) : 0}%` })),
          h("span", { text: item.docs.length ? fmtN(item.docs.length) : "–" })));
      rows.push(tr);
      if (item.docs.length) {
        const detail = h("tr", { class: "docs-row", hidden: true }, h("td", { colspan: extra ? 3 : 2 },
          h("div", { class: "doc-chips" }, item.docs.slice(0, 200).map(id => {
            const d = X.docsById[id];
            return h("button", { class: "doc-chip", title: d ? (d.source || d.filename) : id, onclick: (e) => { e.stopPropagation(); openDrawer(id); } },
              h("span", { class: "fam", text: d ? d.type : "?" }), d ? dname(d) : id);
          }), item.docs.length > 200 ? h("span", { class: "muted", text: ` +${item.docs.length - 200} more` }) : null)));
        tr.addEventListener("click", () => { detail.hidden = !detail.hidden; tr.classList.toggle("open", !detail.hidden); });
        rows.push(detail);
      }
    }
    const more = items.length > X.catLimit ? h("button", { class: "btn more", text: `Show all ${fmtN(items.length)}`, onclick: () => { X.catLimit = Infinity; renderFindings(); } }) : null;
    return h("div", {}, h("table", { class: "grid" }, h("thead", {}, head), h("tbody", {}, rows)), more);
  }

  /* ---------- documents ---------- */
  const DOC_COLS = [["filename", "Document"], ["authors", "Authors"], ["created", "Created"], ["nfind", "Findings"], ["size", "Size"]];
  function docFindingCount(d) {
    return Object.values(d.findings || {}).reduce((n, v) => n + (Array.isArray(v) ? v.length : Object.keys(v).length), 0)
      + d.emails.length + d.paths.length + d.domains.length + d.ips.length;
  }
  function renderDocuments() {
    const view = $("tab-documents");
    if (!X.results) { view.replaceChildren(note(X.missing || "Documents become browsable when the run finishes.")); return; }
    const docs = X.results.documents;
    if (!docs.length) { view.replaceChildren(note("No documents were analyzed in this run.")); return; }
    const families = [...new Set(docs.map(d => d.family))].sort();
    const search = h("input", { type: "text", class: "search", placeholder: "Filter by name, author, title, path, email…", value: X.docFilter,
                                autocorrect: "off", autocapitalize: "off", spellcheck: "false" });
    const fam = h("select", { class: "fam-select" }, h("option", { value: "", text: `All types (${fmtN(docs.length)})` }),
      families.map(f => h("option", { value: f, text: `${f} (${docs.filter(d => d.family === f).length})`, selected: f === X.docFamily ? "selected" : null })));
    const count = h("span", { class: "muted small-n" });
    const box = h("div", { class: "tablewrap" });
    const filtered = () => {
      const q = X.docFilter.trim().toLowerCase();
      let list = docs.filter(d => !X.docFamily || d.family === X.docFamily);
      if (q) list = list.filter(d => [dname(d), d.title, d.subject, d.company, d.source, d.container, d.type,
                                      ...d.authors, ...d.software, ...d.emails, ...d.paths, ...d.domains]
                                      .some(v => v && String(v).toLowerCase().includes(q)));
      const { col, dir } = X.docSort;
      const key = (d) => col === "authors" ? (d.authors[0] || "").toLowerCase() : col === "nfind" ? docFindingCount(d)
                        : col === "size" ? d.size : col === "created" ? String(d.created || "")
                        : col === "filename" ? dname(d).toLowerCase() : String(d[col] || "").toLowerCase();
      return list.slice().sort((a, b) => (key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * dir);
    };
    const draw = () => {
      const list = filtered();
      count.textContent = list.length === docs.length ? `${fmtN(list.length)} documents` : `${fmtN(list.length)} of ${fmtN(docs.length)}`;
      const head = h("tr", {}, DOC_COLS.map(([col, label]) => h("th", {
        class: "sort" + (col === "nfind" || col === "size" ? " num" : "") + (X.docSort.col === col ? (X.docSort.dir > 0 ? " asc" : " desc") : ""),
        onclick: () => { X.docSort = { col, dir: X.docSort.col === col ? -X.docSort.dir : (col === "nfind" || col === "size" ? -1 : 1) }; draw(); },
        text: label })));
      const rows = list.slice(0, X.docLimit).map(d => h("tr", { class: "click" + (X.drawerDoc === d.id ? " sel" : ""), onclick: () => openDrawer(d.id) },
        h("td", {}, h("div", { class: "dname", title: d.filename }, h("span", { class: "fam", text: d.type }), h("span", { text: dname(d) })),
          d.title ? h("div", { class: "dsub", text: d.title }) : d.container ? h("div", { class: "dsub", text: "in " + d.container }) : null),
        h("td", { class: "dauth", text: d.authors.slice(0, 3).join(", ") + (d.authors.length > 3 ? ` +${d.authors.length - 3}` : "") }),
        h("td", { class: "mono dim", text: d.created ? String(d.created).slice(0, 19) : "" }),
        h("td", { class: "num", text: fmtN(docFindingCount(d)) }),
        h("td", { class: "num dim", text: fmtSize(d.size) })));
      const more = list.length > X.docLimit ? h("button", { class: "btn more", text: `Show all ${fmtN(list.length)}`, onclick: () => { X.docLimit = Infinity; draw(); } }) : null;
      box.replaceChildren(h("table", { class: "grid docs" }, h("thead", {}, head), h("tbody", {}, rows)), more);
    };
    search.addEventListener("input", () => { X.docFilter = search.value; draw(); });
    fam.addEventListener("change", () => { X.docFamily = fam.value; draw(); });
    const tools = h("div", { class: "toolbar" }, search, fam, count,
      h("button", { class: "mini", text: "CSV", onclick: () => {
        const rows = [["filename", "type", "family", "size", "authors", "software", "title", "company", "created", "modified", "source", "container"]];
        for (const d of filtered()) rows.push([dname(d), d.type, d.family, d.size, d.authors.join("; "), d.software.join("; "), d.title, d.company, d.created, d.modified, d.source, d.container]);
        downloadCsv(`${X.key.replace("/", "_")}_documents.csv`, rows);
      } }));
    view.replaceChildren(tools, box);
    draw();
  }

  /* ---------- document drawer ---------- */
  function openDrawer(id) {
    const d = X.docsById[id];
    if (!d) return;
    X.drawerDoc = id;
    const drawer = $("drawer");
    const kv = (rows) => h("table", { class: "kvt" }, rows.filter(([, v]) => v != null && v !== "" && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => h("tr", {}, h("th", { text: k }), h("td", {}, v instanceof Node ? v : String(v)))));
    const chips = (title, list, key) => list && list.length ? h("div", { class: "dsec" },
      h("div", { class: "dsec-h" }, h("span", { text: title }), h("span", { class: "muted", text: fmtN(list.length) })),
      h("div", { class: "vchips" }, list.map(v => key ? h("button", { class: "vchip", title: "Show in findings", text: v, onclick: () => { goCategory(key); X.catFilter = v; renderFindings(); } })
                                                         : h("span", { class: "vchip", text: v })))) : null;
    const source = d.source ? (httpUrl(d.source) ? extLink(d.source) : h("span", { class: "mono", text: d.source })) : null;
    const findings = Object.entries(d.findings || {}).map(([cat, value]) => {
      const label = (category(cat) || {}).label || cat.replace(/_/g, " ");
      if (Array.isArray(value)) return chips(label, value.map(String), category(cat) ? cat : null);
      return h("div", { class: "dsec" }, h("div", { class: "dsec-h", text: label }), kv(Object.entries(value)));
    });
    const metaBox = h("div", { class: "dsec" });
    const loadMeta = h("button", { class: "mini", text: "Load all metadata fields", onclick: async () => {
      loadMeta.disabled = true;
      try {
        const r = await fetch(`${base()}/documents/${enc(id)}`, { credentials: "same-origin" });
        const body = await r.json();
        if (!r.ok) throw new Error(body.error || r.status);
        const entries = Object.entries(body.metadata).sort((a, b) => a[0].localeCompare(b[0]));
        const filter = h("input", { type: "text", class: "search", placeholder: `Filter ${entries.length} fields` });
        const table = h("div");
        const draw = () => {
          const q = filter.value.trim().toLowerCase();
          const shown = q ? entries.filter(([k, v]) => k.toLowerCase().includes(q) || String(v).toLowerCase().includes(q)) : entries;
          table.replaceChildren(kv(shown.map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : v])));
        };
        filter.addEventListener("input", draw);
        metaBox.replaceChildren(h("div", { class: "dsec-h" }, h("span", { text: "All metadata" }), h("span", { class: "muted", text: fmtN(entries.length) })), filter, table);
        draw();
      } catch (e) { toast(e.message, "err"); loadMeta.disabled = false; }
    } });
    metaBox.append(loadMeta);
    drawer.replaceChildren(
      h("div", { class: "dr-head" },
        h("div", { class: "dr-title", title: d.filename }, h("span", { class: "fam", text: d.type }), h("span", { text: dname(d) })),
        h("button", { class: "mini", text: "Close ✕", onclick: closeDrawer })),
      h("div", { class: "dr-body" },
        h("div", { class: "dr-actions" },
          d.file ? h("a", { class: "btn", href: fileUrl(d.file), text: "Download file", download: dname(d) }) : null,
          d.gps ? h("a", { class: "btn", href: osm(d.gps.lat, d.gps.lon), target: "_blank", rel: "noopener noreferrer", text: "Open location ↗" }) : null),
        kv([["Source", source], ["Extracted from", d.container], ["Family", d.family], ["Size", fmtSize(d.size)],
            ["Title", d.title], ["Subject", d.subject], ["Company", d.company], ["Created", d.created], ["Modified", d.modified],
            ["Server Last-Modified", d.server_last_modified],
            ["GPS", d.gps ? `${d.gps.lat}, ${d.gps.lon}` + (d.gps.alt ? ` (${d.gps.alt})` : "") : null]]),
        d.device ? h("div", { class: "dsec" }, h("div", { class: "dsec-h", text: "Device" }), kv(Object.entries(d.device))) : null,
        chips("Authors / users", d.authors, "users"), chips("Software", d.software, "software"),
        chips("Emails", d.emails, "emails"), chips("Domains", d.domains, "domains"), chips("Paths", d.paths, "paths"),
        chips("IP addresses", d.ips, "ips"), chips("URLs", d.urls, "urls"),
        findings, metaBox));
    drawer.hidden = false;
    drawer.scrollTop = 0;
    for (const tr of document.querySelectorAll("#tab-documents tr.sel")) tr.classList.remove("sel");
  }
  function closeDrawer() { const d = $("drawer"); if (d) { d.hidden = true; d.replaceChildren(); } X.drawerDoc = null; }

  /* ---------- pages & forms ---------- */
  function renderPages() {
    const view = $("tab-pages");
    if (!X.results) { view.replaceChildren(note(X.missing || "Pages and forms become browsable when the run finishes.")); return; }
    const r = X.results;
    const parts = [];
    if (r.landing_screenshot) {
      parts.push(h("div", { class: "dsec" }, h("div", { class: "dsec-h", text: "Landing page" }),
        h("a", { href: fileUrl(r.landing_screenshot), target: "_blank", rel: "noopener", class: "shot" },
          h("img", { src: fileUrl(r.landing_screenshot), alt: "Landing page screenshot", loading: "lazy" }))));
    }
    if (r.forms.length) {
      parts.push(h("div", { class: "dsec" }, h("div", { class: "dsec-h" }, h("span", { text: "Sensitive forms" }), h("span", { class: "muted", text: fmtN(r.forms.length) })),
        h("div", { class: "form-grid" }, r.forms.map(f => h("div", { class: "form-card" },
          f.screenshot ? h("a", { href: fileUrl(f.screenshot), target: "_blank", rel: "noopener", class: "shot" },
            h("img", { src: fileUrl(f.screenshot), alt: f.title, loading: "lazy" })) : h("div", { class: "noshot", text: "no screenshot" }),
          h("div", { class: "fc-t", text: f.title }), extLink(f.url),
          h("div", { class: "vchips" }, Object.entries(f.attributes || {}).map(([k, v]) =>
            h("span", { class: "vchip", text: `${k}: ${Array.isArray(v) ? v.join(" ") : v}` }))))))));
    }
    const urlList = (title, urls) => {
      if (!urls.length) return null;
      const filter = h("input", { type: "text", class: "search", placeholder: `Filter ${urls.length} URLs` });
      const list = h("ul", { class: "urls" });
      const draw = () => {
        const q = filter.value.trim().toLowerCase();
        const shown = (q ? urls.filter(u => u.toLowerCase().includes(q)) : urls).slice(0, 1000);
        list.replaceChildren(...shown.map(u => h("li", {}, extLink(u))));
      };
      filter.addEventListener("input", draw); draw();
      return h("div", { class: "dsec" }, h("div", { class: "dsec-h" }, h("span", { text: title }), h("span", { class: "muted", text: fmtN(urls.length) })), filter, list);
    };
    parts.push(urlList("Pages crawled", r.pages), urlList("Document URLs found", r.document_urls));
    const kept = parts.filter(Boolean);
    view.replaceChildren(...(kept.length ? kept : [note("This run did not crawl a website.")]));
  }

  return { update, reset, showTab, closeDrawer };
})();
