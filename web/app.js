"use strict";
const $ = (s, r = document) => r.querySelector(s);
const api = (p) => fetch(p).then((r) => r.json());
const fmtSize = (n) => {
  const u = ["B", "K", "M", "G", "T"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + u[i];
};

let selPath = null;
let curView = "text";

// ---- tree rendering ----
function makeNode(node) {
  const li = document.createElement("li");
  const row = document.createElement("div");
  row.className = "node " + (node.is_dir ? "dir" : "file");
  row.dataset.path = node.path;
  const tw = node.is_dir ? "▸" : " ";
  row.innerHTML = `<span class="tw">${tw}</span><span class="lbl"></span>` +
    (node.is_dir ? "" : `<span class="sz">${fmtSize(node.size)}</span>`);
  row.querySelector(".lbl").textContent = node.name;
  li.appendChild(row);

  if (node.is_dir) {
    const ul = document.createElement("ul");
    ul.className = "tree children";
    li.appendChild(ul);
    let built = false;
    row.addEventListener("click", () => {
      const open = ul.classList.toggle("open");
      row.querySelector(".tw").textContent = open ? "▾" : "▸";
      if (open && !built) {
        node.children.forEach((c) => ul.appendChild(makeNode(c)));
        built = true;
      }
    });
  } else {
    row.addEventListener("click", () => selectFile(node.path, row));
  }
  return li;
}

async function loadTree() {
  const root = await api("/api/tree");
  const ul = document.createElement("ul");
  ul.className = "tree root";
  const li = makeNode(root);
  ul.appendChild(li);
  $("#tree").innerHTML = "";
  $("#tree").appendChild(ul);
  // auto-open root
  li.querySelector(".node").click();
}

// ---- selection + detail views ----
async function selectFile(path, rowEl) {
  selPath = path;
  document.querySelectorAll(".node.sel").forEach((e) => e.classList.remove("sel"));
  if (rowEl) rowEl.classList.add("sel");
  const name = path.split("/").pop();
  $("#detail-head").innerHTML =
    `<div class="path">${escapeHtml(path)}</div><div class="sub">${escapeHtml(name)}</div>`;
  const dl = $("#dl");
  dl.hidden = false;
  dl.href = "/api/download?path=" + encodeURIComponent(path);
  renderView(curView);
}

async function renderView(view) {
  curView = view;
  document.querySelectorAll(".dtab[data-view]").forEach((b) =>
    b.classList.toggle("active", b.dataset.view === view));
  if (!selPath) return;
  const body = $("#detail-body");
  body.innerHTML = `<pre class="muted">loading…</pre>`;
  const pe = encodeURIComponent(selPath);

  if (view === "text" || view === "hex") {
    const d = await api(`/api/file?path=${pe}&mode=${view}`);
    if (d.error) return (body.innerHTML = `<pre class="muted">${d.error}</pre>`);
    const trunc = d.truncated ? `\n\n… [truncated; ${fmtSize(d.size)} total, download for full]` : "";
    const pre = document.createElement("pre");
    if (view === "hex") pre.className = "hex";
    pre.textContent = d.text + trunc;
    body.innerHTML = "";
    body.appendChild(pre);
  } else if (view === "meta") {
    const d = await api(`/api/meta?path=${pe}`);
    const rows = Object.entries(d.attrs || {})
      .map(([k, v]) => `<tr><td class="k">0x${(+k).toString(16)}</td><td>${escapeHtml(v)}</td></tr>`)
      .join("");
    body.innerHTML = rows
      ? `<table class="meta">${rows}</table>`
      : `<pre class="muted">no metadata</pre>`;
  } else if (view === "hash") {
    const d = await api(`/api/hash?path=${pe}`);
    if (d.error) return (body.innerHTML = `<pre class="muted">${d.error}</pre>`);
    const exe = d.executable ? `<span class="badge">PE / executable (MZ)</span>` : "";
    body.innerHTML =
      `<table class="meta">
        <tr><td class="k">size</td><td class="kv">${d.size} bytes (${fmtSize(d.size)})${exe}</td></tr>
        <tr><td class="k">MD5</td><td class="kv">${d.md5}</td></tr>
        <tr><td class="k">SHA-1</td><td class="kv">${d.sha1}</td></tr>
        <tr><td class="k">SHA-256</td><td class="kv">${d.sha256}</td></tr>
      </table>`;
  }
}

// ---- findings ----
async function loadFindings() {
  const d = await api("/api/artifacts");
  const groups = {};
  (d.hits || []).forEach((h) => (groups[h.category] ||= []).push(h));
  const el = $("#findings");
  el.innerHTML = "";
  Object.keys(groups).sort().forEach((cat) => {
    const g = document.createElement("div");
    g.className = "find-group";
    g.innerHTML = `<h3>${cat} (${groups[cat].length})</h3>`;
    groups[cat].forEach((h) => {
      const item = document.createElement("div");
      item.className = "find-item";
      item.innerHTML =
        `<div class="fn">${escapeHtml(h.name)} <span class="sz">${fmtSize(h.size)}</span></div>` +
        `<div class="fp">${escapeHtml(h.label)} — ${escapeHtml(h.path)}</div>`;
      item.addEventListener("click", () => selectFile(h.path, null));
      g.appendChild(item);
    });
    el.appendChild(g);
  });
}

// ---- search ----
let searchTimer = null;
function onSearch(e) {
  clearTimeout(searchTimer);
  const term = e.target.value.trim();
  searchTimer = setTimeout(async () => {
    if (!term) { switchPane("tree"); return; }
    const d = await api("/api/search?q=" + encodeURIComponent(term));
    const el = $("#findings");
    el.innerHTML = `<div class="find-group"><h3>matches (${d.count})</h3></div>`;
    const g = el.firstChild;
    (d.results || []).forEach((r) => {
      const item = document.createElement("div");
      item.className = "find-item";
      item.innerHTML = `<div class="fn">${escapeHtml(r.name)} <span class="sz">${fmtSize(r.size)}</span></div>` +
        `<div class="fp">${escapeHtml(r.path)}</div>`;
      item.addEventListener("click", () => selectFile(r.path, null));
      g.appendChild(item);
    });
    switchPane("findings");
  }, 200);
}

// ---- tabs / misc ----
function switchPane(name) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.pane === name));
  document.querySelectorAll("#sidebar .pane").forEach((p) => p.classList.toggle("active", p.id === name));
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

document.querySelectorAll(".tab").forEach((t) =>
  t.addEventListener("click", () => switchPane(t.dataset.pane)));
document.querySelectorAll(".dtab[data-view]").forEach((b) =>
  b.addEventListener("click", () => renderView(b.dataset.view)));
$("#search").addEventListener("input", onSearch);

(async function init() {
  const info = await api("/api/info");
  $("#info").textContent = `${info.image} — ${info.root}  ·  ${info.dirs} dirs, ${info.files} files`;
  await loadTree();
  await loadFindings();
})();
