// Shared helpers for the test bed pages. Rendering goes through textContent / createElement only.
"use strict";

const $ = (id) => document.getElementById(id);
const pct = (p) => `${Math.round(p * 100)}%`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else n.setAttribute(k, v);
  }
  for (const k of kids) n.append(k instanceof Node ? k : document.createTextNode(String(k ?? "")));
  return n;
}

function bar(name, p, tone = "") {
  const fill = el("span", { class: `fill ${tone}` });
  fill.style.width = `${Math.max(2, p * 100)}%`;
  return el("div", { class: "bar" },
    el("span", { class: "name", title: name }, name), el("span", { class: "track" }, fill), el("span", { class: "num" }, pct(p)));
}

// Non-loopback test beds need a token. It arrives once in the URL fragment (#token=…, never sent to the server or
// its logs), is kept for this tab only, and goes out as a bearer header on every API call.
(function takeToken() {
  const m = location.hash.match(/(?:^#|&)token=([^&]+)/);
  if (m) {
    sessionStorage.setItem("warden-token", decodeURIComponent(m[1]));
    history.replaceState(null, "", location.pathname + location.search);
  }
})();

function api(url, opts = {}) {
  const t = sessionStorage.getItem("warden-token");
  const headers = { ...(opts.headers || {}) };
  if (t) headers.Authorization = `Bearer ${t}`;
  return fetch(url, { ...opts, headers });
}

async function postJSON(url, body) {
  const res = await api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

async function health() {
  const s = $("status");
  if (!s) return;
  try {
    const res = await api("/api/health");
    if (res.status === 401) {
      s.className = "status down";
      $("status-text").textContent = "token required: open the URL warden testbed printed (…/#token=…)";
      return;
    }
    const r = await res.json();
    s.className = "status " + (r.decision_model_up === false ? "down" : "up");
    $("status-text").textContent = r.decision_model_up === null ? `warden ${r.warden} · rules only (no decision model)`
      : `warden ${r.warden} · ${r.decision_model} ${r.decision_model_up ? "online" : "offline (rules only)"}`;
  } catch {
    s.className = "status down";
    $("status-text").textContent = "server unreachable";
  }
}

function findingsTable(table, empty, findings) {
  empty.hidden = findings.length > 0;
  table.hidden = findings.length === 0;
  table.tBodies[0].replaceChildren(...findings.map((x) => el("tr", {},
    el("td", {}, el("span", { class: `sev sev-${x.severity}` }, x.severity)),
    el("td", {}, el("div", {}, x.title), x.detail ? el("div", { class: "detail" }, x.detail) : ""),
    el("td", {}, el("span", { class: "src" }, x.source)),
    el("td", {}, x.evidence ? el("code", {}, x.evidence) : ""))));
}

function charCount(input, out) {
  const n = input.value.length;
  out.textContent = `${n.toLocaleString()} chars · ~${Math.round(n / 3.5).toLocaleString()} tok`;
}

health();
