/* ===========================================================
   HOKAGE INTEL — front-end JS
   --------------------------------------------------------------
   No framework. Plain ES modules in <script> tags.
   Provides: API helpers, toast stack, UTC clock, $ helpers.
   ========================================================== */

window.H = (function () {
  /* ---- API ------------------------------------------------ */
  async function api(path, options = {}) {
    const opts = Object.assign(
      {
        method: "GET",
        headers: { "content-type": "application/json" },
      },
      options
    );
    if (opts.body && typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
    }
    const r = await fetch(path, opts);
    let body = null;
    try { body = await r.json(); } catch (e) { body = null; }
    if (!r.ok) {
      const err = new Error((body && body.error) || `HTTP ${r.status}`);
      err.status = r.status;
      err.body = body;
      throw err;
    }
    return body;
  }
  const get  = (p, q = null)   => api(p + (q ? `?${new URLSearchParams(q)}` : ""));
  const post = (p, body)       => api(p, { method: "POST", body });
  const patch = (p, body)      => api(p, { method: "PATCH", body });
  const del  = (p)             => api(p, { method: "DELETE" });

  /* ---- DOM helpers --------------------------------------- */
  const $  = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class")        node.className = v;
      else if (k === "html")    node.innerHTML = v;
      else if (k === "text")    node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
    }
    for (const c of [].concat(children || [])) {
      if (c == null) continue;
      node.append(c.nodeType ? c : document.createTextNode(c));
    }
    return node;
  }

  /* ---- Toasts -------------------------------------------- */
  function toast(message, kind = "ok", ms = 3000) {
    let stack = document.getElementById("toast-stack");
    if (!stack) {
      stack = el("div", { id: "toast-stack" });
      document.body.appendChild(stack);
    }
    const t = el("div", { class: `toast ${kind}`, text: message });
    stack.appendChild(t);
    setTimeout(() => {
      t.style.opacity = "0";
      t.style.transition = "opacity 0.2s";
      setTimeout(() => t.remove(), 220);
    }, ms);
  }

  /* ---- Clock --------------------------------------------- */
  function startClock(target) {
    if (!target) return;
    function tick() {
      const d = new Date();
      const pad = (n) => String(n).padStart(2, "0");
      target.textContent = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
    }
    tick();
    setInterval(tick, 1000);
  }

  /* ---- Severity helpers ---------------------------------- */
  function sev(level, label = null) {
    const l = (level || "info").toLowerCase();
    return `<span class="sev ${l}">${label || l}</span>`;
  }

  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /* ---- Time formatting ----------------------------------- */
  function relTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (isNaN(d)) return iso;
    const sec = Math.floor((Date.now() - d.getTime()) / 1000);
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    if (sec < 86400 * 7) return `${Math.floor(sec / 86400)}d ago`;
    return d.toISOString().slice(0, 10);
  }

  return { api, get, post, patch, del, $, $$, el, toast, startClock, sev, escapeHtml, relTime };
})();

/* Auto-start the top-bar clock if present */
document.addEventListener("DOMContentLoaded", () => {
  H.startClock(document.getElementById("utc-clock"));
});
