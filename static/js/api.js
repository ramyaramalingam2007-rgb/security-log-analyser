/* SentinelAI SOC - Shared API, CSRF, Theme, Toast, and Safe DOM Utilities */

(function () {
  "use strict";

  const THEME_KEY = "sentinel_soc_theme";

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatUtc(iso) {
    if (!iso) return "—";
    try {
      const normalized = iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z";
      const d = new Date(normalized);
      if (isNaN(d.getTime())) return escapeHtml(iso);
      return d.toISOString().replace("T", " ").slice(0, 19);
    } catch (_) {
      return escapeHtml(iso);
    }
  }

  function severityBadge(sev) {
    const s = String(sev || "Medium");
    const cls = s.toLowerCase();
    return `<span class="badge badge-${escapeHtml(cls)}">${escapeHtml(s)}</span>`;
  }

  function sourceBadge(src) {
    const s = String(src || "rule").toLowerCase();
    const label = s === "ml" ? "ML" : s === "hybrid" ? "Hybrid" : "Rule";
    return `<span class="badge badge-${escapeHtml(s)}">${label}</span>`;
  }

  function statusBadge(st) {
    const s = String(st || "open").toLowerCase();
    return `<span class="badge badge-${escapeHtml(s)}">${escapeHtml(s)}</span>`;
  }

  function showToast(message, type = "info") {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 4200);
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    const isFormData = options.body instanceof FormData;

    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      headers["X-CSRF-Token"] = getCsrfToken();
    }
    if (!isFormData && options.body && typeof options.body === "object" && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }

    const resp = await fetch(url, Object.assign({}, options, { headers, credentials: "same-origin" }));
    const contentType = resp.headers.get("content-type") || "";
    const payload = contentType.includes("application/json") ? await resp.json() : await resp.text();

    if (!resp.ok) {
      const msg = payload && typeof payload === "object" ? payload.error || payload.detail || `Request failed (${resp.status})` : `Request failed (${resp.status})`;
      const err = new Error(msg);
      err.status = resp.status;
      err.payload = payload;
      throw err;
    }
    return payload;
  }

  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem(THEME_KEY, next);
    const btn = document.getElementById("theme-toggle-btn");
    if (btn) {
      btn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
    }
    window.dispatchEvent(new CustomEvent("sentinel:theme-changed", { detail: { theme: next } }));
  }

  function initShell() {
    const saved = localStorage.getItem(THEME_KEY) || "dark";
    applyTheme(saved);

    const themeBtn = document.getElementById("theme-toggle-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme") || "dark";
        applyTheme(current === "dark" ? "light" : "dark");
      });
    }

    const logoutBtn = document.getElementById("logout-btn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        try {
          await apiFetch("/api/auth/logout", { method: "POST" });
        } finally {
          window.location.href = "/login";
        }
      });
    }

    const menuBtn = document.getElementById("mobile-menu-btn");
    const sidebar = document.getElementById("sidebar");
    if (menuBtn && sidebar) {
      menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }

    // Modal close helpers
    document.querySelectorAll("[data-close-modal]").forEach((el) => {
      el.addEventListener("click", () => {
        const id = el.getAttribute("data-close-modal");
        const modal = id ? document.getElementById(id) : el.closest(".modal-backdrop");
        if (modal) modal.classList.remove("open");
      });
    });

    // Global critical alert badge updater
    if (document.getElementById("sidebar-crit-badge")) {
      apiFetch("/api/dashboard/summary")
        .then((res) => {
          const count = res.summary ? Number(res.summary.critical_alerts || 0) : 0;
          const badge = document.getElementById("sidebar-crit-badge");
          if (badge) {
            badge.textContent = count;
            badge.style.display = count > 0 ? "inline-flex" : "none";
          }
        })
        .catch(() => {});
    }
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add("open");
  }

  function closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.remove("open");
  }

  window.SentinelAPI = {
    apiFetch,
    escapeHtml,
    formatUtc,
    severityBadge,
    sourceBadge,
    statusBadge,
    showToast,
    openModal,
    closeModal,
    getCsrfToken,
  };

  document.addEventListener("DOMContentLoaded", initShell);
})();
