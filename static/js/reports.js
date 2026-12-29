/* SentinelAI SOC - Reports Export, Notification Hooks & ML Status Controller */

(function () {
  "use strict";
  const { apiFetch, showToast } = window.SentinelAPI;

  function triggerExport(fmt) {
    const params = new URLSearchParams();
    params.set("type", document.getElementById("exp-type").value);
    params.set("format", fmt);
    const sev = document.getElementById("exp-severity").value;
    const ip = document.getElementById("exp-ip").value.trim();
    if (sev) params.set("severity", sev);
    if (ip) params.set("ip", ip);
    window.location.href = `/api/reports/export?${params.toString()}`;
    showToast(`Preparing ${fmt.toUpperCase()} download…`, "info");
  }

  async function loadSettings() {
    try {
      const [notifRes, mlRes] = await Promise.all([
        apiFetch("/api/settings/notifications"),
        apiFetch("/api/analysis/model-status"),
      ]);
      const s = notifRes.settings || {};
      document.getElementById("notif-mode").value = s.mode || "mock";
      document.getElementById("notif-min-sev").value = s.min_severity || "High";
      document.getElementById("notif-webhook-enabled").checked = Boolean(s.webhook_enabled);
      document.getElementById("notif-webhook-url").value = s.webhook_url || "";
      document.getElementById("notif-email-enabled").checked = Boolean(s.email_enabled);
      document.getElementById("notif-email-to").value = s.email_to || "";
      document.getElementById("notif-mode-pill").textContent = `Mode: ${s.mode || "mock"}`;
      document.getElementById("ml-details-json").textContent = JSON.stringify(mlRes.model || {}, null, 2);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const root = document.getElementById("reports-root");
    const isAdmin = root && root.getAttribute("data-user-role") === "admin";
    if (!isAdmin) {
      document.querySelectorAll("#notif-form input, #notif-form select, #notif-form button, #btn-retrain-ml").forEach((el) => {
        el.disabled = true;
      });
    }

    loadSettings();

    document.getElementById("btn-export-csv").addEventListener("click", () => triggerExport("csv"));
    document.getElementById("btn-export-json").addEventListener("click", () => triggerExport("json"));

    document.getElementById("notif-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiFetch("/api/settings/notifications", {
          method: "PUT",
          body: {
            mode: document.getElementById("notif-mode").value,
            min_severity: document.getElementById("notif-min-sev").value,
            webhook_enabled: document.getElementById("notif-webhook-enabled").checked,
            webhook_url: document.getElementById("notif-webhook-url").value.trim(),
            email_enabled: document.getElementById("notif-email-enabled").checked,
            email_to: document.getElementById("notif-email-to").value.trim(),
          },
        });
        document.getElementById("notif-mode-pill").textContent = `Mode: ${res.settings.mode}`;
        showToast("Notification settings saved.", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-test-notif").addEventListener("click", async () => {
      const out = document.getElementById("notif-test-output");
      try {
        const res = await apiFetch("/api/settings/notifications/test", { method: "POST" });
        out.style.display = "block";
        out.textContent = JSON.stringify(res.test_result, null, 2);
        showToast("Test alert dispatched.", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-retrain-ml").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Retraining…";
      try {
        const res = await apiFetch("/api/analysis/retrain", { method: "POST" });
        document.getElementById("ml-details-json").textContent = JSON.stringify(res, null, 2);
        showToast("Model retrain request completed.", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Retrain Isolation Forest";
      }
    });
  });
})();
