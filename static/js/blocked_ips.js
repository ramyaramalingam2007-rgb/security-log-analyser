/* SentinelAI SOC - IP Response Policy Controller */

(function () {
  "use strict";
  const { apiFetch, escapeHtml, formatUtc, severityBadge, statusBadge, showToast } = window.SentinelAPI;

  let isAdmin = false;

  async function loadBlockedIps() {
    const tbody = document.getElementById("blocked-tbody");
    const status = document.getElementById("blocked-status-filter").value;
    const url = status ? `/api/ips/blocked?status=${encodeURIComponent(status)}` : "/api/ips/blocked";
    try {
      const res = await apiFetch(url);
      const rows = res.blocked_ips || [];
      if (!rows.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No IP block policies recorded yet.</td></tr>`;
        return;
      }

      tbody.innerHTML = rows
        .map((r) => {
          const actionBtn =
            isAdmin && r.status === "active"
              ? `<button class="btn btn-sm btn-success" data-unblock-ip="${escapeHtml(r.ip_address)}">Unblock</button>`
              : isAdmin
              ? `<button class="btn btn-sm btn-danger" data-reblock-ip="${escapeHtml(r.ip_address)}" data-reason="${escapeHtml(r.reason)}">Re-block</button>`
              : `<span style="font-size:12px; color:var(--text-muted);">Admin only</span>`;
          return `
          <tr>
            <td class="mono" style="font-weight:600;">${escapeHtml(r.ip_address)}</td>
            <td>${statusBadge(r.status)}</td>
            <td>${severityBadge(r.severity)}</td>
            <td>${escapeHtml(r.reason)}</td>
            <td>${escapeHtml(r.blocked_by_name || "system")}</td>
            <td class="mono">${formatUtc(r.blocked_at)}</td>
            <td class="mono">${r.expires_at ? formatUtc(r.expires_at) : "Permanent"}</td>
            <td>${actionBtn}</td>
          </tr>`;
        })
        .join("");

      tbody.querySelectorAll("[data-unblock-ip]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const ip = btn.getAttribute("data-unblock-ip");
          try {
            await apiFetch("/api/ips/unblock", { method: "POST", body: { ip_address: ip, note: "Released via console" } });
            showToast(`Released ${ip} from block policy.`, "success");
            await loadBlockedIps();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
      });

      tbody.querySelectorAll("[data-reblock-ip]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const ip = btn.getAttribute("data-reblock-ip");
          try {
            await apiFetch("/api/ips/block", {
              method: "POST",
              body: { ip_address: ip, reason: btn.getAttribute("data-reason") || "Re-blocked by admin", severity: "High", expires_hours: 24 },
            });
            showToast(`Re-blocked ${ip}.`, "success");
            await loadBlockedIps();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">${escapeHtml(err.message)}</td></tr>`;
      showToast(err.message, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const panel = document.getElementById("block-ip-panel");
    isAdmin = panel && panel.getAttribute("data-user-role") === "admin";
    if (!isAdmin && panel) {
      panel.querySelectorAll("input, select, button").forEach((el) => { el.disabled = true; });
    }

    loadBlockedIps();
    document.getElementById("blocked-status-filter").addEventListener("change", loadBlockedIps);

    document.getElementById("block-ip-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const ip = document.getElementById("block-ip-input").value.trim();
      const severity = document.getElementById("block-severity").value;
      const expiresHours = Number(document.getElementById("block-expires").value || 0);
      const reason = document.getElementById("block-reason").value.trim();
      try {
        await apiFetch("/api/ips/block", {
          method: "POST",
          body: { ip_address: ip, severity, expires_hours: expiresHours, reason },
        });
        showToast(`IP policy block created for ${ip}.`, "success");
        e.target.reset();
        document.getElementById("block-expires").value = "24";
        await loadBlockedIps();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
})();
