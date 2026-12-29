/* SentinelAI SOC - Alerts & Threat Triage Controller */

(function () {
  "use strict";
  const { apiFetch, escapeHtml, formatUtc, severityBadge, sourceBadge, statusBadge, showToast, openModal, closeModal } = window.SentinelAPI;

  let currentPage = 1;
  let totalPages = 1;
  let cachedAlerts = [];
  let isAdmin = false;

  function buildParams() {
    const params = new URLSearchParams();
    params.set("page", String(currentPage));
    params.set("limit", "25");
    const q = document.getElementById("alert-q").value.trim();
    const st = document.getElementById("alert-status").value;
    const sev = document.getElementById("alert-severity").value;
    const ip = document.getElementById("alert-ip").value.trim();
    if (q) params.set("q", q);
    if (st) params.set("status", st);
    if (sev) params.set("severity", sev);
    if (ip) params.set("ip", ip);
    return params.toString();
  }

  function openThreatModal(alert) {
    document.getElementById("threat-modal-title").textContent = alert.title;
    const body = document.getElementById("threat-modal-body");
    body.innerHTML = `
      <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;">
        ${severityBadge(alert.severity)}
        ${sourceBadge(alert.detection_source)}
        ${statusBadge(alert.status)}
        ${alert.mitre_technique ? `<span class="mitre-tag">${escapeHtml(alert.mitre_tactic || "")} · ${escapeHtml(alert.mitre_technique)}</span>` : ""}
      </div>
      <p style="margin:0 0 12px;"><strong>Explanation:</strong><br/>${escapeHtml(alert.summary)}</p>
      <p style="margin:0 0 12px;"><strong>Recommended Action:</strong><br/>${escapeHtml(alert.recommended_action || "Investigate and contain.")}</p>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; font-size:12.5px; margin-bottom:12px;">
        <div><strong>Source IP:</strong> <span class="mono">${escapeHtml(alert.source_ip)}</span></div>
        <div><strong>Confidence:</strong> ${Number(alert.confidence || 0).toFixed(1)}%</div>
        <div><strong>Target User:</strong> ${escapeHtml(alert.target_user || "—")}</div>
        <div><strong>Events:</strong> ${Number(alert.event_count || 0)}</div>
      </div>
      <strong style="font-size:12px; text-transform:uppercase; color:var(--text-secondary);">Evidence Telemetry</strong>
      <pre class="code-block">${escapeHtml(JSON.stringify(alert.evidence_json || {}, null, 2))}</pre>
      ${alert.resolution_note ? `<p style="margin-top:12px;"><strong>Resolution Note:</strong> ${escapeHtml(alert.resolution_note)}</p>` : ""}
    `;
    openModal("threat-modal");
  }

  async function loadAlerts() {
    const tbody = document.getElementById("alerts-tbody");
    try {
      const res = await apiFetch(`/api/alerts?${buildParams()}`);
      cachedAlerts = res.alerts || [];
      const pag = res.pagination || { page: 1, pages: 1, total: 0 };
      currentPage = pag.page;
      totalPages = Math.max(1, pag.pages || 1);

      document.getElementById("alerts-count-pill").textContent = `${Number(pag.total || 0)} alerts`;
      document.getElementById("alerts-page-info").textContent = `Page ${currentPage} of ${totalPages}`;
      document.getElementById("btn-alerts-prev").disabled = currentPage <= 1;
      document.getElementById("btn-alerts-next").disabled = currentPage >= totalPages;

      if (!cachedAlerts.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No alerts match the current filters.</td></tr>`;
        return;
      }

      tbody.innerHTML = cachedAlerts
        .map((a, idx) => {
          const ackBtn = a.status === "open" ? `<button class="btn btn-sm" data-ack-id="${a.id}">Ack</button>` : "";
          const resBtn = a.status !== "resolved" ? `<button class="btn btn-sm btn-success" data-res-id="${a.id}">Resolve</button>` : "";
          const blockBtn =
            isAdmin && !a.ip_is_blocked
              ? `<button class="btn btn-sm btn-danger" data-block-ip="${escapeHtml(a.source_ip)}" data-block-sev="${escapeHtml(a.severity)}" data-block-tid="${a.threat_id}">Block IP</button>`
              : a.ip_is_blocked
              ? `<span class="badge badge-released">IP Blocked</span>`
              : "";
          return `
          <tr>
            <td>${severityBadge(a.severity)}</td>
            <td>${sourceBadge(a.detection_source)}</td>
            <td>
              <div style="font-weight:600; cursor:pointer;" data-detail-idx="${idx}">${escapeHtml(a.threat_type)}</div>
              <div style="font-size:12px; color:var(--text-muted); margin-top:2px;">
                ${a.mitre_technique ? `<span class="mitre-tag">${escapeHtml(a.mitre_technique)}</span>` : ""}
                <span style="margin-left:6px;">${escapeHtml(a.mitre_tactic || "")}</span>
              </div>
            </td>
            <td class="mono">${escapeHtml(a.source_ip)}</td>
            <td class="mono">${Number(a.confidence || 0).toFixed(1)}%</td>
            <td>${statusBadge(a.status)}</td>
            <td class="mono" style="white-space:nowrap;">${formatUtc(a.created_at)}</td>
            <td>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                <button class="btn btn-sm btn-ghost" data-detail-idx="${idx}">Inspect</button>
                ${ackBtn}${resBtn}${blockBtn}
              </div>
            </td>
          </tr>`;
        })
        .join("");

      tbody.querySelectorAll("[data-detail-idx]").forEach((el) => {
        el.addEventListener("click", () => openThreatModal(cachedAlerts[Number(el.getAttribute("data-detail-idx"))]));
      });
      tbody.querySelectorAll("[data-ack-id]").forEach((el) => {
        el.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/alerts/${el.getAttribute("data-ack-id")}/acknowledge`, { method: "PATCH" });
            showToast("Alert acknowledged.", "success");
            await loadAlerts();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
      });
      tbody.querySelectorAll("[data-res-id]").forEach((el) => {
        el.addEventListener("click", () => {
          document.getElementById("resolve-alert-id").value = el.getAttribute("data-res-id");
          document.getElementById("resolve-note").value = "";
          openModal("resolve-modal");
        });
      });
      tbody.querySelectorAll("[data-block-ip]").forEach((el) => {
        el.addEventListener("click", async () => {
          const ip = el.getAttribute("data-block-ip");
          try {
            await apiFetch("/api/ips/block", {
              method: "POST",
              body: {
                ip_address: ip,
                severity: el.getAttribute("data-block-sev"),
                threat_id: Number(el.getAttribute("data-block-tid")),
                reason: "Blocked from alert triage console",
                expires_hours: 24,
              },
            });
            showToast(`Policy block added for ${ip}.`, "success");
            await loadAlerts();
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
    const root = document.getElementById("alerts-root");
    isAdmin = root && root.getAttribute("data-user-role") === "admin";
    loadAlerts();

    document.getElementById("alerts-filter-form").addEventListener("submit", (e) => {
      e.preventDefault();
      currentPage = 1;
      loadAlerts();
    });
    document.getElementById("btn-alerts-reset").addEventListener("click", () => {
      document.getElementById("alerts-filter-form").reset();
      currentPage = 1;
      loadAlerts();
    });
    document.getElementById("btn-alerts-prev").addEventListener("click", () => {
      if (currentPage > 1) { currentPage--; loadAlerts(); }
    });
    document.getElementById("btn-alerts-next").addEventListener("click", () => {
      if (currentPage < totalPages) { currentPage++; loadAlerts(); }
    });

    document.getElementById("btn-confirm-resolve").addEventListener("click", async () => {
      const id = document.getElementById("resolve-alert-id").value;
      const note = document.getElementById("resolve-note").value.trim();
      try {
        await apiFetch(`/api/alerts/${id}/resolve`, { method: "PATCH", body: { note } });
        closeModal("resolve-modal");
        showToast("Alert resolved.", "success");
        await loadAlerts();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-alerts-analyze").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Running…";
      try {
        const res = await apiFetch("/api/analysis/run", { method: "POST" });
        showToast(`Hybrid scan finished: ${res.stats.total_threats} threats (${res.new_alerts} new alerts).`, "success");
        await loadAlerts();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Re-run Hybrid Engine";
      }
    });
  });
})();
