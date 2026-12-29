/* SentinelAI SOC - Log Explorer, Upload & Raw Ingest Controller */

(function () {
  "use strict";
  const { apiFetch, escapeHtml, formatUtc, showToast, openModal, closeModal } = window.SentinelAPI;

  let currentPage = 1;
  let totalPages = 1;
  let cachedLogs = [];

  function buildFilterParams() {
    const params = new URLSearchParams();
    params.set("page", String(currentPage));
    params.set("limit", "25");
    const q = document.getElementById("filter-q").value.trim();
    const ip = document.getElementById("filter-ip").value.trim();
    const cat = document.getElementById("filter-category").value.trim();
    const code = document.getElementById("filter-status").value.trim();
    if (q) params.set("q", q);
    if (ip) params.set("ip", ip);
    if (cat) params.set("source_category", cat);
    if (code) params.set("status_code", code);
    return params.toString();
  }

  function statusCodePill(code) {
    if (!code) return "—";
    const num = Number(code);
    const cls = num >= 500 ? "badge-critical" : num >= 400 ? "badge-high" : "badge-low";
    return `<span class="badge ${cls} mono">${num}</span>`;
  }

  async function loadLogs() {
    const tbody = document.getElementById("logs-tbody");
    try {
      const res = await apiFetch(`/api/logs?${buildFilterParams()}`);
      cachedLogs = res.logs || [];
      const pag = res.pagination || { page: 1, pages: 1, total: 0 };
      currentPage = pag.page;
      totalPages = Math.max(1, pag.pages || 1);

      document.getElementById("logs-count-pill").textContent = `${Number(pag.total || 0).toLocaleString()} logs`;
      document.getElementById("logs-page-info").textContent = `Page ${currentPage} of ${totalPages}`;
      document.getElementById("btn-logs-prev").disabled = currentPage <= 1;
      document.getElementById("btn-logs-next").disabled = currentPage >= totalPages;

      if (!cachedLogs.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No matching logs found. Upload a file or click <strong>Generate Demo Logs</strong>.</td></tr>`;
        return;
      }

      tbody.innerHTML = cachedLogs
        .map(
          (log, idx) => `
        <tr data-log-index="${idx}" style="cursor:pointer;">
          <td class="mono" style="white-space:nowrap;">${formatUtc(log.event_time)}</td>
          <td><span class="mitre-tag">${escapeHtml(log.source_category)}</span></td>
          <td class="mono">${escapeHtml(log.event_type)}</td>
          <td class="mono">${escapeHtml(log.source_ip)}</td>
          <td>${escapeHtml(log.username || "—")}</td>
          <td class="mono cell-truncate" title="${escapeHtml(log.endpoint || "")}">${escapeHtml(log.endpoint || "—")}</td>
          <td>${statusCodePill(log.status_code)}</td>
          <td class="cell-truncate" title="${escapeHtml(log.raw_message)}">${escapeHtml(log.raw_message)}</td>
        </tr>`
        )
        .join("");

      tbody.querySelectorAll("tr[data-log-index]").forEach((tr) => {
        tr.addEventListener("click", () => {
          const idx = Number(tr.getAttribute("data-log-index"));
          const rec = cachedLogs[idx];
          if (!rec) return;
          document.getElementById("log-detail-json").textContent = JSON.stringify(rec, null, 2);
          openModal("log-detail-modal");
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">${escapeHtml(err.message)}</td></tr>`;
      showToast(err.message, "error");
    }
  }

  async function uploadFile(file) {
    const statusBox = document.getElementById("upload-status");
    const autoAnalyze = document.getElementById("chk-auto-analyze").checked;
    const formData = new FormData();
    formData.append("file", file);
    formData.append("auto_analyze", autoAnalyze ? "true" : "false");

    statusBox.textContent = `Uploading and parsing ${file.name}…`;
    try {
      const res = await apiFetch("/api/logs/upload", { method: "POST", body: formData });
      const threats = res.analysis && res.analysis.stats ? res.analysis.stats.total_threats : 0;
      statusBox.textContent = `Uploaded ${res.filename}: ${res.inserted} inserted, ${res.duplicates_skipped} duplicates skipped, ${res.rejected_count} rejected. Threats detected: ${threats}.`;
      showToast(`Ingested ${res.inserted} logs from ${res.filename}`, "success");
      currentPage = 1;
      await loadLogs();
    } catch (err) {
      statusBox.textContent = `Upload failed: ${err.message}`;
      showToast(err.message, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadLogs();

    document.getElementById("logs-filter-form").addEventListener("submit", (e) => {
      e.preventDefault();
      currentPage = 1;
      loadLogs();
    });

    document.getElementById("btn-logs-reset").addEventListener("click", () => {
      document.getElementById("logs-filter-form").reset();
      currentPage = 1;
      loadLogs();
    });

    document.getElementById("btn-logs-prev").addEventListener("click", () => {
      if (currentPage > 1) { currentPage--; loadLogs(); }
    });
    document.getElementById("btn-logs-next").addEventListener("click", () => {
      if (currentPage < totalPages) { currentPage++; loadLogs(); }
    });

    // Dropzone upload
    const dz = document.getElementById("upload-dropzone");
    const fileInput = document.getElementById("log-file-input");
    dz.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) uploadFile(fileInput.files[0]);
      fileInput.value = "";
    });
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) uploadFile(e.dataTransfer.files[0]);
    });

    // Raw ingest modal
    document.getElementById("btn-open-ingest").addEventListener("click", () => openModal("ingest-modal"));
    document.getElementById("btn-submit-ingest").addEventListener("click", async () => {
      const fmt = document.getElementById("ingest-format").value;
      const raw = document.getElementById("ingest-payload").value.trim();
      if (!raw) {
        showToast("Please paste a log payload first.", "warning");
        return;
      }
      try {
        let body = raw;
        const headers = {};
        if (fmt === "json") {
          body = JSON.parse(raw);
        } else {
          headers["Content-Type"] = "text/plain";
        }
        const res = await apiFetch("/api/logs/ingest?analyze=true", { method: "POST", body, headers });
        showToast(`Ingested ${res.inserted} record(s).`, "success");
        closeModal("ingest-modal");
        document.getElementById("ingest-payload").value = "";
        currentPage = 1;
        await loadLogs();
      } catch (err) {
        showToast(err.message || "Invalid payload format.", "error");
      }
    });

    // Demo generator
    document.getElementById("btn-logs-demo").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Generating…";
      try {
        const res = await apiFetch("/api/logs/demo-generate", { method: "POST", body: { normal_count: 85 } });
        showToast(`Generated & analyzed ${res.inserted} synthetic logs.`, "success");
        currentPage = 1;
        await loadLogs();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Generate Demo Logs";
      }
    });
  });
})();
