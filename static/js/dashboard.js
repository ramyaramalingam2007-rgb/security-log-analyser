/* SentinelAI SOC - Overview Dashboard & Chart.js Controller */

(function () {
  "use strict";
  const { apiFetch, escapeHtml, formatUtc, severityBadge, showToast } = window.SentinelAPI;

  let timeChart = null;
  let typesChart = null;
  let ipsChart = null;
  let lastChartsPayload = null;

  function themeColors() {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    return {
      text: isLight ? "#334155" : "#cbd5e1",
      grid: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(148, 163, 184, 0.14)",
      critical: isLight ? "#e11d48" : "#f43f5e",
      high: isLight ? "#ea580c" : "#f97316",
      medium: isLight ? "#ca8a04" : "#eab308",
      low: isLight ? "#16a34a" : "#22c55e",
      accent: isLight ? "#0284c7" : "#38bdf8",
      purple: isLight ? "#7e22ce" : "#a855f7",
      cyan: isLight ? "#0891b2" : "#06b6d4",
    };
  }

  function destroyCharts() {
    if (timeChart) { timeChart.destroy(); timeChart = null; }
    if (typesChart) { typesChart.destroy(); typesChart = null; }
    if (ipsChart) { ipsChart.destroy(); ipsChart = null; }
  }

  function renderCharts(chartsData) {
    lastChartsPayload = chartsData;
    if (typeof Chart === "undefined") return;
    destroyCharts();
    const c = themeColors();

    // 1. Threats Over Time (stacked bar/line combo)
    const timeline = chartsData.threats_over_time || [];
    const timeLabels = timeline.length ? timeline.map((d) => String(d.bucket).slice(5, 16)) : ["No data"];
    const critSeries = timeline.length ? timeline.map((d) => Number(d.critical_count || 0)) : [0];
    const highSeries = timeline.length ? timeline.map((d) => Number(d.high_count || 0)) : [0];
    const medSeries = timeline.length ? timeline.map((d) => Number(d.medium_count || 0)) : [0];

    const timeCtx = document.getElementById("chart-threats-time");
    if (timeCtx) {
      timeChart = new Chart(timeCtx, {
        type: "line",
        data: {
          labels: timeLabels,
          datasets: [
            {
              label: "Critical",
              data: critSeries,
              borderColor: c.critical,
              backgroundColor: "rgba(244,63,94,0.18)",
              fill: true,
              tension: 0.3,
              borderWidth: 2,
            },
            {
              label: "High",
              data: highSeries,
              borderColor: c.high,
              backgroundColor: "rgba(249,115,22,0.14)",
              fill: true,
              tension: 0.3,
              borderWidth: 2,
            },
            {
              label: "Medium",
              data: medSeries,
              borderColor: c.medium,
              backgroundColor: "rgba(234,179,8,0.10)",
              fill: true,
              tension: 0.3,
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: "index", intersect: false },
          plugins: {
            legend: { labels: { color: c.text, boxWidth: 12 } },
          },
          scales: {
            x: { ticks: { color: c.text }, grid: { color: c.grid } },
            y: { beginAtZero: true, ticks: { precision: 0, color: c.text }, grid: { color: c.grid } },
          },
        },
      });
    }

    // 2. Attack Types Breakdown (Doughnut)
    const types = chartsData.attack_types || [];
    const typesCtx = document.getElementById("chart-attack-types");
    if (typesCtx) {
      typesChart = new Chart(typesCtx, {
        type: "doughnut",
        data: {
          labels: types.length ? types.map((t) => t.threat_type) : ["No threats yet"],
          datasets: [
            {
              data: types.length ? types.map((t) => Number(t.count || 0)) : [1],
              backgroundColor: types.length
                ? [c.critical, c.high, c.accent, c.purple, c.medium, c.cyan, c.low]
                : [c.grid],
              borderWidth: 0,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "60%",
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: c.text, boxWidth: 11, font: { size: 11 } },
            },
          },
        },
      });
    }

    // 3. Top Attacker IPs (Horizontal Bar)
    const ips = chartsData.top_attacker_ips || [];
    const ipsCtx = document.getElementById("chart-top-ips");
    if (ipsCtx) {
      ipsChart = new Chart(ipsCtx, {
        type: "bar",
        data: {
          labels: ips.length ? ips.map((r) => r.source_ip) : ["No attackers"],
          datasets: [
            {
              label: "Threats",
              data: ips.length ? ips.map((r) => Number(r.threat_count || 0)) : [0],
              backgroundColor: ips.map((r) =>
                r.peak_severity === "Critical" ? c.critical : r.peak_severity === "High" ? c.high : c.accent
              ),
              borderRadius: 6,
            },
          ],
        },
        options: {
          indexAxis: "y",
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { beginAtZero: true, ticks: { precision: 0, color: c.text }, grid: { color: c.grid } },
            y: { ticks: { color: c.text, font: { family: "JetBrains Mono, monospace", size: 11 } }, grid: { display: false } },
          },
        },
      });
    }
  }

  function renderAlertFeed(alerts) {
    const feed = document.getElementById("live-alert-feed");
    if (!feed) return;
    if (!alerts || !alerts.length) {
      feed.innerHTML = `<div class="empty-state">No open alerts. Click <strong>Generate Demo Logs</strong> to simulate attacks.</div>`;
      return;
    }
    feed.innerHTML = alerts
      .map(
        (a) => `
      <div class="feed-item">
        <div>
          <div class="feed-item-title">${escapeHtml(a.title)}</div>
          <div class="feed-item-meta">
            <span class="mono">${escapeHtml(a.source_ip)}</span>
            ${a.mitre_technique ? `<span class="mitre-tag">${escapeHtml(a.mitre_technique)}</span>` : ""}
            <span>${formatUtc(a.created_at)}</span>
          </div>
        </div>
        <div>${severityBadge(a.severity)}</div>
      </div>`
      )
      .join("");
  }

  async function refreshDashboard() {
    try {
      const [sumRes, chartsRes, feedRes, modelRes] = await Promise.all([
        apiFetch("/api/dashboard/summary"),
        apiFetch("/api/dashboard/charts"),
        apiFetch("/api/alerts/feed?limit=7"),
        apiFetch("/api/analysis/model-status"),
      ]);

      const s = sumRes.summary || {};
      document.getElementById("kpi-total-logs").textContent = Number(s.total_logs || 0).toLocaleString();
      document.getElementById("kpi-threats").textContent = Number(s.threats_detected || 0).toLocaleString();
      document.getElementById("kpi-blocked-ips").textContent = Number(s.blocked_ips || 0).toLocaleString();
      document.getElementById("kpi-critical-alerts").textContent = Number(s.critical_alerts || 0).toLocaleString();
      document.getElementById("kpi-open-alerts-sub").textContent = `${Number(s.open_alerts || 0)} open alerts awaiting triage`;

      const badge = document.getElementById("sidebar-crit-badge");
      if (badge) {
        const crit = Number(s.critical_alerts || 0);
        badge.textContent = crit;
        badge.style.display = crit > 0 ? "inline-flex" : "none";
      }

      const model = modelRes.model || {};
      const statusText = document.getElementById("ml-status-text");
      const statusDot = document.getElementById("ml-status-dot");
      if (statusText && statusDot) {
        statusText.textContent =
          model.backend === "isolation_forest"
            ? "ML: Isolation Forest"
            : "ML: Statistical Fallback";
        statusDot.className = Number(s.critical_alerts || 0) > 0 ? "status-dot crit" : "status-dot";
      }

      renderCharts(chartsRes.charts || {});
      renderAlertFeed(feedRes.alerts || []);
    } catch (err) {
      showToast(err.message || "Failed to load dashboard telemetry.", "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    refreshDashboard();

    window.addEventListener("sentinel:theme-changed", () => {
      if (lastChartsPayload) renderCharts(lastChartsPayload);
    });

    const btnRun = document.getElementById("btn-run-analysis");
    if (btnRun) {
      btnRun.addEventListener("click", async () => {
        btnRun.disabled = true;
        btnRun.textContent = "Analyzing…";
        try {
          const res = await apiFetch("/api/analysis/run", { method: "POST" });
          showToast(
            `Analysis complete: ${res.stats.total_threats} threat(s), ${res.new_alerts} new alert(s).`,
            "success"
          );
          await refreshDashboard();
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          btnRun.disabled = false;
          btnRun.textContent = "Run Detection";
        }
      });
    }

    const btnDemo = document.getElementById("btn-generate-demo");
    if (btnDemo) {
      btnDemo.addEventListener("click", async () => {
        btnDemo.disabled = true;
        btnDemo.textContent = "Generating…";
        try {
          const res = await apiFetch("/api/logs/demo-generate", {
            method: "POST",
            body: { normal_count: 85 },
          });
          showToast(
            `Inserted ${res.inserted} demo logs & detected ${res.analysis.stats.total_threats} threats!`,
            "success"
          );
          await refreshDashboard();
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          btnDemo.disabled = false;
          btnDemo.textContent = "Generate Demo Logs";
        }
      });
    }

    // Light auto-refresh every 30s
    setInterval(refreshDashboard, 30000);
  });
})();
