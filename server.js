/**
 * SentinelAI SOC - Local Dev Preview Server (`npm run dev`)
 * ----------------------------------------------------------------------------
 * Serves the exact HTML/CSS/JS SOC UI and mirrors all REST API contracts using
 * an ephemeral in-memory store backed by the REAL Python log parser, feature
 * extractor, threat rule engine, and ML anomaly detector (`ml/analyze_bridge.py`).
 *
 * Production stack remains Flask + MySQL (`python run.py` + `sql/schema.sql`).
 */

"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");

const ROOT = __dirname;
const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT || 5000);
const TEMPLATES_DIR = path.join(ROOT, "templates");
const STATIC_DIR = path.join(ROOT, "static");
const BRIDGE_SCRIPT = path.join(ROOT, "ml", "analyze_bridge.py");

// Auto-detect Python binary (supports standard Python, Windows py, or LibreOffice bundled Python)
function findPythonBinary() {
  const candidates = [
    process.env.PYTHON_BIN,
    "python",
    "python3",
    "C:\\Program Files\\LibreOffice\\program\\python.exe",
  ].filter(Boolean);

  for (const bin of candidates) {
    try {
      const res = spawnSync(bin, ["--version"], { encoding: "utf8", windowsHide: true });
      if (res.status === 0) return bin;
    } catch (_) {
      // keep searching
    }
  }
  return null;
}

const PYTHON_BIN = findPythonBinary();
if (!PYTHON_BIN) {
  console.error("ERROR: Could not locate a Python binary to run ml/analyze_bridge.py.");
  process.exit(1);
}

function callPythonBridge(payload) {
  const res = spawnSync(PYTHON_BIN, [BRIDGE_SCRIPT], {
    input: JSON.stringify(payload),
    encoding: "utf8",
    maxBuffer: 25 * 1024 * 1024,
    windowsHide: true,
    cwd: ROOT,
  });
  if (res.status !== 0) {
    throw new Error(res.stderr || res.stdout || "Python bridge execution failed");
  }
  return JSON.parse(res.stdout);
}

// ---------------------------------------------------------------------------
// Ephemeral In-Memory Store (preloaded from data/sample_logs.json)
// ---------------------------------------------------------------------------
const state = {
  nextLogId: 1,
  nextBatchId: 1,
  nextThreatId: 1,
  nextAlertId: 1,
  nextBlockId: 1,
  csrfToken: crypto.randomBytes(24).toString("hex"),
  demoUser: {
    id: 1,
    username: "admin",
    email: "soc-admin@example.local",
    role: "admin",
  },
  loggedOut: false,
  logs: [],
  logHashes: new Set(),
  threats: new Map(), // threat_key -> threat obj
  alerts: [],
  featureWindows: [],
  blockedIps: new Map(), // ip -> policy obj
  modelStatus: { backend: "zscore_fallback", sklearn_available: false, is_trained: false },
  notificationSettings: {
    id: 1,
    mode: "mock",
    min_severity: "High",
    webhook_enabled: 0,
    webhook_url: "",
    email_enabled: 0,
    email_to: "",
  },
};

const SEV_RANK = { Low: 1, Medium: 2, High: 3, Critical: 4 };

function insertNormalizedLogs(records) {
  let inserted = 0;
  let duplicates = 0;
  for (const rec of records) {
    if (rec.log_hash && state.logHashes.has(rec.log_hash)) {
      duplicates++;
      continue;
    }
    if (rec.log_hash) state.logHashes.add(rec.log_hash);
    state.logs.push(
      Object.assign({}, rec, {
        id: state.nextLogId++,
        is_analyzed: 0,
        ingested_at: new Date().toISOString(),
      })
    );
    inserted++;
  }
  return { inserted, duplicates };
}

function runAnalysisPipeline() {
  if (!state.logs.length) {
    return { stats: { logs_analyzed: 0, total_threats: 0 }, new_alerts: 0 };
  }
  const result = callPythonBridge({ action: "analyze", logs: state.logs });
  state.featureWindows = result.feature_windows || [];
  state.modelStatus = result.model_status || state.modelStatus;

  let newAlerts = 0;
  for (const th of result.threats || []) {
    const existing = state.threats.get(th.threat_key);
    let threatObj;
    if (existing) {
      if ((SEV_RANK[th.severity] || 0) > (SEV_RANK[existing.severity] || 0)) {
        existing.severity = th.severity;
      }
      existing.confidence = Math.max(Number(existing.confidence), Number(th.confidence));
      existing.last_seen = th.last_seen > existing.last_seen ? th.last_seen : existing.last_seen;
      existing.event_count = Math.max(Number(existing.event_count), Number(th.event_count));
      existing.detection_source = th.detection_source;
      existing.evidence_json = th.evidence_json;
      threatObj = existing;
    } else {
      threatObj = Object.assign({}, th, {
        id: state.nextThreatId++,
        created_at: new Date().toISOString(),
      });
      state.threats.set(th.threat_key, threatObj);

      const alertObj = {
        id: state.nextAlertId++,
        threat_id: threatObj.id,
        severity: threatObj.severity,
        status: "open",
        title: threatObj.title,
        summary: threatObj.explanation,
        source_ip: threatObj.source_ip,
        notification_sent: 1,
        notification_log: {
          mode: state.notificationSettings.mode,
          channel: "mock_hook",
          status: "simulated",
        },
        acknowledged_by_name: null,
        acknowledged_at: null,
        resolved_by_name: null,
        resolved_at: null,
        resolution_note: null,
        created_at: threatObj.created_at,
      };
      state.alerts.push(alertObj);
      newAlerts++;
    }
  }
  for (const l of state.logs) l.is_analyzed = 1;
  return { stats: result.stats, new_alerts: newAlerts, notifications_sent: newAlerts };
}

function seedDemoData() {
  const samplePath = path.join(ROOT, "data", "sample_logs.json");
  if (!fs.existsSync(samplePath)) return;
  const rawText = fs.readFileSync(samplePath, "utf8");
  const parsed = callPythonBridge({ action: "parse", format: "json", text: rawText });
  insertNormalizedLogs(parsed.records || []);
  runAnalysisPipeline();
  console.log(
    `[SentinelAI SOC] Seeded ${state.logs.length} sample logs -> ${state.threats.size} threats, ${state.alerts.length} alerts (Python: ${PYTHON_BIN})`
  );
}

// ---------------------------------------------------------------------------
// Minimal Jinja-compatible Template Renderer (reuses real templates/*.html)
// ---------------------------------------------------------------------------
const VIEW_ROUTES = {
  "views.dashboard_page": "/",
  "views.logs_page": "/logs",
  "views.alerts_page": "/alerts",
  "views.blocked_ips_page": "/blocked-ips",
  "views.reports_page": "/reports",
  "views.login_page": "/login",
};

function renderPage(templateFile, { activePage = "dashboard", error = "", nextUrl = "/" } = {}) {
  let pageHtml = fs.readFileSync(path.join(TEMPLATES_DIR, templateFile), "utf8");
  const extendsBase = pageHtml.includes('{% extends "base.html" %}');

  const resolveExprs = (html) =>
    html
      .replace(/\{\{\s*url_for\('static',\s*filename='([^']+)'\)\s*\}\}/g, (_, f) => `/static/${f}`)
      .replace(/\{\{\s*url_for\('([^']+)'\)\s*\}\}/g, (_, name) => VIEW_ROUTES[name] || "/")
      .replace(/\{\{\s*app_name\s*\}\}/g, "SentinelAI SOC (Dev Preview)")
      .replace(/\{\{\s*csrf_token\(\)\s*\}\}/g, state.csrfToken)
      .replace(/\{\{\s*current_user\.username\[:2\]\|upper\s*\}\}/g, state.demoUser.username.slice(0, 2).toUpperCase())
      .replace(/\{\{\s*current_user\.username\s*\}\}/g, state.demoUser.username)
      .replace(/\{\{\s*current_user\.role\s+if\s+current_user\s+else\s+'analyst'\s*\}\}/g, state.demoUser.role)
      .replace(/\{\{\s*current_user\.role\s*\}\}/g, state.demoUser.role)
      .replace(/\{\{\s*next_url\s+or\s+'\/'\s*\}\}/g, nextUrl)
      .replace(/\{\{\s*error\s+or\s+''\s*\}\}/g, error)
      .replace(/\{%\s*if not error\s*%\}style="display:none;"\{%\s*endif\s*%\}/g, error ? "" : 'style="display:none;"')
      .replace(/\{%\s*if current_user\s*%\}([\s\S]*?)\{%\s*endif\s*%\}/g, "$1")
      .replace(/\{%\s*if active_page == '([^']+)'\s*%\}active\{%\s*endif\s*%\}/g, (_, p) =>
        p === activePage ? "active" : ""
      );

  if (!extendsBase) {
    return resolveExprs(pageHtml);
  }

  const baseHtml = fs.readFileSync(path.join(TEMPLATES_DIR, "base.html"), "utf8");
  const getBlock = (name) => {
    const m = pageHtml.match(new RegExp(`\\{%\\s*block ${name}\\s*%\\}([\\s\\S]*?)\\{%\\s*endblock\\s*%\\}`));
    return m ? m[1] : "";
  };

  let merged = baseHtml.replace(/\{%\s*block (\w+)\s*%\}([\s\S]*?)\{%\s*endblock\s*%\}/g, (_, name, fallback) => {
    const override = getBlock(name);
    return override !== "" ? override : fallback;
  });

  return resolveExprs(merged);
}

// ---------------------------------------------------------------------------
// HTTP Helpers
// ---------------------------------------------------------------------------
const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
  res.end(body);
}

function sendHtml(res, status, html) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
  res.end(html);
}

function readBodyBuffer(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > 12 * 1024 * 1024) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function parseMultipartSingleFile(buffer, contentType) {
  const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/i);
  if (!boundaryMatch) return null;
  const boundary = `--${boundaryMatch[1] || boundaryMatch[2]}`;
  const raw = buffer.toString("latin1");
  const parts = raw.split(boundary);
  let fileName = null;
  let fileContent = null;
  let autoAnalyze = true;

  for (const part of parts) {
    const sepIdx = part.indexOf("\r\n\r\n");
    if (sepIdx === -1) continue;
    const header = part.slice(0, sepIdx);
    const body = part.slice(sepIdx + 4, part.endsWith("\r\n") ? part.length - 2 : part.length);
    if (/name="file"/i.test(header)) {
      const fnMatch = header.match(/filename="([^"]+)"/i);
      fileName = fnMatch ? fnMatch[1] : "upload.log";
      fileContent = Buffer.from(body, "latin1").toString("utf8");
    } else if (/name="auto_analyze"/i.test(header)) {
      autoAnalyze = ["1", "true", "yes"].includes(body.trim().toLowerCase());
    }
  }
  return fileName ? { fileName, fileContent, autoAnalyze } : null;
}

function enrichAlerts() {
  const threatsById = new Map();
  for (const th of state.threats.values()) threatsById.set(th.id, th);
  return state.alerts.map((a) => {
    const t = threatsById.get(a.threat_id) || {};
    const pol = state.blockedIps.get(a.source_ip);
    const ipBlocked = Boolean(pol && pol.status === "active");
    return Object.assign({}, a, {
      threat_type: t.threat_type || "Unknown",
      detection_source: t.detection_source || "rule",
      confidence: t.confidence || 0,
      mitre_tactic: t.mitre_tactic || null,
      mitre_technique: t.mitre_technique || null,
      target_user: t.username || null,
      event_count: t.event_count || 1,
      evidence_json: t.evidence_json || {},
      recommended_action: t.recommended_action || "",
      first_seen: t.first_seen || a.created_at,
      last_seen: t.last_seen || a.created_at,
      ip_is_blocked: ipBlocked ? 1 : 0,
    });
  });
}

function getSummary() {
  const threats = Array.from(state.threats.values());
  const sevMap = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  for (const t of threats) sevMap[t.severity] = (sevMap[t.severity] || 0) + 1;
  let blockedCount = 0;
  for (const b of state.blockedIps.values()) {
    if (b.status === "active") blockedCount++;
  }
  const criticalAlerts = state.alerts.filter((a) => a.severity === "Critical" && a.status !== "resolved").length;
  const openAlerts = state.alerts.filter((a) => a.status === "open").length;
  return {
    total_logs: state.logs.length,
    threats_detected: threats.length,
    blocked_ips: blockedCount,
    critical_alerts: criticalAlerts,
    open_alerts: openAlerts,
    severity_breakdown: sevMap,
  };
}

function getCharts() {
  const threats = Array.from(state.threats.values());
  const timelineMap = new Map();
  const ipMap = new Map();
  const typeMap = new Map();
  const srcMap = new Map();

  for (const t of threats) {
    const bucket = String(t.first_seen || "").slice(0, 13).replace("T", " ") + ":00";
    const tb = timelineMap.get(bucket) || { bucket, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, total: 0 };
    if (t.severity === "Critical") tb.critical_count++;
    else if (t.severity === "High") tb.high_count++;
    else if (t.severity === "Medium") tb.medium_count++;
    else tb.low_count++;
    tb.total++;
    timelineMap.set(bucket, tb);

    const ipb = ipMap.get(t.source_ip) || { source_ip: t.source_ip, threat_count: 0, total_events: 0, peak_severity: "Low", last_seen: t.last_seen };
    ipb.threat_count++;
    ipb.total_events += Number(t.event_count || 1);
    if ((SEV_RANK[t.severity] || 0) > (SEV_RANK[ipb.peak_severity] || 0)) ipb.peak_severity = t.severity;
    if (t.last_seen > ipb.last_seen) ipb.last_seen = t.last_seen;
    ipMap.set(t.source_ip, ipb);

    typeMap.set(t.threat_type, (typeMap.get(t.threat_type) || 0) + 1);
    srcMap.set(t.detection_source, (srcMap.get(t.detection_source) || 0) + 1);
  }

  return {
    threats_over_time: Array.from(timelineMap.values()).sort((a, b) => a.bucket.localeCompare(b.bucket)),
    top_attacker_ips: Array.from(ipMap.values())
      .sort((a, b) => b.threat_count - a.threat_count || b.total_events - a.total_events)
      .slice(0, 8),
    attack_types: Array.from(typeMap.entries())
      .map(([threat_type, count]) => ({ threat_type, count }))
      .sort((a, b) => b.count - a.count),
    detection_sources: Array.from(srcMap.entries()).map(([detection_source, count]) => ({ detection_source, count })),
  };
}

// ---------------------------------------------------------------------------
// Request Router
// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  try {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || `${HOST}:${PORT}`}`);
    const pathname = parsedUrl.pathname;
    const qs = parsedUrl.searchParams;
    const method = req.method.toUpperCase();

    // Static assets (safe against path traversal)
    if (pathname.startsWith("/static/")) {
      const rel = pathname.slice("/static/".length);
      const target = path.resolve(STATIC_DIR, rel);
      if (!target.startsWith(STATIC_DIR) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      const ext = path.extname(target).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(target).pipe(res);
      return;
    }

    // HTML views
    if (method === "GET") {
      if (pathname === "/") return sendHtml(res, 200, renderPage("dashboard.html", { activePage: "dashboard" }));
      if (pathname === "/logs") return sendHtml(res, 200, renderPage("logs.html", { activePage: "logs" }));
      if (pathname === "/alerts") return sendHtml(res, 200, renderPage("alerts.html", { activePage: "alerts" }));
      if (pathname === "/blocked-ips") return sendHtml(res, 200, renderPage("blocked_ips.html", { activePage: "blocked_ips" }));
      if (pathname === "/reports") return sendHtml(res, 200, renderPage("reports.html", { activePage: "reports" }));
      if (pathname === "/login") return sendHtml(res, 200, renderPage("login.html"));
    }

    // API: Health
    if (pathname === "/api/health" && method === "GET") {
      return sendJson(res, 200, {
        status: "ok",
        mode: "local_dev_preview",
        database: { status: "in_memory_demo", note: "Run `python run.py` for MySQL mode." },
        ml_engine: state.modelStatus,
      });
    }

    // API: Auth (ephemeral demo session)
    if (pathname === "/api/auth/csrf" && method === "GET") {
      return sendJson(res, 200, { csrf_token: state.csrfToken });
    }
    if (pathname === "/api/auth/me" && method === "GET") {
      return sendJson(res, 200, { user: state.demoUser });
    }
    if (pathname === "/api/auth/login" && method === "POST") {
      state.loggedOut = false;
      return sendJson(res, 200, { message: "Signed in to local dev preview.", user: state.demoUser, csrf_token: state.csrfToken });
    }
    if (pathname === "/api/auth/logout" && method === "POST") {
      state.loggedOut = true;
      return sendJson(res, 200, { message: "Logged out." });
    }

    // API: Dashboard
    if (pathname === "/api/dashboard/summary" && method === "GET") {
      return sendJson(res, 200, { summary: getSummary() });
    }
    if (pathname === "/api/dashboard/charts" && method === "GET") {
      return sendJson(res, 200, { charts: getCharts() });
    }

    // API: Logs
    if (pathname === "/api/logs" && method === "GET") {
      const limit = Math.max(1, Math.min(200, Number(qs.get("limit") || 25)));
      const page = Math.max(1, Number(qs.get("page") || 1));
      const q = (qs.get("q") || "").toLowerCase();
      const ip = qs.get("ip") || "";
      const cat = (qs.get("source_category") || "").toLowerCase();
      const code = qs.get("status_code") || "";

      const filtered = state.logs
        .filter((l) => {
          if (ip && l.source_ip !== ip) return false;
          if (cat && l.source_category !== cat) return false;
          if (code && String(l.status_code || "") !== code) return false;
          if (q) {
            const hay = `${l.raw_message || ""} ${l.endpoint || ""} ${l.source_ip || ""} ${l.username || ""}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        })
        .sort((a, b) => String(b.event_time).localeCompare(String(a.event_time)));

      const total = filtered.length;
      const start = (page - 1) * limit;
      return sendJson(res, 200, {
        logs: filtered.slice(start, start + limit),
        pagination: { page, limit, total, pages: Math.max(1, Math.ceil(total / limit)) },
      });
    }

    if (pathname === "/api/logs/ingest" && method === "POST") {
      const buf = await readBodyBuffer(req);
      const rawText = buf.toString("utf8");
      const fmt = (req.headers["content-type"] || "").includes("json") ? "json" : "syslog";
      const parsed = callPythonBridge({ action: "parse", format: fmt, text: rawText });
      if (!parsed.records || !parsed.records.length) {
        return sendJson(res, 400, { error: "No valid log entries found.", validation_errors: parsed.errors || [] });
      }
      const { inserted, duplicates } = insertNormalizedLogs(parsed.records);
      const analysis = qs.get("analyze") === "false" ? null : runAnalysisPipeline();
      return sendJson(res, 201, {
        batch_id: state.nextBatchId++,
        inserted,
        duplicates_skipped: duplicates,
        rejected_count: (parsed.errors || []).length,
        validation_errors: (parsed.errors || []).slice(0, 25),
        analysis,
      });
    }

    if (pathname === "/api/logs/upload" && method === "POST") {
      const buf = await readBodyBuffer(req);
      const parsedFile = parseMultipartSingleFile(buf, req.headers["content-type"] || "");
      if (!parsedFile) return sendJson(res, 400, { error: "No file uploaded." });
      const ext = path.extname(parsedFile.fileName).toLowerCase();
      const fmt = ext === ".csv" ? "csv" : ext === ".json" || ext === ".ndjson" ? "json" : "syslog";
      const parsed = callPythonBridge({ action: "parse", format: fmt, text: parsedFile.fileContent });
      if (!parsed.records || !parsed.records.length) {
        return sendJson(res, 400, { error: "No valid log records parsed.", validation_errors: parsed.errors || [] });
      }
      const { inserted, duplicates } = insertNormalizedLogs(parsed.records);
      const analysis = parsedFile.autoAnalyze ? runAnalysisPipeline() : null;
      return sendJson(res, 201, {
        batch_id: state.nextBatchId++,
        filename: parsedFile.fileName,
        source_type: `${fmt}_upload`,
        inserted,
        duplicates_skipped: duplicates,
        rejected_count: (parsed.errors || []).length,
        analysis,
      });
    }

    if (pathname === "/api/logs/demo-generate" && method === "POST") {
      const buf = await readBodyBuffer(req);
      let normalCount = 85;
      try {
        const body = JSON.parse(buf.toString("utf8") || "{}");
        if (body.normal_count) normalCount = Number(body.normal_count);
      } catch (_) {}
      const gen = callPythonBridge({ action: "generate", normal_count: normalCount });
      const { inserted, duplicates } = insertNormalizedLogs(gen.records || []);
      const analysis = runAnalysisPipeline();
      return sendJson(res, 201, {
        batch_id: state.nextBatchId++,
        generated: gen.generated,
        inserted,
        duplicates_skipped: duplicates,
        analysis,
      });
    }

    // API: Analysis
    if (pathname === "/api/analysis/run" && method === "POST") {
      return sendJson(res, 200, runAnalysisPipeline());
    }
    if (pathname === "/api/analysis/threats" && method === "GET") {
      return sendJson(res, 200, {
        threats: Array.from(state.threats.values()),
        pagination: { page: 1, limit: 200, total: state.threats.size, pages: 1 },
      });
    }
    if (pathname === "/api/analysis/features" && method === "GET") {
      return sendJson(res, 200, { windows: state.featureWindows });
    }
    if (pathname === "/api/analysis/model-status" && method === "GET") {
      return sendJson(res, 200, { model: state.modelStatus });
    }
    if (pathname === "/api/analysis/retrain" && method === "POST") {
      const result = runAnalysisPipeline();
      return sendJson(res, 200, { retrain: result.stats, status: state.modelStatus });
    }

    // API: Alerts
    if (pathname === "/api/alerts/feed" && method === "GET") {
      const limit = Math.max(1, Math.min(30, Number(qs.get("limit") || 8)));
      const rows = enrichAlerts()
        .filter((a) => a.status !== "resolved")
        .sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0))
        .slice(0, limit);
      return sendJson(res, 200, { alerts: rows });
    }

    if (pathname === "/api/alerts" && method === "GET") {
      const limit = Math.max(1, Math.min(200, Number(qs.get("limit") || 25)));
      const page = Math.max(1, Number(qs.get("page") || 1));
      const statusF = (qs.get("status") || "").toLowerCase();
      const sevF = qs.get("severity") || "";
      const ipF = qs.get("ip") || "";
      const q = (qs.get("q") || "").toLowerCase();

      const statusRank = { open: 1, acknowledged: 2, resolved: 3 };
      const filtered = enrichAlerts()
        .filter((a) => {
          if (statusF && a.status !== statusF) return false;
          if (sevF && a.severity !== sevF) return false;
          if (ipF && a.source_ip !== ipF) return false;
          if (q) {
            const hay = `${a.title} ${a.summary} ${a.source_ip} ${a.threat_type} ${a.mitre_technique || ""}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        })
        .sort(
          (a, b) =>
            (statusRank[a.status] || 9) - (statusRank[b.status] || 9) ||
            (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0)
        );
      const total = filtered.length;
      const start = (page - 1) * limit;
      return sendJson(res, 200, {
        alerts: filtered.slice(start, start + limit),
        pagination: { page, limit, total, pages: Math.max(1, Math.ceil(total / limit)) },
      });
    }

    const ackMatch = pathname.match(/^\/api\/alerts\/(\d+)\/acknowledge$/);
    if (ackMatch && (method === "PATCH" || method === "POST")) {
      const alert = state.alerts.find((a) => a.id === Number(ackMatch[1]));
      if (!alert) return sendJson(res, 404, { error: "Alert not found." });
      if (alert.status === "open") {
        alert.status = "acknowledged";
        alert.acknowledged_by_name = state.demoUser.username;
        alert.acknowledged_at = new Date().toISOString();
      }
      return sendJson(res, 200, { message: "Alert acknowledged.", alert });
    }

    const resMatch = pathname.match(/^\/api\/alerts\/(\d+)\/resolve$/);
    if (resMatch && (method === "PATCH" || method === "POST")) {
      const buf = await readBodyBuffer(req);
      let note = "Resolved via SOC console.";
      try {
        const body = JSON.parse(buf.toString("utf8") || "{}");
        if (body.note) note = String(body.note).slice(0, 500);
      } catch (_) {}
      const alert = state.alerts.find((a) => a.id === Number(resMatch[1]));
      if (!alert) return sendJson(res, 404, { error: "Alert not found." });
      alert.status = "resolved";
      alert.acknowledged_by_name = alert.acknowledged_by_name || state.demoUser.username;
      alert.acknowledged_at = alert.acknowledged_at || new Date().toISOString();
      alert.resolved_by_name = state.demoUser.username;
      alert.resolved_at = new Date().toISOString();
      alert.resolution_note = note;
      return sendJson(res, 200, { message: "Alert resolved.", alert });
    }

    // API: Blocked IPs
    if (pathname === "/api/ips/blocked" && method === "GET") {
      const sf = (qs.get("status") || "").toLowerCase();
      const rows = Array.from(state.blockedIps.values())
        .filter((r) => !sf || r.status === sf)
        .sort((a, b) => (a.status === b.status ? 0 : a.status === "active" ? -1 : 1));
      return sendJson(res, 200, { blocked_ips: rows });
    }
    if (pathname === "/api/ips/block" && method === "POST") {
      const body = JSON.parse((await readBodyBuffer(req)).toString("utf8") || "{}");
      const ip = String(body.ip_address || body.ip || "").trim();
      if (!ip) return sendJson(res, 400, { error: "IP address is required." });
      const expiresHours = Number(body.expires_hours || 0);
      const policy = {
        id: state.nextBlockId++,
        ip_address: ip,
        status: "active",
        severity: body.severity || "High",
        reason: String(body.reason || "Blocked by SOC admin").slice(0, 500),
        threat_id: body.threat_id || null,
        blocked_by_name: state.demoUser.username,
        blocked_at: new Date().toISOString(),
        expires_at: expiresHours > 0 ? new Date(Date.now() + expiresHours * 3600 * 1000).toISOString() : null,
        unblocked_by_name: null,
        unblocked_at: null,
      };
      state.blockedIps.set(ip, policy);
      return sendJson(res, 201, { message: `Policy block active for ${ip}.`, policy });
    }
    if (pathname === "/api/ips/unblock" && method === "POST") {
      const body = JSON.parse((await readBodyBuffer(req)).toString("utf8") || "{}");
      const ip = String(body.ip_address || body.ip || "").trim();
      const existing = state.blockedIps.get(ip);
      if (!existing) return sendJson(res, 404, { error: `No block record found for ${ip}.` });
      existing.status = "released";
      existing.unblocked_by_name = state.demoUser.username;
      existing.unblocked_at = new Date().toISOString();
      return sendJson(res, 200, { message: `IP ${ip} released.`, policy: existing });
    }

    // API: Reports Export
    if (pathname === "/api/reports/export" && method === "GET") {
      const type = (qs.get("type") || "threats").toLowerCase();
      const fmt = (qs.get("format") || "csv").toLowerCase();
      const sev = qs.get("severity") || "";
      const ip = qs.get("ip") || "";
      let records = [];
      let columns = [];

      if (type === "alerts") {
        records = enrichAlerts();
        columns = ["id", "severity", "status", "threat_type", "detection_source", "source_ip", "confidence", "mitre_technique", "title", "summary", "created_at"];
      } else if (type === "logs") {
        records = state.logs;
        columns = ["id", "event_time", "source_category", "event_type", "source_ip", "username", "endpoint", "status_code", "bytes_sent", "raw_message"];
      } else if (type === "blocked_ips") {
        records = Array.from(state.blockedIps.values());
        columns = ["id", "ip_address", "status", "severity", "reason", "blocked_by_name", "blocked_at", "expires_at"];
      } else {
        records = Array.from(state.threats.values());
        columns = ["id", "threat_type", "detection_source", "severity", "confidence", "mitre_tactic", "mitre_technique", "source_ip", "username", "event_count", "title", "explanation"];
      }

      if (sev) records = records.filter((r) => !r.severity || r.severity === sev);
      if (ip) records = records.filter((r) => (r.source_ip || r.ip_address) === ip);

      const fname = `sentinel_${type}.${fmt}`;
      if (fmt === "json") {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Disposition": `attachment; filename="${fname}"`,
        });
        res.end(JSON.stringify({ system: "SentinelAI SOC", report_type: type, total_records: records.length, data: records }, null, 2));
        return;
      }
      const csvRes = callPythonBridge({ action: "export_csv", records, columns });
      res.writeHead(200, {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="${fname}"`,
      });
      res.end(csvRes.csv || "");
      return;
    }

    // API: Notification Settings
    if (pathname === "/api/settings/notifications" && method === "GET") {
      return sendJson(res, 200, { settings: state.notificationSettings });
    }
    if (pathname === "/api/settings/notifications" && (method === "PUT" || method === "POST")) {
      const body = JSON.parse((await readBodyBuffer(req)).toString("utf8") || "{}");
      state.notificationSettings = Object.assign({}, state.notificationSettings, {
        mode: body.mode === "live" ? "live" : "mock",
        min_severity: body.min_severity || "High",
        webhook_enabled: body.webhook_enabled ? 1 : 0,
        webhook_url: String(body.webhook_url || "").slice(0, 500),
        email_enabled: body.email_enabled ? 1 : 0,
        email_to: String(body.email_to || "").slice(0, 255),
      });
      return sendJson(res, 200, { message: "Settings saved.", settings: state.notificationSettings });
    }
    if (pathname === "/api/settings/notifications/test" && method === "POST") {
      return sendJson(res, 200, {
        test_result: {
          dispatched_at: new Date().toISOString(),
          mode: state.notificationSettings.mode,
          channels: [{ channel: "mock_hook", status: "simulated", note: "Dev preview safe mock mode." }],
          sent: true,
        },
      });
    }

    return sendJson(res, 404, { error: "Resource not found." });
  } catch (err) {
    console.error("[server error]", err);
    return sendJson(res, 500, { error: err.message || "Internal server error." });
  }
});

seedDemoData();
server.listen(PORT, HOST, () => {
  console.log(`[SentinelAI SOC] Dev preview running at http://${HOST}:${PORT}`);
});
