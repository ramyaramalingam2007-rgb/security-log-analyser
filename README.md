# SentinelAI SOC — AI-Based Security Log Analysis & Threat Detection System

A full-stack **Cyber Security Web Application** built with **Flask**, **MySQL**, **scikit-learn (Isolation Forest)**, **HTML5/CSS3/JS**, and **Chart.js**. It ingests system, authentication, and web access logs, extracts windowed behavioral features, runs a **hybrid Rule + ML threat detection engine** with MITRE ATT&CK mapping, persists alerts and IP response policies in MySQL, and visualizes SOC telemetry in a responsive dark/light dashboard.

---

## Architecture Overview

```text
+-------------------------------------------------------------------------+
|                    SOC Web UI (Dark / Light Theme)                      |
|   Overview (Chart.js) | Log Explorer | Alerts Triage | IP Policy | Rep. |
+------------------------------------+------------------------------------+
                                     | Fetch API + CSRF Header + Session
+------------------------------------v------------------------------------+
|                      Flask Modular Blueprints (app/)                    |
|  auth_api  |  logs_api  |  analysis_api  |  alerts_api  |  ips/dash API |
+------------------------------------+------------------------------------+
                                     |
+------------------------------------v------------------------------------+
|                          Core Services Layer                            |
|  Sanitizer -> Multi-Format Log Parser (JSON / CSV / Syslog / Apache)    |
|            -> Windowed Feature Extractor (IP & User Profiles)           |
|            -> Hybrid Threat Engine (Rules + Isolation Forest / Z-score) |
|            -> Alert Notifier (Mock / Signed Webhook / SMTP)             |
+------------------------------------+------------------------------------+
                                     | Pooled Parameterized SQL
+------------------------------------v------------------------------------+
|                        MySQL 8.0+ (sql/schema.sql)                      |
|  users | ingestion_batches | security_logs | feature_windows | threats  |
|  threat_logs | alerts | blocked_ips | notification_settings | audit_logs|
+-------------------------------------------------------------------------+
```

### Hybrid Detection Coverage
- **Brute Force Attack** (`T1110.001` / `T1110.003`) — high-volume failed logins or password spraying; elevated to **Critical** if followed by a successful login.
- **Repeated Failed Login Attempts** (`T1110`) — medium-tier authentication failure bursts.
- **Unauthorized Login** (`T1078`) — explicit unauthorized/invalid-user attempts or login success after repeated failures.
- **Suspicious IP Address** (`T1595`) — threat-intel watchlist matches, 4xx spikes, and rapid endpoint enumeration.
- **Possible Data Access Attack** (`T1041` / `T1190` / `T1213`) — bulk data exports, large outbound payloads, sensitive endpoint bursts, and SQLi / path traversal payloads.
- **Unusual User Activity** (`T1548` / `T1078.002` / `T1087`) — privilege escalation (`sudo`/role changes), multi-IP account shifts, off-hours sensitive reads, and standalone **ML anomaly** detections.

Each threat includes `severity` (`Low`, `Medium`, `High`, `Critical`), `confidence` (`0–99.5%`), `detection_source` (`rule`, `ml`, or `hybrid`), MITRE tactic/technique tag, plain-English explanation, structured evidence JSON, and recommended remediation.

---

## Project Structure

```text
├── .env.example                 # Environment variable template (no hardcoded secrets)
├── requirements.txt             # Python dependencies
├── run.py                       # Flask entrypoint + CLI (`create-admin`, `generate-samples`)
├── sql/
│   └── schema.sql               # MySQL 8.0+ schema, indexes, foreign keys & KPI views
├── app/
│   ├── __init__.py              # App factory, CSP/security headers, error handlers
│   ├── config.py                # Env-driven configuration classes
│   ├── db.py                    # MySQL connection pooling + parameterized query helpers
│   ├── auth.py                  # Scrypt password hashing, session auth, RBAC, CSRF checks
│   ├── routes/                  # Modular Flask blueprints (views + REST APIs)
│   └── services/                # Sanitizer, parser, feature extractor, rules, engine, notifier, repo, export
├── ml/
│   ├── anomaly_detector.py      # Isolation Forest (scikit-learn) + MAD/Z-score fallback
│   ├── synthetic_data.py        # Demo log generator (normal + attack scenarios)
│   └── train_model.py           # CLI trainer for persisting Isolation Forest artifact
├── data/
│   ├── sample_logs.json         # Seed/demo JSON logs
│   ├── sample_logs.csv          # Seed/demo CSV logs
│   └── sample_syslog.log        # Seed/demo Syslog/SSH/web lines
├── templates/                   # Jinja2 SOC pages (login, dashboard, logs, alerts, blocked_ips, reports)
├── static/
│   ├── css/soc.css              # Dark/light SOC design system
│   └── js/                      # Fetch/CSRF helper, Chart.js dashboard & page controllers
└── tests/                       # Unit & integration tests for sanitizer, parser & threat engine
```

---

## Setup & Run Instructions

### 1. Create and Activate a Virtual Environment
```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure Environment Variables
```bash
cp .env.example .env
# Generate a strong secret key and place it in SECRET_KEY inside .env:
python -c "import secrets; print(secrets.token_hex(32))"
```
Set your `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, and `MYSQL_DATABASE` values in `.env`.

### 3. Initialize MySQL Database
```bash
mysql -u root -p < sql/schema.sql
```
Create a dedicated least-privilege database user (example):
```sql
CREATE USER 'sentinel_app'@'localhost' IDENTIFIED BY 'replace-with-strong-db-password';
GRANT SELECT, INSERT, UPDATE, DELETE ON sentinel_soc.* TO 'sentinel_app'@'localhost';
FLUSH PRIVILEGES;
```

### 4. Create the Initial Admin Account (No Hardcoded Passwords)
```bash
flask --app run create-admin --username admin --email soc-admin@example.local --role admin
```

### 5. (Optional) Train the Isolation Forest Model & Regenerate Sample Logs
```bash
python -m ml.synthetic_data
python -m ml.train_model --samples 260
```

### 6. Start the Flask Application
```bash
python run.py
```
Open `http://127.0.0.1:5000` in your browser, sign in, and click **Generate Demo Logs** (or upload `data/sample_logs.json` / `data/sample_logs.csv` / `data/sample_syslog.log` in **Log Explorer**).

---

## Key REST API Endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/health` | Public | Database & ML engine health status |
| `POST` | `/api/auth/login` | Public + CSRF | Authenticate session user |
| `POST` | `/api/auth/logout` | Session + CSRF | Clear session |
| `POST` | `/api/logs/ingest` | Session+CSRF or `X-API-Key` | Ingest JSON object/array, NDJSON, or raw syslog |
| `POST` | `/api/logs/upload` | Session + CSRF | Upload `.csv`, `.json`, `.ndjson`, `.log`, `.syslog` |
| `POST` | `/api/logs/demo-generate` | Session + CSRF | Generate synthetic attack & baseline logs |
| `GET` | `/api/logs` | Session | Filterable, paginated normalized logs |
| `POST` | `/api/analysis/run` | Session + CSRF | Run Hybrid Rule + ML detection pipeline |
| `GET` | `/api/analysis/threats` | Session | Detected threats with MITRE tags & evidence |
| `POST` | `/api/analysis/retrain` | Admin + CSRF | Retrain Isolation Forest model |
| `GET` | `/api/alerts` | Session | Filterable alert lifecycle queue |
| `GET` | `/api/alerts/feed` | Session | Live unresolved critical/high alert feed |
| `PATCH` | `/api/alerts/<id>/acknowledge` | Session + CSRF | Mark alert as acknowledged |
| `PATCH` | `/api/alerts/<id>/resolve` | Session + CSRF | Mark alert as resolved with note |
| `GET` | `/api/ips/blocked` | Session | View IP policy block ledger |
| `POST` | `/api/ips/block` | Admin + CSRF | Add IP/CIDR block policy (DB state only) |
| `POST` | `/api/ips/unblock` | Admin + CSRF | Release IP/CIDR block policy |
| `GET` | `/api/dashboard/summary` | Session | KPI card metrics |
| `GET` | `/api/dashboard/charts` | Session | Chart.js series datasets |
| `GET` | `/api/reports/export` | Session | Export `threats`, `alerts`, `logs`, or `blocked_ips` as CSV/JSON |
| `GET/PUT` | `/api/settings/notifications` | Session / Admin+CSRF | Configure mock/live webhook & SMTP alert hooks |

---

## Security Controls Built In
- **Parameterized SQL everywhere** via `mysql-connector-python` prepared statements.
- **Scrypt password hashing** (`werkzeug.security`) + session regeneration on login + HttpOnly/SameSite cookies.
- **CSRF protection** (`X-CSRF-Token`) on all cookie-authenticated state-changing endpoints + optional `X-API-Key` for headless log shippers.
- **Strict Content-Security-Policy** (`script-src 'self' https://cdn.jsdelivr.net`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`.
- **Input & Output Hygiene**: IP/CIDR validation, control-character stripping, SHA-256 log deduplication, safe DOM escaping (`escapeHtml`), webhook URL scheme enforcement with optional HMAC-SHA256 signing, and **CSV formula-injection neutralization (CWE-1236)**.
- **Non-destructive IP Blocking**: Stores block policy state in MySQL instead of modifying OS firewall rules.

---

## Running Tests
```bash
python -m unittest discover -s tests -v
```
