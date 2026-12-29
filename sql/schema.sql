-- ============================================================================
-- SentinelAI SOC - AI-Based Security Log Analysis & Threat Detection System
-- Database Engine: MySQL 8.0+ (utf8mb4)
-- Notes:
--   - All timestamps are stored in UTC (DATETIME(3) / DATETIME).
--   - All application queries MUST use parameterized prepared statements.
--   - No default/hardcoded admin credentials are inserted here.
--     Use `flask --app run create-admin` after applying this schema.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `sentinel_soc`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `sentinel_soc`;

-- ----------------------------------------------------------------------------
-- 1. Users (RBAC: admin, analyst)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id`            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `username`      VARCHAR(64)     NOT NULL,
    `email`         VARCHAR(255)    NOT NULL,
    `password_hash` VARCHAR(255)    NOT NULL,
    `role`          ENUM('admin', 'analyst') NOT NULL DEFAULT 'analyst',
    `is_active`     TINYINT(1)      NOT NULL DEFAULT 1,
    `last_login_at` DATETIME        NULL,
    `created_at`    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_users_username` (`username`),
    UNIQUE KEY `uq_users_email` (`email`),
    KEY `idx_users_role_active` (`role`, `is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. Ingestion Batches (tracks API / CSV / JSON / Syslog / Demo uploads)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `ingestion_batches` (
    `id`              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `source_type`     ENUM('api', 'json_upload', 'csv_upload', 'syslog_upload', 'demo_synthetic') NOT NULL,
    `filename`        VARCHAR(255)    NULL,
    `total_records`   INT UNSIGNED    NOT NULL DEFAULT 0,
    `accepted_count`  INT UNSIGNED    NOT NULL DEFAULT 0,
    `rejected_count`  INT UNSIGNED    NOT NULL DEFAULT 0,
    `uploaded_by`     BIGINT UNSIGNED NULL,
    `notes`           VARCHAR(500)    NULL,
    `created_at`      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_batches_source_created` (`source_type`, `created_at`),
    CONSTRAINT `fk_batches_user`
        FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. Security Logs (normalized system, auth/login, and web access records)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `security_logs` (
    `id`             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `batch_id`       BIGINT UNSIGNED NULL,
    `event_time`     DATETIME(3)     NOT NULL,
    `source_category` ENUM('auth', 'web', 'system', 'database', 'api', 'unknown') NOT NULL DEFAULT 'unknown',
    `event_type`     VARCHAR(64)     NOT NULL,
    `source_ip`      VARCHAR(45)     NOT NULL,
    `username`       VARCHAR(128)    NULL,
    `endpoint`       VARCHAR(512)    NULL,
    `http_method`    VARCHAR(16)     NULL,
    `status_code`    SMALLINT UNSIGNED NULL,
    `bytes_sent`     INT UNSIGNED    NOT NULL DEFAULT 0,
    `user_agent`     VARCHAR(512)    NULL,
    `raw_message`    TEXT            NOT NULL,
    `log_hash`       CHAR(64)        NOT NULL,
    `is_analyzed`    TINYINT(1)      NOT NULL DEFAULT 0,
    `metadata_json`  JSON            NULL,
    `ingested_at`    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_logs_hash` (`log_hash`),
    KEY `idx_logs_event_time` (`event_time`),
    KEY `idx_logs_ip_time` (`source_ip`, `event_time`),
    KEY `idx_logs_user_time` (`username`, `event_time`),
    KEY `idx_logs_type_status` (`event_type`, `status_code`),
    KEY `idx_logs_category_time` (`source_category`, `event_time`),
    KEY `idx_logs_unanalyzed` (`is_analyzed`, `event_time`),
    CONSTRAINT `fk_logs_batch`
        FOREIGN KEY (`batch_id`) REFERENCES `ingestion_batches` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. Extracted Feature Windows (persisted for ML inspection & auditability)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `feature_windows` (
    `id`                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `window_start`        DATETIME        NOT NULL,
    `window_end`          DATETIME        NOT NULL,
    `source_ip`           VARCHAR(45)     NOT NULL,
    `username`            VARCHAR(128)    NULL,
    `total_events`        INT UNSIGNED    NOT NULL DEFAULT 0,
    `failed_logins`       INT UNSIGNED    NOT NULL DEFAULT 0,
    `successful_logins`   INT UNSIGNED    NOT NULL DEFAULT 0,
    `unique_endpoints`    INT UNSIGNED    NOT NULL DEFAULT 0,
    `error_4xx_count`     INT UNSIGNED    NOT NULL DEFAULT 0,
    `error_5xx_count`     INT UNSIGNED    NOT NULL DEFAULT 0,
    `sensitive_hits`      INT UNSIGNED    NOT NULL DEFAULT 0,
    `off_hours_ratio`     DECIMAL(5, 4)   NOT NULL DEFAULT 0.0000,
    `request_rate_per_min` DECIMAL(10, 2) NOT NULL DEFAULT 0.00,
    `bytes_sent_total`    BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `ml_anomaly_score`    DECIMAL(5, 4)   NULL,
    `is_anomaly`          TINYINT(1)      NOT NULL DEFAULT 0,
    `created_at`          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_fw_ip_window` (`source_ip`, `window_start`, `window_end`),
    KEY `idx_fw_anomaly` (`is_anomaly`, `ml_anomaly_score`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. Threats (Hybrid Rule + ML detections)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `threats` (
    `id`               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `threat_key`       CHAR(64)        NOT NULL,
    `threat_type`      VARCHAR(100)    NOT NULL,
    `detection_source` ENUM('rule', 'ml', 'hybrid') NOT NULL DEFAULT 'rule',
    `severity`         ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL,
    `confidence`       DECIMAL(5, 2)   NOT NULL,
    `mitre_tactic`     VARCHAR(64)     NULL,
    `mitre_technique`  VARCHAR(32)     NULL,
    `source_ip`        VARCHAR(45)     NOT NULL,
    `username`         VARCHAR(128)    NULL,
    `first_seen`       DATETIME(3)     NOT NULL,
    `last_seen`        DATETIME(3)     NOT NULL,
    `event_count`      INT UNSIGNED    NOT NULL DEFAULT 1,
    `title`            VARCHAR(200)    NOT NULL,
    `explanation`      TEXT            NOT NULL,
    `evidence_json`    JSON            NULL,
    `recommended_action` VARCHAR(255)  NULL,
    `created_at`       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_threats_key` (`threat_key`),
    KEY `idx_threats_severity_time` (`severity`, `last_seen`),
    KEY `idx_threats_ip_time` (`source_ip`, `last_seen`),
    KEY `idx_threats_type_time` (`threat_type`, `last_seen`),
    KEY `idx_threats_source` (`detection_source`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. Threat-to-Log Mapping (traceability from alert back to raw evidence logs)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `threat_logs` (
    `threat_id` BIGINT UNSIGNED NOT NULL,
    `log_id`    BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (`threat_id`, `log_id`),
    KEY `idx_tl_log` (`log_id`),
    CONSTRAINT `fk_tl_threat`
        FOREIGN KEY (`threat_id`) REFERENCES `threats` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_tl_log`
        FOREIGN KEY (`log_id`) REFERENCES `security_logs` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. Alerts (lifecycle: open -> acknowledged -> resolved)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `alerts` (
    `id`               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `threat_id`        BIGINT UNSIGNED NOT NULL,
    `severity`         ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL,
    `status`           ENUM('open', 'acknowledged', 'resolved') NOT NULL DEFAULT 'open',
    `title`            VARCHAR(200)    NOT NULL,
    `summary`          TEXT            NOT NULL,
    `source_ip`        VARCHAR(45)     NOT NULL,
    `notification_sent` TINYINT(1)     NOT NULL DEFAULT 0,
    `notification_log` JSON            NULL,
    `acknowledged_by`  BIGINT UNSIGNED NULL,
    `acknowledged_at`  DATETIME        NULL,
    `resolved_by`      BIGINT UNSIGNED NULL,
    `resolved_at`      DATETIME        NULL,
    `resolution_note`  VARCHAR(500)    NULL,
    `created_at`       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_alerts_threat` (`threat_id`),
    KEY `idx_alerts_status_severity` (`status`, `severity`, `created_at`),
    KEY `idx_alerts_ip` (`source_ip`),
    KEY `idx_alerts_created` (`created_at`),
    CONSTRAINT `fk_alerts_threat`
        FOREIGN KEY (`threat_id`) REFERENCES `threats` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_alerts_ack_user`
        FOREIGN KEY (`acknowledged_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT `fk_alerts_res_user`
        FOREIGN KEY (`resolved_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 8. Blocked IPs (Policy State - NO destructive OS firewall edits by default)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `blocked_ips` (
    `id`           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `ip_address`   VARCHAR(45)     NOT NULL,
    `status`       ENUM('active', 'released') NOT NULL DEFAULT 'active',
    `reason`       VARCHAR(500)    NOT NULL,
    `severity`     ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL DEFAULT 'High',
    `threat_id`    BIGINT UNSIGNED NULL,
    `blocked_by`   BIGINT UNSIGNED NULL,
    `blocked_at`   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `expires_at`   DATETIME        NULL,
    `unblocked_by` BIGINT UNSIGNED NULL,
    `unblocked_at` DATETIME        NULL,
    `unblock_note` VARCHAR(500)    NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_blocked_ip` (`ip_address`),
    KEY `idx_blocked_status_expires` (`status`, `expires_at`),
    CONSTRAINT `fk_blocked_threat`
        FOREIGN KEY (`threat_id`) REFERENCES `threats` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT `fk_blocked_by`
        FOREIGN KEY (`blocked_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT `fk_unblocked_by`
        FOREIGN KEY (`unblocked_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 9. Notification Hooks (runtime configurable webhook / email policy)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `notification_settings` (
    `id`              TINYINT UNSIGNED NOT NULL,
    `mode`            ENUM('mock', 'live') NOT NULL DEFAULT 'mock',
    `min_severity`    ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL DEFAULT 'High',
    `webhook_enabled` TINYINT(1)       NOT NULL DEFAULT 0,
    `webhook_url`     VARCHAR(500)     NULL,
    `email_enabled`   TINYINT(1)       NOT NULL DEFAULT 0,
    `email_to`        VARCHAR(255)     NULL,
    `updated_by`      BIGINT UNSIGNED  NULL,
    `updated_at`      DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    CONSTRAINT `fk_notif_user`
        FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO `notification_settings` (`id`, `mode`, `min_severity`, `webhook_enabled`, `email_enabled`)
VALUES (1, 'mock', 'High', 0, 0);

-- ----------------------------------------------------------------------------
-- 10. Admin Audit Log (immutable record of auth, triage, IP policy, exports)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id`          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `actor_id`    BIGINT UNSIGNED NULL,
    `action`      VARCHAR(100)    NOT NULL,
    `target_type` VARCHAR(64)     NULL,
    `target_id`   VARCHAR(128)    NULL,
    `ip_address`  VARCHAR(45)     NULL,
    `details_json` JSON           NULL,
    `created_at`  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_audit_action_time` (`action`, `created_at`),
    KEY `idx_audit_actor` (`actor_id`, `created_at`),
    CONSTRAINT `fk_audit_actor`
        FOREIGN KEY (`actor_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- Helpful Reporting Views
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW `v_soc_kpi_summary` AS
SELECT
    (SELECT COUNT(*) FROM `security_logs`) AS `total_logs`,
    (SELECT COUNT(*) FROM `threats`) AS `threats_detected`,
    (SELECT COUNT(*) FROM `blocked_ips` WHERE `status` = 'active' AND (`expires_at` IS NULL OR `expires_at` > UTC_TIMESTAMP())) AS `blocked_ips`,
    (SELECT COUNT(*) FROM `alerts` WHERE `severity` = 'Critical' AND `status` <> 'resolved') AS `critical_alerts`,
    (SELECT COUNT(*) FROM `alerts` WHERE `status` = 'open') AS `open_alerts`;

CREATE OR REPLACE VIEW `v_top_attacker_ips` AS
SELECT
    `source_ip`,
    COUNT(*) AS `threat_count`,
    SUM(`event_count`) AS `total_events`,
    MAX(`severity`) AS `peak_severity`,
    MAX(`last_seen`) AS `last_seen`
FROM `threats`
GROUP BY `source_ip`
ORDER BY `threat_count` DESC, `total_events` DESC;
