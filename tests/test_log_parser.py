"""Unit tests for JSON, CSV, Syslog, SSH, and Apache/Nginx log parsing."""

import json
import unittest

from app.services.log_parser import (
    parse_csv_text,
    parse_dict_record,
    parse_json_payload,
    parse_log_line,
    parse_syslog_text,
)


class TestLogParser(unittest.TestCase):
    def test_parse_dict_record_normalizes_fields(self):
        rec, err = parse_dict_record({
            "timestamp": "2026-12-28T09:15:00Z",
            "ip": "185.220.101.42",
            "user": "admin",
            "endpoint": "/api/auth/login",
            "method": "post",
            "status": "401",
            "message": "Failed password for admin from 185.220.101.42",
        })
        self.assertIsNone(err)
        self.assertEqual(rec["source_ip"], "185.220.101.42")
        self.assertEqual(rec["username"], "admin")
        self.assertEqual(rec["http_method"], "POST")
        self.assertEqual(rec["status_code"], 401)
        self.assertEqual(rec["source_category"], "auth")
        self.assertEqual(rec["event_type"], "login_failed")
        self.assertEqual(len(rec["log_hash"]), 64)

    def test_parse_dict_rejects_missing_ip(self):
        rec, err = parse_dict_record({"message": "No IP anywhere in this event"})
        self.assertIsNone(rec)
        self.assertIn("IP", err)

    def test_parse_apache_combined_line(self):
        line = '203.0.113.195 - bob [28/Dec/2026:10:12:44 +0000] "GET /.env HTTP/1.1" 403 320 "-" "Nikto/2.5.0"'
        rec, err = parse_log_line(line)
        self.assertIsNone(err)
        self.assertEqual(rec["source_ip"], "203.0.113.195")
        self.assertEqual(rec["username"], "bob")
        self.assertEqual(rec["endpoint"], "/.env")
        self.assertEqual(rec["status_code"], 403)
        self.assertEqual(rec["bytes_sent"], 320)
        self.assertEqual(rec["source_category"], "web")

    def test_parse_ssh_syslog_failed_and_invalid_user(self):
        failed = "Dec 28 11:02:10 prod-01 sshd[2410]: Failed password for root from 185.220.101.42 port 55112 ssh2"
        rec, err = parse_log_line(failed)
        self.assertIsNone(err)
        self.assertEqual(rec["event_type"], "login_failed")
        self.assertEqual(rec["username"], "root")
        self.assertEqual(rec["source_ip"], "185.220.101.42")

        invalid = "Dec 28 11:03:00 prod-01 sshd[2410]: Invalid user oracle from 192.0.2.104 port 44100"
        rec2, err2 = parse_log_line(invalid)
        self.assertIsNone(err2)
        self.assertEqual(rec2["event_type"], "invalid_user")
        self.assertEqual(rec2["username"], "oracle")

    def test_parse_json_envelope_and_errors(self):
        payload = json.dumps({
            "logs": [
                {"source_ip": "10.0.0.1", "event_type": "http_request", "endpoint": "/health", "status_code": 200},
                {"source_ip": "invalid-ip", "event_type": "http_request"},
            ]
        })
        recs, errs = parse_json_payload(payload)
        self.assertEqual(len(recs), 1)
        self.assertEqual(len(errs), 1)

    def test_parse_csv_text(self):
        csv_data = (
            "timestamp,source_ip,username,endpoint,status_code,event_type,raw_message\n"
            "2026-12-28T12:00:00Z,10.0.1.5,alice,/dashboard,200,http_request,OK\n"
            "2026-12-28T12:01:00Z,bad-ip,bob,/login,401,login_failed,Bad IP row\n"
        )
        recs, errs = parse_csv_text(csv_data)
        self.assertEqual(len(recs), 1)
        self.assertEqual(len(errs), 1)
        self.assertEqual(recs[0]["username"], "alice")

    def test_parse_syslog_multiline(self):
        text = "\n".join([
            "Dec 28 12:00:01 web-01 sshd[100]: Accepted password for alice from 10.0.1.14 port 50122 ssh2",
            "Dec 28 12:00:05 web-01 kernel: harmless heartbeat with no ip",
            "Dec 28 12:00:09 web-01 sshd[101]: Failed password for admin from 185.220.101.42 port 51200 ssh2",
        ])
        recs, errs = parse_syslog_text(text)
        self.assertEqual(len(recs), 2)
        self.assertEqual(len(errs), 1)


if __name__ == "__main__":
    unittest.main()
