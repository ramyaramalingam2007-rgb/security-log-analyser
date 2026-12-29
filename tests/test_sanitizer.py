"""Unit tests for input validation and payload/CSV sanitization."""

import unittest

from app.services.sanitizer import (
    is_safe_webhook_url,
    parse_status_code,
    parse_timestamp,
    sanitize_csv_cell,
    sanitize_text,
    sanitize_username,
    validate_ip,
    validate_ip_or_cidr,
)


class TestSanitizer(unittest.TestCase):
    def test_validate_ip_and_cidr(self):
        self.assertEqual(validate_ip("185.220.101.42"), "185.220.101.42")
        self.assertEqual(validate_ip("2001:db8::1"), "2001:db8::1")
        self.assertIsNone(validate_ip("999.999.999.999"))
        self.assertIsNone(validate_ip("not-an-ip"))
        self.assertEqual(validate_ip_or_cidr("192.168.1.50/24"), "192.168.1.0/24")
        self.assertIsNone(validate_ip_or_cidr("192.168.1.0/99"))

    def test_sanitize_text_strips_control_chars_and_bounds_length(self):
        cleaned = sanitize_text("hello\x00\x07\nworld  test", max_len=100)
        self.assertEqual(cleaned, "hello world test")
        self.assertEqual(len(sanitize_text("a" * 500, max_len=50)), 50)

    def test_sanitize_username(self):
        self.assertEqual(sanitize_username("alice<script>"), "alicescript")
        self.assertEqual(sanitize_username("svc_backup@corp"), "svc_backup@corp")
        self.assertIsNone(sanitize_username("   "))

    def test_csv_formula_injection_protection(self):
        self.assertEqual(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(sanitize_csv_cell("+1+1"), "'+1+1")
        self.assertEqual(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)")
        self.assertEqual(sanitize_csv_cell("normal value"), "normal value")

    def test_parse_status_code_and_timestamp(self):
        self.assertEqual(parse_status_code("401"), 401)
        self.assertIsNone(parse_status_code(99))
        self.assertIsNone(parse_status_code(700))
        dt = parse_timestamp("2026-12-28T14:30:00Z")
        self.assertIsNotNone(dt)
        self.assertEqual((dt.year, dt.month, dt.day, dt.hour), (2026, 12, 28, 14))

    def test_webhook_url_validation(self):
        self.assertTrue(is_safe_webhook_url("https://hooks.example.com/alert"))
        self.assertTrue(is_safe_webhook_url("http://localhost:8080/hook"))
        self.assertFalse(is_safe_webhook_url("file:///etc/passwd"))
        self.assertFalse(is_safe_webhook_url("javascript:alert(1)"))


if __name__ == "__main__":
    unittest.main()
