"""Unit tests for SSRF-safe URL validation and header redaction."""

import unittest

from contractwatch.security import SSRFError, redact_headers, validate_url


class TestSecurity(unittest.TestCase):
    def test_blocks_private_loopback_metadata_and_bad_schemes(self) -> None:
        blocked = [
            "http://localhost:8080/api",
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "http://192.168.1.10/status",
            "http://172.16.0.1/metrics",
            "http://[::1]:8080/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://service.local/api",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "https://user:secret@api.example.com/v1",
            "",
        ]
        for bad_url in blocked:
            with self.subTest(url=bad_url):
                with self.assertRaises(SSRFError):
                    validate_url(bad_url, allow_private=False, resolve_dns=False)

    def test_allows_public_ip_and_https_url(self) -> None:
        parsed, ips = validate_url(
            "https://93.184.216.34/v1/health", allow_private=False, resolve_dns=False
        )
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(ips, ["93.184.216.34"])

        parsed2, _ = validate_url(
            "https://api.example.com/v1/prices", allow_private=False, resolve_dns=False
        )
        self.assertEqual(parsed2.hostname, "api.example.com")

    def test_redact_sensitive_headers(self) -> None:
        raw = {
            "Authorization": "Bearer super-secret-token",
            "X-API-Key": "sk_live_123",
            "Accept": "application/json",
        }
        redacted = redact_headers(raw)
        self.assertEqual(redacted["Authorization"], "••••••••")
        self.assertEqual(redacted["X-API-Key"], "••••••••")
        self.assertEqual(redacted["Accept"], "application/json")


if __name__ == "__main__":
    unittest.main()
