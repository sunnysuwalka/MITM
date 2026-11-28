import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.redaction import redact_mapping, redact_query, is_sensitive_name  # noqa: E402


class TestRedaction(unittest.TestCase):
    def test_redacts_authorization_header(self):
        out = redact_mapping({"Authorization": "Bearer abc123"})
        self.assertEqual(out["Authorization"], "[REDACTED]")

    def test_redacts_cookie(self):
        out = redact_mapping({"Cookie": "sessionid=xyz", "Set-Cookie": "a=b"})
        self.assertEqual(out["Cookie"], "[REDACTED]")
        self.assertEqual(out["Set-Cookie"], "[REDACTED]")

    def test_redacts_api_key_variants(self):
        for key in ["X-Api-Key", "api_key", "apikey", "client_secret", "access_token"]:
            out = redact_mapping({key: "sekrit"})
            self.assertEqual(out[key], "[REDACTED]", f"{key} should have been redacted")

    def test_keeps_ordinary_headers(self):
        out = redact_mapping({"User-Agent": "okhttp/4.9", "Accept": "application/json"})
        self.assertEqual(out["User-Agent"], "okhttp/4.9")
        self.assertEqual(out["Accept"], "application/json")

    def test_redacts_query_param_token(self):
        out = redact_query({"q": "weather today", "access_token": "deadbeef"})
        self.assertEqual(out["q"], "weather today")
        self.assertEqual(out["access_token"], "[REDACTED]")

    def test_non_dict_input_is_safe(self):
        self.assertEqual(redact_mapping(None), {})
        self.assertEqual(redact_mapping("not a dict"), {})
        self.assertEqual(redact_mapping(123), {})

    def test_truncates_long_values(self):
        long_value = "x" * 5000
        out = redact_mapping({"Referer": long_value})
        self.assertEqual(len(out["Referer"]), 2048)

    def test_is_sensitive_name_helper(self):
        self.assertTrue(is_sensitive_name("Authorization"))
        self.assertTrue(is_sensitive_name("x-csrf-token"))
        self.assertFalse(is_sensitive_name("User-Agent"))
        self.assertFalse(is_sensitive_name(""))


if __name__ == "__main__":
    unittest.main()
