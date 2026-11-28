import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.validation import RejectedEvent, validate_event  # noqa: E402


def make_event(**overrides):
    base = {
        "event_id": "11111111-1111-1111-1111-111111111111",
        "ts": 1732600000000,
        "protocol": "tls_mitm",
        "host": "example.com",
    }
    base.update(overrides)
    return base


class TestValidateEvent(unittest.TestCase):
    def test_minimal_valid_event(self):
        doc = validate_event(make_event(), "dev1", now=100.0)
        self.assertEqual(doc["_id"], "11111111-1111-1111-1111-111111111111")
        self.assertEqual(doc["device_id"], "dev1")
        self.assertEqual(doc["host"], "example.com")
        self.assertEqual(doc["protocol"], "tls_mitm")
        self.assertEqual(doc["decrypted"], False)
        self.assertEqual(doc["received_at"], 100.0)

    def test_rejects_missing_event_id(self):
        event = make_event()
        del event["event_id"]
        with self.assertRaises(RejectedEvent) as ctx:
            validate_event(event, "dev1")
        self.assertIn("event_id", ctx.exception.reason)

    def test_rejects_bad_protocol(self):
        with self.assertRaises(RejectedEvent):
            validate_event(make_event(protocol="carrier_pigeon"), "dev1")

    def test_rejects_non_dict(self):
        with self.assertRaises(RejectedEvent):
            validate_event(["not", "a", "dict"], "dev1")

    def test_rejects_missing_host(self):
        event = make_event()
        del event["host"]
        with self.assertRaises(RejectedEvent):
            validate_event(event, "dev1")

    def test_redacts_headers_and_query(self):
        doc = validate_event(
            make_event(
                method="get",
                path="/search",
                query={"q": "cats", "token": "secret123"},
                request_headers={"Authorization": "Bearer xyz", "Accept": "*/*"},
            ),
            "dev1",
        )
        self.assertEqual(doc["method"], "GET")
        self.assertEqual(doc["query"]["q"], "cats")
        self.assertEqual(doc["query"]["token"], "[REDACTED]")
        self.assertEqual(doc["request_headers"]["Authorization"], "[REDACTED]")
        self.assertEqual(doc["request_headers"]["Accept"], "*/*")

    def test_optional_fields_absent_when_not_sensible(self):
        doc = validate_event(make_event(dst_port=999999), "dev1")
        self.assertNotIn("dst_port", doc)  # out of range, dropped not stored

    def test_bytes_and_duration_pass_through(self):
        doc = validate_event(
            make_event(bytes_sent=120, bytes_received=4096, duration_ms=250),
            "dev1",
        )
        self.assertEqual(doc["bytes_sent"], 120)
        self.assertEqual(doc["bytes_received"], 4096)
        self.assertEqual(doc["duration_ms"], 250)

    def test_response_status_out_of_range_dropped(self):
        doc = validate_event(make_event(response_status=9999), "dev1")
        self.assertNotIn("response_status", doc)

    def test_malformed_but_not_crashing(self):
        # None/odd types for optional fields should just be ignored, never
        # raise anything other than RejectedEvent for truly required ones.
        doc = validate_event(
            make_event(query="not-a-dict", request_headers=123, bytes_sent="lots"),
            "dev1",
        )
        self.assertNotIn("query", doc)
        self.assertNotIn("request_headers", doc)
        self.assertNotIn("bytes_sent", doc)


if __name__ == "__main__":
    unittest.main()
