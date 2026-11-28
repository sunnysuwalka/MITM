"""
Turns one raw event dict (as sent by the phone) into either a clean,
storable document, or a rejection reason.

No fastapi/pymongo import here on purpose: this is the part of the
server most worth unit-testing in isolation, since it's the boundary
between "whatever the client sent" and "what goes into the database".

Contract with the Android client (kept in sync with
EventEnvelope.kt / UploadWorker.kt on the app side):

    {
      "event_id":        str, required, client-generated unique id (UUID4)
      "ts":               int,  required, client capture time, unix ms
      "protocol":         str,  required, one of PROTOCOLS below
      "host":             str,  required, SNI or Host header, <= 255 chars
      "dst_ip":           str,  optional
      "dst_port":         int,  optional, 1-65535
      "app_package":      str,  optional, <= 255 chars
      "method":           str,  optional, e.g. "GET"
      "path":             str,  optional, <= 2048 chars
      "query":            dict, optional, string -> string
      "request_headers":  dict, optional, string -> string
      "response_status":  int,  optional, 100-599
      "response_headers": dict, optional, string -> string
      "bytes_sent":       int,  optional, >= 0
      "bytes_received":   int,  optional, >= 0
      "duration_ms":      int,  optional, >= 0
      "decrypted":        bool, optional, default False
      "fallback_reason":  str,  optional, e.g. "pinning_detected", "timeout"
    }

Anything not listed above is dropped rather than stored verbatim -- an
allow-list, not a block-list, so a new unexpected field from a buggy
client build can never sneak sensitive data past redaction.
"""
from __future__ import annotations

import time
from typing import Any

from .redaction import redact_mapping, redact_query

PROTOCOLS = {
    "dns",
    "tcp_passthrough",
    "tls_mitm",
    "http_plain",
    "quic_passthrough",
    "udp_passthrough",
}

MAX_HOST_CHARS = 255
MAX_PATH_CHARS = 2048
MAX_PACKAGE_CHARS = 255
MAX_REASON_CHARS = 128


class RejectedEvent(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _require_str(raw: dict, key: str, max_len: int) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value:
        raise RejectedEvent(f"missing_or_invalid:{key}")
    return value[:max_len]


def _optional_str(raw: dict, key: str, max_len: int) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    return value[:max_len]


def _optional_int(raw: dict, key: str, min_v: int | None = None, max_v: int | None = None) -> int | None:
    value = raw.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = int(value)
    if min_v is not None and value < min_v:
        return None
    if max_v is not None and value > max_v:
        return None
    return value


def validate_event(raw: Any, device_id: str, now: float | None = None) -> dict:
    """Validate and normalize one raw event.

    Raises RejectedEvent with a short machine-readable reason on any
    problem. Never raises any other exception type for malformed input --
    callers can assume RejectedEvent is the only failure mode.
    """
    if not isinstance(raw, dict):
        raise RejectedEvent("not_an_object")

    event_id = raw.get("event_id")
    if not isinstance(event_id, str) or not (8 <= len(event_id) <= 128):
        raise RejectedEvent("missing_or_invalid:event_id")

    ts = raw.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        raise RejectedEvent("missing_or_invalid:ts")

    protocol = raw.get("protocol")
    if protocol not in PROTOCOLS:
        raise RejectedEvent("missing_or_invalid:protocol")

    host = _require_str(raw, "host", MAX_HOST_CHARS)

    doc: dict[str, Any] = {
        "_id": event_id,
        "event_id": event_id,
        "device_id": device_id,
        "client_ts": float(ts),
        "received_at": now if now is not None else time.time(),
        "protocol": protocol,
        "host": host,
        "decrypted": bool(raw.get("decrypted", False)),
    }

    dst_ip = _optional_str(raw, "dst_ip", 64)
    if dst_ip:
        doc["dst_ip"] = dst_ip

    dst_port = _optional_int(raw, "dst_port", 1, 65535)
    if dst_port is not None:
        doc["dst_port"] = dst_port

    app_package = _optional_str(raw, "app_package", MAX_PACKAGE_CHARS)
    if app_package:
        doc["app_package"] = app_package

    method = _optional_str(raw, "method", 16)
    if method:
        doc["method"] = method.upper()

    path = _optional_str(raw, "path", MAX_PATH_CHARS)
    if path:
        doc["path"] = path

    query = raw.get("query")
    if isinstance(query, dict) and query:
        doc["query"] = redact_query(query)

    request_headers = raw.get("request_headers")
    if isinstance(request_headers, dict) and request_headers:
        doc["request_headers"] = redact_mapping(request_headers)

    response_status = _optional_int(raw, "response_status", 100, 599)
    if response_status is not None:
        doc["response_status"] = response_status

    response_headers = raw.get("response_headers")
    if isinstance(response_headers, dict) and response_headers:
        doc["response_headers"] = redact_mapping(response_headers)

    bytes_sent = _optional_int(raw, "bytes_sent", 0)
    if bytes_sent is not None:
        doc["bytes_sent"] = bytes_sent

    bytes_received = _optional_int(raw, "bytes_received", 0)
    if bytes_received is not None:
        doc["bytes_received"] = bytes_received

    duration_ms = _optional_int(raw, "duration_ms", 0)
    if duration_ms is not None:
        doc["duration_ms"] = duration_ms

    fallback_reason = _optional_str(raw, "fallback_reason", MAX_REASON_CHARS)
    if fallback_reason:
        doc["fallback_reason"] = fallback_reason

    return doc
