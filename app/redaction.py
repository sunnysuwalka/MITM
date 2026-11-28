"""
Pure data-shaping logic for the traffic-inspector backend.

Deliberately has NO dependency on fastapi/pymongo so it can be unit-tested
in any plain Python environment, and so the "what gets stored" decision is
auditable in one small file.

Design principle: when in doubt, redact. A field that *might* be sensitive
is treated as sensitive. This runs server-side (in addition to any
on-device redaction) so a bug in the phone app's redaction never results
in secrets sitting in Atlas.
"""
from __future__ import annotations

import re

MAX_HEADER_VALUE_CHARS = 2048
MAX_KEY_CHARS = 128

# Deliberately broad: header/param names that look even vaguely like they
# might carry a credential, session or secret get redacted wholesale,
# rather than trying to enumerate every possible auth scheme.
_SENSITIVE_NAME = re.compile(
    r"(^|[_-])("
    r"authorization|proxy-authorization|cookie|set-cookie|password|passwd|"
    r"pwd|token|access[_-]?token|refresh[_-]?token|id[_-]?token|secret|"
    r"api[_-]?key|apikey|client[_-]?secret|client[_-]?id|session|"
    r"sessionid|session[_-]?id|auth|credential|otp|pin|csrf|xsrf|bearer|"
    r"code|signature|sig"
    r")([_-]|$)",
    re.IGNORECASE,
)

REDACTED = "[REDACTED]"


def _truncate(value: object, limit: int) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit]


def redact_mapping(values: dict | None) -> dict:
    """Redact a header or form-field mapping by key name.

    Unknown/odd input (None, non-dict) yields an empty mapping rather than
    raising -- this function sits on a path where a malformed client batch
    should never crash the server.
    """
    if not isinstance(values, dict):
        return {}
    cleaned: dict[str, str] = {}
    for key, value in values.items():
        safe_key = _truncate(key, MAX_KEY_CHARS)
        if _SENSITIVE_NAME.search(safe_key):
            cleaned[safe_key] = REDACTED
        else:
            cleaned[safe_key] = _truncate(value, MAX_HEADER_VALUE_CHARS)
    return cleaned


def redact_query(query: dict | None) -> dict:
    """Query-string parameters use the same name-based redaction as headers."""
    return redact_mapping(query)


def is_sensitive_name(name: str) -> bool:
    """Exposed separately so the Android client and the backend can share
    the exact same definition of "looks sensitive" if desired (the regex
    source can be mirrored into Kotlin; see docs/redaction-spec.md)."""
    return bool(_SENSITIVE_NAME.search(name or ""))
