"""
All runtime configuration comes from environment variables so the same
code deploys on Render (or anywhere) without edits. Every value has a
safe default for local testing except the two secrets, which fail loudly
if missing rather than silently running insecure.
"""
from __future__ import annotations

import json
import os


class ConfigError(RuntimeError):
    pass


def _env(name: str, default: str | None = None, required: bool = False) -> str:
    value = os.environ.get(name, default)
    if required and not value:
        raise ConfigError(f"Required environment variable {name} is not set")
    return value or ""


# --- Secrets -----------------------------------------------------------
# MONGODB_URI: the full Atlas connection string, e.g.
#   mongodb+srv://user:pass@cluster0.xxxxx.mongodb.net/?retryWrites=true&w=majority
MONGODB_URI = _env("MONGODB_URI", required=True)

# DEVICE_TOKENS: JSON object mapping a human-readable device_id to its
# bearer token, e.g.  {"pixel-main": "a-long-random-string"}
# Generate a token with: python3 -c "import secrets; print(secrets.token_urlsafe(32))"
_raw_tokens = _env("DEVICE_TOKENS", required=True)
try:
    DEVICE_TOKENS: dict[str, str] = json.loads(_raw_tokens)
    if not isinstance(DEVICE_TOKENS, dict) or not DEVICE_TOKENS:
        raise ValueError
except ValueError as exc:
    raise ConfigError(
        "DEVICE_TOKENS must be a non-empty JSON object, "
        'e.g. {"pixel-main": "<random-token>"}'
    ) from exc

# Reverse map for O(1) auth lookup: token -> device_id
TOKEN_TO_DEVICE: dict[str, str] = {v: k for k, v in DEVICE_TOKENS.items()}

# --- Tunables ------------------------------------------------------------
DB_NAME = _env("DB_NAME", "traffic_inspector")
EVENTS_COLLECTION = _env("EVENTS_COLLECTION", "events")

# How long a captured record is kept before Mongo's TTL index purges it.
RETENTION_DAYS = int(_env("RETENTION_DAYS", "14"))

# Hard caps that protect the server (and Atlas's free-tier storage) from
# a misbehaving or compromised client -- independent of anything the
# phone app enforces on its own side.
MAX_BATCH_SIZE = int(_env("MAX_BATCH_SIZE", "500"))
MAX_BODY_BYTES = int(_env("MAX_BODY_BYTES", str(8 * 1024 * 1024)))  # 8 MiB

# Simple per-device rate limit (requests per minute). Generous by default
# since a single phone batches locally; this mainly guards against a bug
# that causes a tight retry loop.
RATE_LIMIT_PER_MINUTE = int(_env("RATE_LIMIT_PER_MINUTE", "30"))
