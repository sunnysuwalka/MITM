"""
Ingestion backend for the on-device traffic inspector.

Run locally:
    pip install -r requirements.txt
    export MONGODB_URI="mongodb://localhost:27017"
    export DEVICE_TOKENS='{"my-phone": "dev-token-change-me"}'
    uvicorn app.main:app --reload

Deploy: see README.md (Render + Atlas).

Every endpoint here is written so a failure degrades gracefully instead
of throwing a raw 500: a Mongo outage returns 503 with a short body, a
malformed batch rejects only the bad items, never the whole request.
The Android client is built to treat 503/connection-errors as "try again
later" and never let that block the phone's network -- this backend's
job is to make that an easy, well-defined contract to rely on.
"""
from __future__ import annotations

import gzip
import json
import logging
import re
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

from . import config, db
from .auth import authenticate
from .ratelimit import RateLimiter
from .validation import RejectedEvent, validate_event

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("traffic-inspector")


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        db.ensure_indexes()
        log.info("indexes ensured")
    except PyMongoError:
        # Don't crash the whole process if Atlas is briefly unreachable at
        # boot -- Render will keep retrying health checks, and indexes
        # get (re)ensured on the next successful startup attempt too,
        # since this is a no-op when they already exist.
        log.exception("could not ensure indexes at startup; will not retry until next deploy/restart")
    yield


app = FastAPI(title="traffic-inspector-backend", version="1.0.0", lifespan=lifespan)
limiter = RateLimiter(config.RATE_LIMIT_PER_MINUTE)


@app.get("/v1/health")
def health() -> dict:
    return {"status": "ok", "time": time.time()}


@app.get("/v1/health/db")
def health_db() -> JSONResponse:
    ok = db.ping()
    return JSONResponse({"db_ok": ok}, status_code=200 if ok else 503)


def _read_json_body(raw_body: bytes, content_encoding: str) -> dict | None:
    """Returns the parsed JSON object, or None if it couldn't be parsed.
    Handles an optional gzip-compressed body (client batches are gzipped
    to save mobile data)."""
    try:
        if content_encoding == "gzip":
            raw_body = gzip.decompress(raw_body)
        return json.loads(raw_body)
    except (OSError, gzip.BadGzipFile, json.JSONDecodeError, UnicodeDecodeError):
        return None


@app.post("/v1/events/batch")
async def ingest_batch(request: Request) -> JSONResponse:
    device_id = authenticate(request)

    if not limiter.allow(device_id):
        return JSONResponse(
            {"error": "rate_limited"},
            status_code=429,
            headers={"Retry-After": "30"},
        )

    raw_body = await request.body()
    if len(raw_body) > config.MAX_BODY_BYTES:
        return JSONResponse({"error": "payload_too_large"}, status_code=413)

    payload = _read_json_body(raw_body, request.headers.get("content-encoding", ""))
    if not isinstance(payload, dict):
        return JSONResponse({"error": "invalid_json_body"}, status_code=400)

    client_device_id = payload.get("device_id")
    if not isinstance(client_device_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", client_device_id):
        return JSONResponse({"error": "invalid_device_id"}, status_code=400)

    events = payload.get("events")
    if not isinstance(events, list):
        return JSONResponse({"error": "missing_events_array"}, status_code=400)

    if len(events) > config.MAX_BATCH_SIZE:
        return JSONResponse(
            {"error": "batch_too_large", "max_batch_size": config.MAX_BATCH_SIZE},
            status_code=413,
        )

    now = time.time()
    accepted_docs: list[dict] = []
    rejected: list[dict] = []

    for raw_event in events:
        try:
            accepted_docs.append(validate_event(raw_event, client_device_id, now=now))
        except RejectedEvent as exc:
            event_id = raw_event.get("event_id") if isinstance(raw_event, dict) else None
            rejected.append({"event_id": event_id, "reason": exc.reason})

    written = 0
    db_error = False
    try:
        written = db.upsert_events(accepted_docs)
    except PyMongoError:
        log.exception("db write failed for batch from device=%s", device_id)
        db_error = True

    status_code = 200
    if db_error:
        # The events that validated are lost for THIS attempt, but the
        # client's local queue still has them (nothing is deleted
        # client-side until a batch is acknowledged with 200), so a
        # retry later recovers them. Report 503 so the client's
        # backoff/retry logic kicks in instead of treating this as
        # "delivered".
        status_code = 503

    return JSONResponse(
        {
            "accepted": 0 if db_error else written,
            "rejected": rejected,
            "db_error": db_error,
        },
        status_code=status_code,
    )


@app.get("/v1/events")
def list_events(
    request: Request,
    host: str | None = None,
    app_package: str | None = None,
    device_id: str | None = None,
    since_ms: float | None = None,
    limit: int = 100,
) -> JSONResponse:
    authenticate(request)  # Authentication is independent of the client-supplied log label.
    try:
        docs = db.query_events(
            device_id=device_id,
            host=host,
            app_package=app_package,
            since_ms=since_ms,
            limit=limit,
        )
    except PyMongoError:
        log.exception("db query failed for device=%s", device_id)
        return JSONResponse({"error": "db_unavailable"}, status_code=503)
    return JSONResponse({"events": docs, "count": len(docs)})


@app.get("/v1/stats")
def get_stats(request: Request) -> JSONResponse:
    authenticate(request)
    try:
        return JSONResponse(db.stats())
    except PyMongoError:
        log.exception("db stats query failed")
        return JSONResponse({"error": "db_unavailable"}, status_code=503)
