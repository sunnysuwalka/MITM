"""
Thin wrapper around pymongo. Kept separate from main.py so the HTTP layer
never has to know about Mongo specifics.

Key design point: writes are idempotent. Each event's client-generated
event_id is used directly as Mongo's _id, and we upsert with
ReplaceOne(..., upsert=True). If the phone retries a batch after a
network blip (it will, by design -- see UploadWorker on the Android
side), re-sending the same event_id just overwrites the same document
with identical data. No duplicates, no special retry bookkeeping needed
on either side.
"""
from __future__ import annotations

import datetime as dt

from pymongo import MongoClient, ReplaceOne
from pymongo.errors import PyMongoError

from . import config

_client: MongoClient | None = None


def get_client() -> MongoClient:
    global _client
    if _client is None:
        _client = MongoClient(config.MONGODB_URI, serverSelectionTimeoutMS=5000)
    return _client


def get_db():
    return get_client()[config.DB_NAME]


def ensure_indexes() -> None:
    """Safe to call on every startup -- creating an index that already
    exists with the same spec is a no-op in MongoDB."""
    coll = get_db()[config.EVENTS_COLLECTION]
    # TTL index: Mongo needs a real BSON date field to expire documents.
    coll.create_index(
        "received_at_dt",
        expireAfterSeconds=config.RETENTION_DAYS * 86400,
        name="ttl_received_at",
    )
    coll.create_index([("device_id", 1), ("received_at_dt", -1)], name="device_recent")
    coll.create_index([("host", 1), ("received_at_dt", -1)], name="host_recent")
    coll.create_index([("app_package", 1), ("received_at_dt", -1)], name="app_recent")


def upsert_events(docs: list[dict]) -> int:
    """Bulk upsert; returns the number of documents written.

    Adds the TTL datetime field server-side so the client never has to
    worry about clock skew affecting retention.
    """
    if not docs:
        return 0
    now_dt = dt.datetime.now(dt.timezone.utc)
    ops = []
    for doc in docs:
        doc = dict(doc)
        doc["received_at_dt"] = now_dt
        ops.append(ReplaceOne({"_id": doc["_id"]}, doc, upsert=True))
    coll = get_db()[config.EVENTS_COLLECTION]
    try:
        result = coll.bulk_write(ops, ordered=False)
    except PyMongoError:
        # Surface as a clean exception type the API layer already knows
        # how to turn into a 503 -- callers never see raw pymongo errors.
        raise
    return result.upserted_count + result.modified_count


def query_events(
    device_id: str | None = None,
    host: str | None = None,
    app_package: str | None = None,
    since_ms: float | None = None,
    limit: int = 100,
) -> list[dict]:
    limit = max(1, min(limit, 500))
    filt: dict = {}
    if device_id:
        filt["device_id"] = device_id
    if host:
        filt["host"] = host
    if app_package:
        filt["app_package"] = app_package
    if since_ms:
        filt["client_ts"] = {"$gte": since_ms}
    coll = get_db()[config.EVENTS_COLLECTION]
    cursor = coll.find(filt).sort("received_at_dt", -1).limit(limit)
    docs = list(cursor)
    for doc in docs:
        doc["_id"] = str(doc["_id"])
        if "received_at_dt" in doc:
            doc["received_at_dt"] = doc["received_at_dt"].isoformat()
    return docs


def stats() -> dict:
    coll = get_db()[config.EVENTS_COLLECTION]
    total = coll.estimated_document_count()
    pipeline = [
        {"$group": {"_id": "$device_id", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 20},
    ]
    by_device = list(coll.aggregate(pipeline))
    return {
        "total_events": total,
        "by_device": [{"device_id": d["_id"], "count": d["count"]} for d in by_device],
    }


def ping() -> bool:
    try:
        get_client().admin.command("ping")
        return True
    except PyMongoError:
        return False
