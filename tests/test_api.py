"""
End-to-end tests against the actual FastAPI app.

These need `pip install -r requirements.txt` plus a MongoDB to talk to
(local `mongod`, or a free Atlas cluster) -- unlike test_redaction.py and
test_validation.py, which run anywhere with just the stdlib.

Run:
    export MONGODB_URI="mongodb://localhost:27017"
    export DEVICE_TOKENS='{"test-device": "test-token"}'
    pytest tests/test_api.py -v
"""
import os

os.environ.setdefault("MONGODB_URI", "mongodb://localhost:27017")
os.environ.setdefault("DEVICE_TOKENS", '{"test-device": "test-token"}')

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
AUTH = {"Authorization": "Bearer test-token"}


def test_health():
    resp = client.get("/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_batch_requires_auth():
    resp = client.post("/v1/events/batch", json={"device_id": "phone-lab", "events": []})
    assert resp.status_code == 401


def test_batch_rejects_bad_token():
    resp = client.post(
        "/v1/events/batch",
        json={"device_id": "phone-lab", "events": []},
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert resp.status_code == 401


def test_batch_accepts_valid_event():
    body = {
        "device_id": "phone-lab",
        "events": [
            {
                "event_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "ts": 1732600000000,
                "protocol": "tls_mitm",
                "host": "example.com",
                "method": "GET",
                "path": "/",
                "response_status": 200,
            }
        ]
    }
    resp = client.post("/v1/events/batch", json=body, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert data["accepted"] == 1
    assert data["rejected"] == []


def test_batch_is_idempotent():
    event = {
        "event_id": "idempotent-test-0001",
        "ts": 1732600000000,
        "protocol": "dns",
        "host": "example.org",
    }
    r1 = client.post("/v1/events/batch", json={"device_id": "phone-lab", "events": [event]}, headers=AUTH)
    r2 = client.post("/v1/events/batch", json={"device_id": "phone-lab", "events": [event]}, headers=AUTH)
    assert r1.status_code == 200 and r2.status_code == 200
    # Querying should show exactly one document for this event_id, not two.
    results = client.get("/v1/events", params={"host": "example.org"}, headers=AUTH)
    ids = [e["_id"] for e in results.json()["events"]]
    assert ids.count("idempotent-test-0001") == 1


def test_batch_partial_rejection():
    body = {
        "device_id": "phone-lab",
        "events": [
            {
                "event_id": "valid-0001",
                "ts": 1732600000000,
                "protocol": "dns",
                "host": "good.example.com",
            },
            {
                "event_id": "invalid-0001",
                "ts": 1732600000000,
                "protocol": "not_a_real_protocol",
                "host": "bad.example.com",
            },
        ]
    }
    resp = client.post("/v1/events/batch", json=body, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert data["accepted"] == 1
    assert len(data["rejected"]) == 1
    assert data["rejected"][0]["event_id"] == "invalid-0001"


def test_batch_too_large_rejected():
    events = [
        {
            "event_id": f"bulk-{i:06d}",
            "ts": 1732600000000,
            "protocol": "dns",
            "host": "example.com",
        }
        for i in range(600)
    ]
    resp = client.post("/v1/events/batch", json={"device_id": "phone-lab", "events": events}, headers=AUTH)
    assert resp.status_code == 413


def test_gzip_body_accepted():
    import gzip
    import json

    body = json.dumps(
        {
            "device_id": "phone-lab",
            "events": [
                {
                    "event_id": "gzip-test-0001",
                    "ts": 1732600000000,
                    "protocol": "dns",
                    "host": "gzip.example.com",
                }
            ]
        }
    ).encode("utf-8")
    compressed = gzip.compress(body)
    resp = client.post(
        "/v1/events/batch",
        content=compressed,
        headers={**AUTH, "Content-Encoding": "gzip", "Content-Type": "application/json"},
    )
    assert resp.status_code == 200
    assert resp.json()["accepted"] == 1
