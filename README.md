# traffic-inspector-backend

Ingestion API for the on-device traffic inspector. Receives batched,
redacted request/response records from the Android app and stores them
in MongoDB Atlas with automatic retention.

## Design points (why it's built this way)

- **Idempotent writes.** Each event carries a client-generated `event_id`
  used directly as Mongo's `_id`. Re-sending the same batch after a
  network blip just overwrites the same documents — no duplicates, no
  server-side dedup bookkeeping.
- **Partial-failure batches.** One malformed event never fails the whole
  batch; the response lists exactly which `event_id`s were rejected and
  why, so the client only needs to drop those and keep the rest queued.
- **Fail loud to the client, fail safe to Mongo.** A Mongo outage returns
  `503`, never a crash — the client's job (see the Android app, stage 2)
  is to treat `503`/network errors as "retry later with backoff," so a
  backend hiccup never blocks traffic on the phone.
- **Redaction happens twice.** The Android app redacts before it ever
  queues an event locally; this server redacts again by header/field
  *name* (not by guessing content) before writing to Atlas. Belt and
  braces — a bug in one layer doesn't leak secrets through the other.
- **Allow-list schema.** `validation.py` only copies fields it
  recognizes into the stored document. An unexpected field from a buggy
  client build is dropped, not stored verbatim.
- **Automatic retention.** A MongoDB TTL index purges events after
  `RETENTION_DAYS` (default 14) — nothing to run by hand.

## Project layout

```
backend/
  app/
    main.py        FastAPI app & routes
    auth.py         bearer-token auth
    config.py       env var loading
    db.py           pymongo access (idempotent upserts, indexes, queries)
    ratelimit.py    per-device in-memory rate limiter
    redaction.py     header/param redaction (pure, unit-tested)
    validation.py    event schema + normalization (pure, unit-tested)
  tests/
    test_redaction.py   runs anywhere, stdlib only
    test_validation.py  runs anywhere, stdlib only
    test_api.py          needs requirements.txt + a reachable MongoDB
  requirements.txt
  render.yaml
  .env.example
```

## Local setup

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# edit .env: set MONGODB_URI (local mongod, or an Atlas connection string)
# and DEVICE_TOKENS (generate a token below)

python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# paste the output into DEVICE_TOKENS in .env, e.g.
#   DEVICE_TOKENS={"my-phone": "<paste-token-here>"}

export $(grep -v '^#' .env | xargs)   # load .env into the shell
uvicorn app.main:app --reload
```

Visit `http://localhost:8000/v1/health` — should return `{"status":"ok",...}`.

### Running tests

```bash
# No dependencies needed for these two (also run them right now, offline):
python3 -m unittest discover -s tests -v

# Needs requirements.txt installed + MongoDB reachable:
pytest tests/test_api.py -v
```

### Manually testing the API with curl

```bash
TOKEN="<your DEVICE_TOKENS value>"

curl -s http://localhost:8000/v1/health

curl -s -X POST http://localhost:8000/v1/events/batch \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"events":[{
        "event_id":"11111111-1111-1111-1111-111111111111",
        "ts": 1732600000000,
        "protocol": "tls_mitm",
        "host": "example.com",
        "method": "GET",
        "path": "/search",
        "query": {"q": "cats"},
        "response_status": 200
      }]}'

curl -s "http://localhost:8000/v1/events?host=example.com" \
  -H "Authorization: Bearer $TOKEN"

curl -s http://localhost:8000/v1/stats -H "Authorization: Bearer $TOKEN"
```

## Deploying on Render + Atlas

1. **Atlas:** create a free M0 cluster at mongodb.com/atlas, add a
   database user, and add `0.0.0.0/0` to Network Access (or Render's
   specific egress IPs if you want it tighter). Copy the
   `mongodb+srv://...` connection string.
2. **Render:** push this `backend/` folder to a Git repo, create a new
   **Blueprint** from `render.yaml` (or a plain Web Service pointing at
   this folder). Render will prompt for the env vars marked
   `sync: false`:
   - `MONGODB_URI` — the Atlas connection string from step 1
   - `DEVICE_TOKENS` — e.g. `{"pixel-main": "<generated-token>"}`
3. Deploy. Render's health check hits `/v1/health`.
4. Confirm `/v1/health` and `/v1/health/db` both return 200 from the
   public Render URL, then use that URL + token in the Android app's
   config (stage 2).

## API summary

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /v1/health` | none | liveness check |
| `GET /v1/health/db` | none | Mongo reachability check |
| `POST /v1/events/batch` | bearer | ingest a batch of events (idempotent) |
| `GET /v1/events` | bearer | query recent events, filter by host/app/since |
| `GET /v1/stats` | bearer | event counts, total + by device |

`POST /v1/events/batch` request/response shapes, rate limits, and the
full event schema are documented in `app/validation.py`.
