"""
Deliberately simple bearer-token auth: a pre-shared, per-device token set
via the DEVICE_TOKENS env var. No signup flow, no user accounts -- this
is a personal single-owner backend, not a multi-tenant service.
"""
from __future__ import annotations

from fastapi import HTTPException, Request, status

from . import config


def authenticate(request: Request) -> str:
    """Returns the device_id for a valid bearer token, or raises 401.

    The device_id is derived FROM the token (not trusted from any
    client-supplied field) so a client can never claim to be a different
    device than the one its token was issued for.
    """
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing_bearer_token")
    token = header[7:].strip()
    device_id = config.TOKEN_TO_DEVICE.get(token)
    if not device_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token")
    return device_id
