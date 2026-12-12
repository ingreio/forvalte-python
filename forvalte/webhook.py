"""Verification of Forvalte-Signature headers on entitlement event deliveries."""
from __future__ import annotations

import hashlib
import hmac
import time


class WebhookError(Exception):
    """Raised when a delivery's signature header is malformed, stale or does not match."""


def verify_webhook(header: str, body: bytes | str, secret: str, *, now: int | None = None, tolerance_seconds: int = 300) -> None:
    """Check ``t=<unix>,v1=<hex>[,v1=<hex>...]`` against HMAC-SHA256(secret, t + "." + body)."""
    stamp, sigs = None, []
    for part in (header or "").split(","):
        key, sep, value = part.strip().partition("=")
        if not sep or not value:
            raise WebhookError("malformed signature header")
        if key == "t":
            if stamp is not None or not value.isascii() or not value.isdigit():
                raise WebhookError("malformed signature header")
            stamp = value
        elif key == "v1":
            sigs.append(value)
    if stamp is None or not sigs:
        raise WebhookError("malformed signature header")
    current = int(time.time()) if now is None else now
    if abs(current - int(stamp)) > tolerance_seconds:
        raise WebhookError("signature timestamp outside tolerance")
    payload = body.encode() if isinstance(body, str) else body
    expected = hmac.new(secret.encode(), stamp.encode() + b"." + payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, s.lower()) for s in sigs if s.isascii()):
        raise WebhookError("signature mismatch")
