"""Offline verification of Forvalte license tokens (Ed25519 JWS compact)."""
from __future__ import annotations

import base64
import binascii
import json
import re
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_B64U = re.compile(r"^[A-Za-z0-9_-]*$")


class LicenseError(Exception):
    """Raised when a license is not valid; ``reason`` is a stable code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _b64u(s: str) -> bytes:
    if not _B64U.match(s):
        raise LicenseError("malformed_token")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise LicenseError("malformed_token") from None


def _json(s: str) -> dict:
    try:
        v = json.loads(_b64u(s))
    except ValueError:
        raise LicenseError("malformed_token") from None
    if not isinstance(v, dict):
        raise LicenseError("malformed_token")
    return v


def verify_license(token: str, public_key: str, *, app: str | None = None, now: int | None = None) -> dict[str, Any]:
    """Verify ``token`` against a raw 32-byte base64url Ed25519 ``public_key``; return its claims.

    Pass ``app`` to also require the license's ``app`` claim. Raises LicenseError.
    """
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise LicenseError("malformed_token")
    h, p, s = parts
    hdr = _json(h)
    if hdr.get("alg") != "EdDSA":
        raise LicenseError("unsupported_algorithm")
    if hdr.get("typ") != "forvalte-license+jwt":
        raise LicenseError("invalid_type")
    raw = _b64u(public_key)
    if len(raw) != 32:
        raise LicenseError("invalid_public_key")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(_b64u(s), f"{h}.{p}".encode())
    except (InvalidSignature, ValueError):
        raise LicenseError("invalid_signature") from None
    claims = _json(p)
    if claims.get("iss") != "forvalte":
        raise LicenseError("invalid_issuer")
    if app is not None and claims.get("app") != app:
        raise LicenseError("app_mismatch")
    exp = claims.get("exp")
    if exp is not None:
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            raise LicenseError("malformed_token")
        if (int(time.time()) if now is None else now) >= exp:
            raise LicenseError("expired")
    return claims
