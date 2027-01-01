"""Minimal JWT (HS256) implementation : stdlib only.

Production deployments using RS256/ES256 with keys from KMS should plug 
a provider into ''AuthDeps''; the claim contract is identical.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from ..errors import AuthError
from ..timeutils import utcnow

__all__ = ["encode_jwt", "decode_jwt", "SUPPORTED_ALGS"]

SUPPORTED_ALGS = ("HS256",)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def encode_jwt(claims: dict, secret: str, alg: str = "HS256") -> str:
    if alg not in SUPPORTED_ALGS:
        raise AuthError(f"unsupported JWT algorithm: {alg}")
    header = {"alg": alg, "typ": "JWT"}
    segments = [
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode()),
        _b64url_encode(json.dumps(claims, separators=(",", ":")).encode()),]
    signing_input = ".".join(segments)
    signature = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(signature)}"


def decode_jwt(token: str, secret: str, issuer: str | None = None, leeway_s: int = 30) -> dict:
    """Verify signature and standard claims; returns the claim set."""
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthError("malformed token")
    header_b64, payload_b64, signature_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(signature_b64)
    except (ValueError, TypeError) as exc:
        raise AuthError("malformed token") from exc
    if header.get("alg") not in SUPPORTED_ALGS:
        raise AuthError("unsupported JWT algorithm")
    expected = hmac.new(secret.encode(), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, signature):
        raise AuthError("invalid token signature")
    now = int(time.time())
    if "exp" in payload and now > int(payload["exp"]) + leeway_s:
        raise AuthError("token expired")
    if "nbf" in payload and now + leeway_s < int(payload["nbf"]):
        raise AuthError("token not yet valid")
    if issuer and payload.get("iss") not in (None, issuer):
        raise AuthError("unexpected token issuer")
    return payload


def token_expiry(ttl_minutes: int) -> int:
    """Epoch seconds for a token issued now + ttl."""
    return int(utcnow().timestamp()) + ttl_minutes * 60