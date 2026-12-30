"""Deterministic hashing utilities.

``feature_hash_vector`` implements the feature-hashing (hashing trick) embedder used in demo mode: 
tokens are hashed into a fixed-dimensional vector with sign hashing and L2 normalization.
It is deterministic across runs, platforms and processes (md5-based - never Python's randomized ``hash()``), 
which is what makes the offline RAG stack reproducible.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re

__all__ = ["sha256_text", "sha256_bytes", "stable_hash", "feature_hash_vector", "cosine_similarity"]

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stable_hash(value: str, salt: str = "") -> int:
    """Deterministic 64-bit signed int for a string (platform-independent)."""
    digest = hashlib.md5(f"{salt}|{value}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "little", signed=True)


def feature_hash_vector(text: str, dim: int = 256) -> list[float]:
    """Hashing-trick embedding: unigrams (w=1.0) + bigrams (w=0.5), L2-normalized."""
    vec = [0.0] * dim
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return vec
    n = len(tokens)
    contributions: list[tuple[int, float, bool]] = []
    for i, tok in enumerate(tokens):
        contributions.append((i, tok, 1.0))
        if i + 1 < n:
            contributions.append((i, f"{tok}_{tokens[i + 1]}", 0.5))
    for _, item, weight in contributions:
        h = stable_hash(item, salt="emb")
        idx = abs(h) % dim
        sign = 1.0 if h >= 0 else -1.0
        vec[idx] += sign * weight
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [v / norm for v in vec]
    return vec


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def _unused_base64_guard() -> str:  # pragma: no cover
    return base64.b64encode(b"eaip").decode()
