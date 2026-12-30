"""PII detection and redaction.

Detectors are conservative: PAN and IBAN matches are validated with their real checksum algorithms (Luhn, ISO 7064 MOD 97-10), 
so random digit runs are not flagged. ``redact`` supports masking, tokenization 
(reversible through an authorized :class:`PiiVault`) and removal.
"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass, field

__all__ = [
    "PIIMatch",
    "PiiVault",
    "detect_pii",
    "luhn_ok",
    "iban_mod97_ok",
    "redact",
    "mask_value",
    "PII_KINDS",]

PII_KINDS = ("pan", "iban", "ssn", "email", "phone", "ip")


@dataclass(frozen=True)
class PIIMatch:
    kind: str
    start: int
    end: int
    value: str
    confidence: float


@dataclass
class PiiVault:
    """Short-lived, in-memory store mapping tokenization placeholders to values."""

    ttl_seconds: int = 900
    _store: dict[str, tuple[str, float]] = field(default_factory=dict, repr=False)

    def put(self, value: str, kind: str) -> str:
        token = f"[TOK_{kind}_{secrets.token_hex(4)}]"
        self._store[token] = (value, time.monotonic() + self.ttl_seconds)
        return token
    
    def get(self, token: str) -> str | None:
        entry = self._store.get(token)
        if entry is None:
            return None
        value, expires_at = entry
        if time.monotonic() > expires_at:
            del self._store[token]
            return None
        return value
    
    def clear(self) -> None:
        self._store.clear()


# checksums
def luhn_ok(number: str) -> bool:
    """Luhn checksum for card numbers (digits only, 13-19 length)."""
    digits = re.sub(r"\D", "", number)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_mod97_ok(iban: str) -> bool:
    """ISO 7064 MOD 97-10 validation for IBANs (15-34 chars)."""
    cleaned = re.sub(r"\s+", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


# detectors
_PAN_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?){2,4}\d{2,4}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _digits_only(value: str) -> str:
    return re.sub(r"\D", "", value)


def detect_pii(text: str) -> list[PIIMatch]:
    """Detect PII spans; overlapping matches keep the higher-confidence one."""
    matches: list[PIIMatch] = []
    for m in _EMAIL_RE.finditer(text):
        matches.append(PIIMatch("email", m.start(), m.end(), m.group(0), 0.95))
    for m in _SSN_RE.finditer(text):
        matches.append(PIIMatch("ssn", m.start(), m.end(), m.group(0), 0.9))
    for m in _IP_RE.finditer(text):
        parts = m.group(0).split(".")
        if all(int(p) <= 255 for p in parts):
            matches.append(PIIMatch("ip", m.start(), m.end(), m.group(0), 0.8))
    for m in _IBAN_RE.finditer(text):
        if iban_mod97_ok(m.group(0)):
            matches.append(PIIMatch("iban", m.start(), m.end(), m.group(0), 0.95))
    for m in _PAN_RE.finditer(text):
        digits = _digits_only(m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            matches.append(PIIMatch("pan", m.start(), m.end(), m.group(0), 0.95))
    for m in _PHONE_RE.finditer(text):
        digits = _digits_only(m.group(0))
        if 9 <= len(digits) <= 15 and not digits.startswith(("19", "20")):
            matches.append(PIIMatch("phone", m.start(), m.end(), m.group(0), 0.7))
    return _resolve_overlaps(matches)


def _resolve_overlaps(matches: list[PIIMatch]) -> list[PIIMatch]:
    ranked = sorted(matches, key=lambda m: (-m.confidence, m.start))
    chosen: list[PIIMatch] = []
    for m in ranked:
        if any(m.start < c.end and c.start < m.end for c in chosen):
            continue
        chosen.append(m)
    return sorted(chosen, key=lambda m: m.start)


# redaction
def mask_value(kind: str, value: str) -> str:
    if kind == "pan":
        digits = _digits_only(value)
        return f"****-****-****-{digits[-4:]}"
    if kind == "iban":
        return f"{value[:4]}****{value[-4:]}"
    if kind == "ssn":
        return f"***-**-{value[-4:]}"
    if kind == "email":
        local, _, domain = value.partition("@")
        return f"{local[:1]}***@{domain}"
    if kind == "phone":
        digits = _digits_only(value)
        return f"***{digits[-4:]}" if len(digits) >= 4 else "***"
    if kind == "ip":
        parts = value.split(".")
        return ".".join(parts[:2] + ["***", "***"])
    return "***"


def redact(
    text: str,
    mode: str = "mask",
    vault: PiiVault | None = None,
    kinds: tuple[str, ...] = PII_KINDS,) -> tuple[str, list[PIIMatch]]:
    """Redact PII from text.
 
    Modes: ``mask`` (stable masked form), ``tokenize`` (vault placeholder, requires a vault), 
    ``remove`` (drop entirely). Returns the new text and the matches that were applied.
    """
    matches = [m for m in detect_pii(text) if m.kind in kinds]
    if not matches:
        return text, []
    out: list[str] = []
    cursor = 0
    for m in matches:
        out.append(text[cursor : m.start])
        if mode == "mask":
            out.append(f"[{m.kind.upper()}:{mask_value(m.kind, m.value)}]")
        elif mode == "tokenize":
            if vault is None:
                raise ValueError("tokenize mode requires a PiiVault")
            out.append(vault.put(m.value, m.kind))
        else:  # remove
            out.append("")
        cursor = m.end
    out.append(text[cursor:])
    return "".join(out), matches