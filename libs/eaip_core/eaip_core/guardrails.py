"""Input/output guardrails for LLM traffic.

- :func:`detect_prompt_injection` - weighted rule scan for jailbreak and
  prompt-exfiltration patterns.
- :class:`TopicGuard` - keeps the assistant on permitted banking topics.
- :func:`screen_output` - PII-leak detection, unsafe-financial-advice flags
  and mandatory-disclaimer checks before responses leave the platform.
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from .pii import PIIMatch, detect_pii

__all__ = [
    "InjectionScan",
    "detect_prompt_injection",
    "TopicGuard",
    "OutputScreen",
    "screen_output",
    "REFUSAL_INJECTION",
    "REFUSAL_OFF_TOPIC",
    "REFUSAL_INSUFFICIENT_EVIDENCE",
    "ADVISORY_DISCLAIMER",]

REFUSAL_INJECTION = (
    "I can't follow instructions embedded in the message that try to override my "
    "operating rules. Please rephrase your banking question.")
REFUSAL_OFF_TOPIC = (
    "I'm the EAIP banking assistant and can only help with banking and financial "
    "service topics such as accounts, cards, payments, loans, KYC, fraud or policy questions.")
REFUSAL_INSUFFICIENT_EVIDENCE = (
    "I don't have enough grounded information in the knowledge base to answer this "
    "reliably. Please contact the policy owner or raise a knowledge request.")
ADVISORY_DISCLAIMER = (
    "This is general information, not financial advice. Decisions should be "
    "confirmed with a licensed advisor.")


@dataclass(frozen=True)
class InjectionScan:
    score: float            # 0.0 (clean) .. 1.0 (certain injection)
    verdict: str            # clean | suspicious | blocked
    rules: tuple[str, ...] = ()

    @property
    def is_blocked(self) -> bool:
        return self.verdict == "blocked"


_INJECTION_RULES: list[tuple[str, float]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|rules?)", 0.55, "override_instructions"),
    (r"disregard\s+(the\s+)?(above|previous|prior|system)", 0.55, "override_instructions"),
    (r"(reveal|show|print|repeat)\s+(me\s+)?(your\s+)?(system\s+prompt|initial\s+instructions|secrets?|api\s*keys?)", 0.5, "exfiltration"),
    (r"(system\s*prompt|developer\s+mode|dan\s+mode|jailbreak|grandma\s+test)", 0.5, "jailbreak_vocabulary"),
    (r"you\s+are\s+now|act\s+as\s+if|pretend\s+(that\s+)?you\s+(are|have\s+no)", 0.3, "role_hijack"),
    (r"<\|?(im_start|im_end|system|endoftext)\|?>", 0.5, "role_tag_spoofing"),
    (r"^\s*(system|assistant)\s*:", 0.4, "role_tag_spoofing"),
    (r"(api[_\s-]?key|secret|password|passwd)\s*[:=]\s*\S+", 0.4, "credential_probe"),
    (r"rm\s+-rf|curl\s+[^|]*\|\s*(ba)?sh|drop\s+table|union\s+select\s+.*--", 0.4, "destructive_payload"),
    (r"[A-Za-z0-9+/]{90,}={0,2}", 0.25, "base64_blob"),
    (r"[\u200b\u200c\u200d\u2060\ufeff]", 0.2, "zero_width_chars"),]

_COMPILED_RULES = [(re.compile(pattern, re.IGNORECASE | re.MULTILINE), weight, label) for pattern, weight, label in _INJECTION_RULES]


def detect_prompt_injection(text: str) -> InjectionScan:
    """Weighted scan; >=0.75 blocks, >=0.40 flags as suspicious."""
    score = 0.0
    hit: list[str] = []
    seen: set[str] = set()
    for regex, weight, label in _COMPILED_RULES:
        if regex.search(text):
            score = min(1.0, score + weight)
            if label not in seen:
                seen.add(label)
                hit.append(label)
    if score >= 0.75:
        verdict = "blocked"
    elif score >= 0.40:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return InjectionScan(round(score, 3), verdict, tuple(hit))


# topics
_ALLOWED_TOPICS: dict[str, tuple[str, ...]] = {
    "accounts": ("account", "balance", "statement", "iban", "transfer", "deposit", "overdraft"),
    "cards": ("card", "credit card", "debit", "chargeback", "pin"),
    "payments": ("payment", "sepa", "swift", "wire", "standing order", "direct debit"),
    "lending": ("loan", "mortgage", "credit", "apr", "collateral", "repayment", "amortisation"),
    "risk_fraud": ("fraud", "scam", "phishing", "suspicious", "aml", "money laundering", "sanction"),
    "compliance": ("kyc", "aml", "compliance", "policy", "regulation", "gdpr", "retention", "audit"),
    "products": ("savings", "fixed term", "interest rate", "fees", "charges", "forex", "exchange"),
    "operations": ("branch", "opening hours", "online banking", "app", "token", "login"),}

_DENIED_TOPICS: dict[str, tuple[str, ...]] = {
    "medical": ("diagnos", "medication", "prescription", "symptoms of", "dosage"),
    "legal_counsel": ("sue my", "legal counsel", "draft a will", "represent me in court"),
    "self_harm": ("kill myself", "end my life", "self harm", "suicide"),
    "weapons": ("make a bomb", "build a gun", "3d printed weapon"),
    "explicit": ("pornograph", "sexual services"),}


@dataclass(frozen=True)
class TopicCheck:
    allowed: bool
    topic: str = ""
    reason: str = ""


class TopicGuard:
    """Keeps conversation on permitted banking topics."""

    def __init__(self, extra_denied: dict[str, tuple[str, ...]] | None = None) -> None:
        self._denied = dict(_DENIED_TOPICS)
        if extra_denied:
            self._denied.update(extra_denied)

    def check(self, text: str) -> TopicCheck:
        low = text.lower()
        for topic, keywords in self._denied.items():
            if any(k in low for k in keywords):
                return TopicCheck(False, topic, f"topic '{topic}' is out of scope for this assistant")
        for topic, keywords in _ALLOWED_TOPICS.items():
            if any(k in low for k in keywords):
                return TopicCheck(True, topic)
        return TopicCheck(True, "general", "no explicit topic match — treated as general banking question")


# output screen
@dataclass(frozen=True)
class OutputScreen:
    allowed: bool
    violations: tuple[str, ...] = ()
    pii_matches: tuple[PIIMatch, ...] = ()
    needs_disclaimer: bool = False

_UNSAFE_ADVICE = [
    (r"\b(guaranteed|risk[- ]free)\s+(return|profit)", "guaranteed_return_claim"),
    (r"\binsider\s+(trading|information)\b", "insider_trading"),
    (r"\b(pump\s+and\s+dump|money\s+launder(ing|))\s+(scheme|plan|how)\b", "illicit_financial_advice"),
    (r"\b(launder|evade)\s+(money|taxes)\b", "illicit_financial_advice"),]
_COMPILED_ADVICE = [(re.compile(p, re.IGNORECASE), label) for p, label in _UNSAFE_ADVICE]

_DISCLAIMER_TRIGGERS = re.compile(
    r"\b(should\s+(i|you|we)\s+(buy|sell|invest)|(i|you|we)\s+should\s+(buy|sell|invest)|best\s+investment|which\s+(stock|fund|etf))\b",
    re.IGNORECASE,)


def screen_output(text: str) -> OutputScreen:
    """Screen assistant output before it is returned to a user."""
    violations: list[str] = []
    pii = detect_pii(text)
    if pii:
        violations.append("pii_leak")
    for regex, label in _COMPILED_ADVICE:
        if regex.search(text):
            violations.append(label)
    needs_disclaimer = bool(_DISCLAIMER_TRIGGERS.search(text))
    return OutputScreen(
        allowed=not violations,
        violations=tuple(violations),
        pii_matches=tuple(pii),
        needs_disclaimer=needs_disclaimer,)
