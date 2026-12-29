"""EAIP core library.

Deliberately stdlib-only (ADR-0001): every primitive here can be imported,
reviewed and unit-tested without third-party dependencies, which keeps the
platform auditable for model-risk and information-security reviews.

Modules:
    config      typed environment configuration loader
    logging     structured JSON logging with correlation context
    errors      domain error hierarchy + RFC 7807 problem details
    security    passwords (PBKDF2), JWT (HS256), RBAC policy engine
    pii         PII detection (Luhn/IBAN-validated) + redaction/tokenization
    guardrails  prompt-injection detection, topic guards, output screening
    audit       append-only audit trail
    events      in-memory / Redis Streams event bus
    repository  generic in-memory repository with cursor pagination
    metrics     dependency-free Prometheus text-format metrics
    timeutils   timezone-aware time helpers
    tokens      approximate token counting
    hashutil    stable hashing + deterministic feature-hash embeddings
    fastapi_utils  optional FastAPI adapters (the ONLY module importing fastapi)
"""

__version__ = "1.0.0"