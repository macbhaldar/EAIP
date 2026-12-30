"""Domain error hierarchy mapped to RFC 7807 problem details."""

from __future__ import annotations
from typing import Any

__all__ = [
    "EAIPError",
    "AuthError",
    "PermissionDenied",
    "NotFoundError",
    "ConflictError",
    "ValidationError",
    "RateLimitedError",
    "BudgetExceededError",
    "GuardrailViolation",
    "UpstreamError",
    "to_problem",
    ]

class EAIPError(Exception):
    """Base class for all expected (non-crash) errors."""

    code: str = "internal_error"
    http_status: int = 500
    title: str = "Internal error"

    def __init__(self, detail: str = "", **extra: Any) -> None:
        super().__init__(detail or self.title)
        self.detail = detail or self.title
        self.extra = extra

    def to_problem(self) -> dict[str, Any]:
        problem: dict[str, Any] = {
            "type": f"https://eaip.example.com/problems/{self.code}",
            "title": self.title,
            "status": self.http_status,
            "code": self.code,
            "detail": self.detail,}
        problem.update(self.extra)
        return problem


class AuthError(EAIPError):
    code = "unauthenticated"
    http_status = 401
    title = "Authentication required"


class PermissionDenied(EAIPError):
    code = "permission_denied"
    http_status = 403
    title = "Permission denied"


class NotFoundError(EAIPError):
    code = "not_found"
    http_status = 404
    title = "Not found"


class ConflictError(EAIPError):
    code = "conflict"
    http_status = 409
    title = "Conflict"


class ValidationError(EAIPError):
    code = "validation_error"
    http_status = 422
    title = "Validation error"


class RateLimitedError(EAIPError):
    code = "rate_limited"
    http_status = 429
    title = "Rate limit exceeded"


class BudgetExceededError(EAIPError):
    code = "budget_exceeded"
    http_status = 429
    title = "Budget exceeded"


class GuardrailViolation(EAIPError):
    code = "guardrail_violation"
    http_status = 422
    title = "Request blocked by guardrails"

    def __init__(self, detail: str = "", reasons: list[str] | None = None, **extra: Any) -> None:
        super().__init__(detail, reasons=reasons or [], **extra)


class UpstreamError(EAIPError):
    code = "upstream_unavailable"
    http_status = 502
    title = "Upstream service unavailable"