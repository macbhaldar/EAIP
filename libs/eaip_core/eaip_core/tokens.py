"""Approximate token counting.

We avoid a hard tiktoken dependency: the ~4-chars-per-token heuristic is sufficient for context budgeting and 
cost estimation in the demo stack, and production providers can override with exact counts via the LLM gateway.
"""

from __future__ import annotations

__all__ = ["approx_tokens", "fits_budget"]


def approx_tokens(text: str) -> int:
    """Rough token estimate (>=1) suitable for budgeting, not billing."""
    if not text:
        return 0
    return max(1, round(len(text) / 4))


def fits_budget(texts: list[str], budget_tokens: int) -> bool:
    return sum(approx_tokens(t) for t in texts) <= budget_tokens
