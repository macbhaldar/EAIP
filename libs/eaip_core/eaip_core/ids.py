"""Prefixed identifier generation"""
 
from __future__ import annotations
import uuid

__all__ = ["new_id", "new_uuid"]


def new_id(prefix: str) -> str:
    """Short, readable, collision-safe identifier with a domain prefix."""
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def new_uuid() -> str:
    return str(uuid.uuid4())
