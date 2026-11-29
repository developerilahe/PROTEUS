"""Explainable visual observation comparison (DIE-08 inputs, DIE-09 semantics).

Comparisons are only made for compatible algorithm, reference, capture and
preprocessing versions. Caller-supplied artifact hashes stand in for image
bytes; this module never fetches, renders or executes anything.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from .change import (
    _INVALID,
    FieldSpec,
    as_collection,
    compare_fields,
    normalize_hash,
    normalize_url,
)


def _form_destinations(value: Any) -> Any:
    if isinstance(value, str):
        items = [value]
    else:
        items = as_collection(value)
        if items is None:
            return _INVALID
    canonical = {normalize_url(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


FIELDS: Mapping[str, FieldSpec] = {
    "screenshot": FieldSpec(normalize_hash, "exact screenshot hash equality; caller-supplied bytes only"),
    "favicon": FieldSpec(normalize_hash, "exact favicon hash equality; caller-supplied bytes only"),
    "logo": FieldSpec(normalize_hash, "exact logo dhash equality; no crop detection performed"),
    "dom_signature": FieldSpec(normalize_hash, "exact normalized DOM signature equality; not a graded distance"),
    "form_destination": FieldSpec(_form_destinations,
                                  "order-insensitive normalized form destination set",
                                  True),
}


def compare_visual(previous: Mapping[str, Any], current: Mapping[str, Any], *,
                   now: datetime | None = None) -> list:
    """Compare visual fields only when their processing contract is compatible."""
    return compare_fields(previous, current, FIELDS, kind="visual", now=now,
                          require_artifact=True, require_reference=True)


__all__ = ["FIELDS", "compare_visual"]
