"""Explicit, auditable resource budgets for DIE-05A experiments only.

Nothing in this module changes production limits. The production verification
cap is mirrored as a *readonly* ceiling: an experimental config may use fewer
requests than it, never more. Every over-limit event is recorded, so a
truncated run can never be reported as complete.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

POLICY_VERSION = "die05a-budgets-v1"

# Readonly mirrors of the production caps (app.py / core/permutations.py).
PRODUCTION_GENERATION_CAP = 2000
PRODUCTION_VERIFICATION_CAP = 8
PRODUCTION_CANDIDATE_RETENTION_CAP = 250
SENSITIVITY_K = (20, 50, 100, 250)


class BudgetExceeded(RuntimeError):
    """Raised when a caller tries to report a truncated run as complete."""


@dataclass(frozen=True, slots=True)
class BudgetLimits:
    max_input_bytes: int = 1_000_000
    max_records: int = 20_000
    max_brands: int = 64
    max_candidates: int = PRODUCTION_CANDIDATE_RETENTION_CAP
    max_output_bytes: int = 2_000_000
    max_runtime_seconds: float = 30.0
    max_verification_selections: int = PRODUCTION_VERIFICATION_CAP

    def __post_init__(self) -> None:
        for name in (
            "max_input_bytes", "max_records", "max_brands", "max_candidates",
            "max_output_bytes", "max_verification_selections",
        ):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must be nonnegative")
        if self.max_runtime_seconds < 0:
            raise ValueError("max_runtime_seconds must be nonnegative")
        if self.max_verification_selections > PRODUCTION_VERIFICATION_CAP:
            raise ValueError("experimental verification budget cannot exceed production cap 8")
        if self.max_candidates > PRODUCTION_CANDIDATE_RETENTION_CAP:
            raise ValueError("experimental retention cannot exceed production cap 250")

    def as_dict(self) -> dict[str, int | float]:
        return {
            "max_input_bytes": self.max_input_bytes,
            "max_records": self.max_records,
            "max_brands": self.max_brands,
            "max_candidates": self.max_candidates,
            "max_output_bytes": self.max_output_bytes,
            "max_runtime_seconds": self.max_runtime_seconds,
            "max_verification_selections": self.max_verification_selections,
        }


@dataclass(frozen=True, slots=True)
class TruncationEvent:
    field: str
    observed: int | float
    limit: int | float
    reason: str = "limit_exceeded"

    def as_dict(self) -> dict[str, object]:
        return {
            "field": self.field,
            "observed": self.observed,
            "limit": self.limit,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class BudgetReport:
    limits: BudgetLimits
    counts: dict[str, int | float]
    truncations: tuple[TruncationEvent, ...]

    @property
    def complete(self) -> bool:
        """True only when no declared limit was hit."""
        return not self.truncations

    @property
    def silently_truncated(self) -> bool:
        """Always False: truncations are recorded, or the run is incomplete."""
        return False

    def require_complete(self) -> None:
        if not self.complete:
            raise BudgetExceeded(
                "run was truncated: " + ",".join(event.field for event in self.truncations)
            )

    def as_dict(self) -> dict[str, object]:
        return {
            "policy_version": POLICY_VERSION,
            "limits": self.limits.as_dict(),
            "counts": dict(self.counts),
            "truncations": [event.as_dict() for event in self.truncations],
            "complete": self.complete,
            "silently_truncated": self.silently_truncated,
        }


@dataclass(slots=True)
class BudgetTracker:
    """Count consumption and record every truncation explicitly.

    ``clock`` is injectable so runtime-limit tests are deterministic and no
    real sleeping is required.
    """

    limits: BudgetLimits
    clock: Callable[[], float] = time.monotonic
    started_at: float = field(init=False)
    _counts: dict[str, int | float] = field(init=False)
    _truncations: list[TruncationEvent] = field(init=False)

    def __post_init__(self) -> None:
        self.started_at = self.clock()
        self._counts = {
            "input_bytes": 0,
            "records": 0,
            "brands": 0,
            "candidates": 0,
            "output_bytes": 0,
            "runtime_seconds": 0.0,
            "verification_selections": 0,
        }
        self._truncations = []

    def _record(self, name: str, requested: int, limit: int) -> bool:
        """Consume up to the remaining allowance; return True if fully kept."""
        remaining = limit - int(self._counts[name])
        if remaining <= 0:
            self._truncations.append(TruncationEvent(name, requested, limit))
            return False
        if requested > remaining:
            self._counts[name] = limit
            self._truncations.append(TruncationEvent(name, requested, limit))
            return False
        self._counts[name] = int(self._counts[name]) + requested
        return True

    def add_input_bytes(self, size: int) -> bool:
        return self._record("input_bytes", max(0, size), self.limits.max_input_bytes)

    def add_records(self, count: int = 1) -> bool:
        return self._record("records", max(0, count), self.limits.max_records)

    def add_brands(self, count: int = 1) -> bool:
        return self._record("brands", max(0, count), self.limits.max_brands)

    def add_candidates(self, count: int = 1) -> bool:
        return self._record("candidates", max(0, count), self.limits.max_candidates)

    def reserve_output_bytes(self, size: int) -> bool:
        return self._record("output_bytes", max(0, size), self.limits.max_output_bytes)

    def reserve_verification(self, count: int = 1) -> bool:
        return self._record(
            "verification_selections", max(0, count),
            self.limits.max_verification_selections,
        )

    def check_runtime(self) -> bool:
        elapsed = max(0.0, self.clock() - self.started_at)
        self._counts["runtime_seconds"] = elapsed
        if elapsed > self.limits.max_runtime_seconds:
            self._truncations.append(
                TruncationEvent(
                    "runtime_seconds", round(elapsed, 6), self.limits.max_runtime_seconds
                )
            )
            return False
        return True

    def report(self) -> BudgetReport:
        self.check_runtime()
        return BudgetReport(self.limits, dict(self._counts), tuple(self._truncations))


__all__ = [
    "POLICY_VERSION", "PRODUCTION_GENERATION_CAP", "PRODUCTION_VERIFICATION_CAP",
    "PRODUCTION_CANDIDATE_RETENTION_CAP", "SENSITIVITY_K", "BudgetExceeded",
    "BudgetLimits", "TruncationEvent", "BudgetReport", "BudgetTracker",
]
