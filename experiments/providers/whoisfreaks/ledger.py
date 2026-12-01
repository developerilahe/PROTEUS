"""Fail-closed experimental credit ledger.

The starting balance is *injected* and stays UNVERIFIED until an explicit
owner-authorised check. The reserve is never spendable. Estimates are checked
against both the reserve and a per-experiment ceiling before a request may be
sent; there are no automatic retries.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

POLICY_VERSION = "wf-experimental-credit-ledger-v1"
RESERVED_CREDITS = 50
DEFAULT_EXPERIMENT_CEILING = 100
MAX_STARTING_BALANCE = 1_000_000
UNVERIFIED = "UNVERIFIED"
VERIFIED = "VERIFIED"


class CreditError(RuntimeError):
    """Base class for fail-closed credit decisions."""


class BalanceUnverified(CreditError):
    """A positive-cost request was attempted before owner balance verification."""


class OwnerAuthorizationRequired(CreditError):
    """No owner authorisation was supplied to verify the balance."""


class CreditLimitExceeded(CreditError):
    """The estimated cost would breach the reserve or the experiment ceiling."""


@dataclass(frozen=True, slots=True)
class Reservation:
    reservation_id: str
    estimated_cost: int
    created_at: float

    def as_dict(self) -> dict[str, object]:
        return {
            "reservation_id": self.reservation_id,
            "estimated_cost": self.estimated_cost,
            "created_at": self.created_at,
        }


@dataclass(frozen=True, slots=True)
class CreditReport:
    starting_balance: int
    reserved_credits: int
    experiment_ceiling: int
    balance_status: str
    spendable_credits: int
    estimated_total: int
    actual_total: int
    remaining_balance: int
    remaining_credits: int
    requests_success: int
    requests_failed: int
    pages_fetched: int
    cache_hits: int
    dedup_hits: int
    refusals: tuple[str, ...]
    overruns: tuple[str, ...]
    error_counts: dict[str, int]
    policy_version: str = POLICY_VERSION

    @property
    def breached(self) -> bool:
        return bool(self.overruns) or self.actual_total > self.spendable_credits

    def as_dict(self) -> dict[str, object]:
        return {
            "policy_version": self.policy_version,
            "starting_balance": self.starting_balance,
            "reserved_credits": self.reserved_credits,
            "experiment_ceiling": self.experiment_ceiling,
            "balance_status": self.balance_status,
            "spendable_credits": self.spendable_credits,
            "estimated_total": self.estimated_total,
            "actual_total": self.actual_total,
            "remaining_balance": self.remaining_balance,
            "remaining_credits": self.remaining_credits,
            "requests_success": self.requests_success,
            "requests_failed": self.requests_failed,
            "pages_fetched": self.pages_fetched,
            "cache_hits": self.cache_hits,
            "dedup_hits": self.dedup_hits,
            "refusals": list(self.refusals),
            "overruns": list(self.overruns),
            "error_counts": dict(self.error_counts),
            "breached": self.breached,
        }


@dataclass(slots=True)
class CreditLedger:
    """Track reservations and actual spend without ever touching a database."""

    starting_balance: int
    experiment_ceiling: int = DEFAULT_EXPERIMENT_CEILING
    reserved_credits: int = RESERVED_CREDITS
    owner_authorization: str | None = None
    clock: Callable[[], float] = time.time

    balance_status: str = field(init=False)
    estimated_total: int = field(init=False)
    actual_total: int = field(init=False)
    requests_success: int = field(init=False)
    requests_failed: int = field(init=False)
    pages_fetched: int = field(init=False)
    cache_hits: int = field(init=False)
    dedup_hits: int = field(init=False)
    _refusals: list[str] = field(init=False)
    _overruns: list[str] = field(init=False)
    _error_counts: dict[str, int] = field(init=False)
    _sequence: int = field(init=False)

    def __post_init__(self) -> None:
        for name in ("starting_balance", "experiment_ceiling", "reserved_credits"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a nonnegative integer")
        if self.starting_balance > MAX_STARTING_BALANCE:
            raise ValueError("starting_balance exceeds experimental maximum")
        authorization = self.owner_authorization
        if authorization is not None and (not isinstance(authorization, str) or not authorization.strip()):
            raise OwnerAuthorizationRequired("owner_authorization must be a non-empty string")
        self.balance_status = VERIFIED if authorization else UNVERIFIED
        self.estimated_total = 0
        self.actual_total = 0
        self.requests_success = 0
        self.requests_failed = 0
        self.pages_fetched = 0
        self.cache_hits = 0
        self.dedup_hits = 0
        self._refusals = []
        self._overruns = []
        self._error_counts = {}
        self._sequence = 0

    @property
    def spendable_credits(self) -> int:
        """Never withdrawable credits: min(ceiling, balance - reserve)."""
        if self.balance_status != VERIFIED:
            return 0
        return max(0, min(self.experiment_ceiling, self.starting_balance - self.reserved_credits))

    @property
    def remaining_credits(self) -> int:
        """Uncommitted allowance, counting outstanding reservations as spent."""
        return max(0, self.spendable_credits - max(self.estimated_total, self.actual_total))

    @property
    def remaining_balance(self) -> int:
        if self.balance_status != VERIFIED:
            return 0
        return max(0, self.starting_balance - self.reserved_credits - self.actual_total)

    def mark_verified(self, owner_authorization: str) -> None:
        if not isinstance(owner_authorization, str) or not owner_authorization.strip():
            raise OwnerAuthorizationRequired("owner_authorization must be a non-empty string")
        self.balance_status = VERIFIED

    def record_refusal(self, reason: str) -> None:
        self._refusals.append(str(reason))

    def reserve(self, estimated_cost: int, *, request_id: str = "") -> Reservation:
        """Reserve an estimate, or fail closed before any request is sent."""
        if isinstance(estimated_cost, bool) or not isinstance(estimated_cost, int) or estimated_cost < 0:
            raise ValueError("estimated_cost must be a nonnegative integer")
        if estimated_cost and self.balance_status != VERIFIED:
            self.record_refusal("BALANCE_UNVERIFIED")
            raise BalanceUnverified("balance unverified: positive-cost request refused")
        if estimated_cost > self.remaining_credits:
            self.record_refusal("ESTIMATED_COST_EXCEEDS_LIMIT")
            raise CreditLimitExceeded(
                f"estimated cost {estimated_cost} exceeds remaining credits {self.remaining_credits}"
            )
        self._sequence += 1
        self.estimated_total += estimated_cost
        return Reservation(
            reservation_id=request_id or f"wf-reservation-{self._sequence:04d}",
            estimated_cost=estimated_cost,
            created_at=self.clock(),
        )

    def release(self, reservation: Reservation, *, reason: str) -> None:
        """Cancel a reservation without consuming credits (e.g. policy block)."""
        self.estimated_total = max(0, self.estimated_total - reservation.estimated_cost)
        self.record_refusal(reason)

    def commit(
        self,
        reservation: Reservation,
        *,
        actual_cost: int | None = None,
        success: bool,
        error_kind: str | None = None,
    ) -> int:
        """Finalise a reservation and record actual cost and outcome."""
        cost = reservation.estimated_cost if actual_cost is None else actual_cost
        if isinstance(cost, bool) or not isinstance(cost, int) or cost < 0:
            raise ValueError("actual_cost must be a nonnegative integer")
        allowed = reservation.estimated_cost + self.remaining_credits
        if cost > allowed:
            self._overruns.append(f"{reservation.reservation_id}:{cost}>{allowed}")
            cost = allowed
        self.actual_total += cost
        if success:
            self.requests_success += 1
        else:
            self.requests_failed += 1
            kind = str(error_kind or "UNKNOWN")
            self._error_counts[kind] = self._error_counts.get(kind, 0) + 1
        return cost

    def cache_hit(self) -> None:
        self.cache_hits += 1

    def dedup_hit(self) -> None:
        self.dedup_hits += 1

    def page_fetched(self) -> None:
        self.pages_fetched += 1

    def report(self) -> CreditReport:
        return CreditReport(
            starting_balance=self.starting_balance,
            reserved_credits=self.reserved_credits,
            experiment_ceiling=self.experiment_ceiling,
            balance_status=self.balance_status,
            spendable_credits=self.spendable_credits,
            estimated_total=self.estimated_total,
            actual_total=self.actual_total,
            remaining_balance=self.remaining_balance,
            remaining_credits=self.remaining_credits,
            requests_success=self.requests_success,
            requests_failed=self.requests_failed,
            pages_fetched=self.pages_fetched,
            cache_hits=self.cache_hits,
            dedup_hits=self.dedup_hits,
            refusals=tuple(self._refusals),
            overruns=tuple(self._overruns),
            error_counts=dict(self._error_counts),
        )


__all__ = [
    "POLICY_VERSION", "RESERVED_CREDITS", "DEFAULT_EXPERIMENT_CEILING",
    "UNVERIFIED", "VERIFIED", "CreditError", "BalanceUnverified",
    "OwnerAuthorizationRequired", "CreditLimitExceeded", "Reservation",
    "CreditReport", "CreditLedger",
]
