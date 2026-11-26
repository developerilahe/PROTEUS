"""Deterministic, budget-aware verification scheduling (CP9.1C-2).

The scheduler decides *which* ranked candidates receive a verification request.
It does not call providers itself, does not assign maliciousness scores, and
does not change CP9.1B eligibility rules. One "request" is one resolver call,
which may internally fan out to DNS/RDAP/reputation/certificate adapters; this
preserves the existing eight-request live budget semantics.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Iterable, Mapping

from core.models import Candidate

from .evidence import EvidenceObservation


@dataclass(frozen=True)
class VerificationDecision:
    domain: str
    stage: int
    action: str          # reuse_evidence | verify | inspect | unverified_budget
    reason: str
    from_cache: bool = False


@dataclass
class BudgetCounters:
    candidates_considered: int = 0
    duplicate_candidates_collapsed: int = 0
    requests: int = 0
    cache_hits: int = 0
    failures: int = 0
    successful_observations: int = 0
    budget_exhausted: int = 0
    retries: int = 0

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


@dataclass
class VerificationPlan:
    decisions: tuple[VerificationDecision, ...]
    counters: BudgetCounters = field(default_factory=BudgetCounters)


class VerificationScheduler:
    """Plan verification deterministically within an explicit request budget."""

    def __init__(
        self,
        *,
        max_requests: int | None = 8,
        known_evidence: Mapping[str, Iterable[EvidenceObservation]] | None = None,
        inspect_domains: Iterable[str] = (),
    ) -> None:
        self.max_requests = max_requests
        self.known_evidence = dict(known_evidence or {})
        self.inspect_domains = frozenset(inspect_domains)

    def plan(self, candidates: Iterable[Candidate]) -> VerificationPlan:
        counters = BudgetCounters()
        seen: set[str] = set()
        decisions: list[VerificationDecision] = []

        for candidate in candidates:
            domain = candidate.domain.lower()
            counters.candidates_considered += 1
            if domain in seen:
                counters.duplicate_candidates_collapsed += 1
                continue
            seen.add(domain)

            existing = self.known_evidence.get(domain) or ()
            if existing:
                counters.cache_hits += 1
                counters.successful_observations += 1
                decisions.append(VerificationDecision(
                    domain=domain, stage=1, action="reuse_evidence",
                    reason="sufficient fresh evidence already available",
                    from_cache=True,
                ))
                continue

            if self.max_requests is not None and counters.requests >= self.max_requests:
                counters.budget_exhausted += 1
                decisions.append(VerificationDecision(
                    domain=domain, stage=4, action="unverified_budget",
                    reason="verification request budget exhausted",
                ))
                continue

            counters.requests += 1
            if domain in self.inspect_domains:
                decisions.append(VerificationDecision(
                    domain=domain, stage=3, action="inspect",
                    reason="ordered after existence verification for website inspection",
                ))
            else:
                decisions.append(VerificationDecision(
                    domain=domain, stage=2, action="verify",
                    reason="low-cost existence verification within request budget",
                ))

        return VerificationPlan(decisions=tuple(decisions), counters=counters)

    def selected_domains(self, plan: VerificationPlan) -> tuple[str, ...]:
        return tuple(
            decision.domain for decision in plan.decisions
            if decision.action in {"reuse_evidence", "verify", "inspect"}
        )


def record_provider_failure(counters: BudgetCounters, *, error_class: str | None) -> None:
    """Account for a failed provider result without inventing negative evidence."""
    if error_class:
        counters.failures += 1
