"""Offline baseline adapter around the ACTUAL PROTEUS production functions.

This module never reimplements a production algorithm. It delegates generation,
normalization, similarity ranking and verification scheduling to the same
functions used by the scan path. Constants are read from the production source
files (AST literals, no import of ``app.py``) so a silent cap change is visible.

No planned-improvement generator, scorer or scheduler is present here.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterable

# Production algorithms — imported, never copied.
from core.discovery.deduplication import deduplicate_candidates  # noqa: F401  (re-exported for replay)
from core.discovery.similarity import lexical_similarity, rank_candidates
from core.intelligence.orchestrator import VerificationScheduler
from core.normalize import is_valid_domain, normalize, registrable_domain, to_ascii
from core.permutations import generate as _production_generate
from core.scoring import analyze_candidate
from core.verification import (
    assess_verification,
    budget_exhausted_assessment,
    should_emit_finding,
)

from ..contracts import EntityTrace, TraceEvent
from ..replay import REASON_CODES, STAGES, event_for_stage

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SOURCE_PERMUTATIONS = _REPO_ROOT / "core" / "permutations.py"
_SOURCE_APP = _REPO_ROOT / "app.py"
_SOURCE_SCHEDULER = _REPO_ROOT / "core" / "intelligence" / "orchestrator.py"


def _literal_assignments(path: Path, names: set[str]) -> dict[str, object]:
    """Read plain module/function-level literal assignments without importing."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: dict[str, object] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in names:
                try:
                    found[target.id] = ast.literal_eval(node.value)
                except (ValueError, TypeError):
                    continue
    return found


def read_source_constants() -> dict[str, int]:
    """Return the production caps, read from source rather than hard-coded."""
    permutation_values = _literal_assignments(
        _SOURCE_PERMUTATIONS,
        {"GLOBAL_CANDIDATE_CAP", "TECHNIQUE_CANDIDATE_CAP", "VERIFICATION_REQUEST_CAP"},
    )
    app_values = _literal_assignments(_SOURCE_APP, {"DISCOVERY_CANDIDATE_CAP"})
    missing = {
        "GLOBAL_CANDIDATE_CAP", "TECHNIQUE_CANDIDATE_CAP",
        "VERIFICATION_REQUEST_CAP",
    } - set(permutation_values)
    if missing or "DISCOVERY_CANDIDATE_CAP" not in app_values:
        raise RuntimeError(f"production constants missing from source: {sorted(missing)}")
    return {
        "GLOBAL_CANDIDATE_CAP": int(permutation_values["GLOBAL_CANDIDATE_CAP"]),
        "TECHNIQUE_CANDIDATE_CAP": int(permutation_values["TECHNIQUE_CANDIDATE_CAP"]),
        "VERIFICATION_REQUEST_CAP": int(permutation_values["VERIFICATION_REQUEST_CAP"]),
        "DISCOVERY_CANDIDATE_CAP": int(app_values["DISCOVERY_CANDIDATE_CAP"]),
    }


SOURCE_CONSTANTS = read_source_constants()
GLOBAL_CANDIDATE_CAP = SOURCE_CONSTANTS["GLOBAL_CANDIDATE_CAP"]
TECHNIQUE_CANDIDATE_CAP = SOURCE_CONSTANTS["TECHNIQUE_CANDIDATE_CAP"]
VERIFICATION_REQUEST_CAP = SOURCE_CONSTANTS["VERIFICATION_REQUEST_CAP"]
DISCOVERY_CANDIDATE_CAP = SOURCE_CONSTANTS["DISCOVERY_CANDIDATE_CAP"]


def scheduler_default_requests() -> int:
    """Read VerificationScheduler's default budget from its signature source."""
    tree = ast.parse(_SOURCE_SCHEDULER.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "VerificationScheduler":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "__init__":
                    args = [kw for kw in item.args.kwonlyargs if kw.arg == "max_requests"]
                    defaults = item.args.kw_defaults
                    index = item.args.kwonlyargs.index(args[0]) if args else -1
                    if index >= 0 and index < len(defaults) and defaults[index] is not None:
                        return int(ast.literal_eval(defaults[index]))
    raise RuntimeError("scheduler default max_requests not found in source")


class BaselineAdapter:
    """Thin, offline, call-through wrapper for the current production funnel."""

    def __init__(self) -> None:
        self.constants = dict(SOURCE_CONSTANTS)

    def normalize_brand(self, brand: str) -> str:
        return normalize(brand)

    def generate(self, brand: str, cap: int | None = None, rank: bool = True) -> list:
        """Call core.permutations.generate exactly as the scan path does."""
        if cap is None:
            cap = GLOBAL_CANDIDATE_CAP
        return _production_generate(
            brand,
            max_candidates=cap,
            rank_by_similarity=rank,
        )

    def rank(self, candidates: list, brand: str) -> list:
        """Call core.discovery.similarity.rank_candidates (production ranking)."""
        return rank_candidates(candidates, brand)

    def dedup(self, candidates: list) -> list:
        """Call the production ASCII-key deduplication."""
        return deduplicate_candidates(candidates)

    def plan(self, candidates: Iterable, max_requests: int | None = None):
        """Call the ACTUAL VerificationScheduler; no naive Top-N shortcut."""
        if max_requests is None:
            max_requests = VERIFICATION_REQUEST_CAP
        return VerificationScheduler(max_requests=max_requests).plan(candidates)

    def assess_selected(self, brand: str, candidate, decision) -> object:
        """Assess a collected candidate with no provider evidence (offline)."""
        if decision.action in {"verify", "inspect"}:
            # Offline replay supplies no facts/enrichment/threat-intel/inspection.
            return assess_verification(brand, candidate, None, None, None, None)
        return budget_exhausted_assessment()

    def heuristic(self, brand: str, candidate, allowlist: frozenset[str] | set[str]):
        """Run the production heuristic finding path with no evidence."""
        return analyze_candidate(brand, candidate, None, allowlist=allowlist)

    @staticmethod
    def contributing_techniques(candidate) -> tuple[str, ...]:
        """All techniques merged by production dedup (not only the canonical one)."""
        return tuple(sorted({
            value for key, value in candidate.provenance if key == "technique"
        }))

    def trace_candidate(
        self,
        candidate,
        *,
        brand: str,
        rank: int | None = None,
        total_generated: int | None = None,
        decision=None,
        assessment=None,
        finding=None,
        allowlist: Iterable[str] = (),
        emitted: bool | None = None,
        cap: int | None = None,
        dedup_collision: bool = False,
        technique_cap_exceeded: bool = False,
    ) -> EntityTrace:
        """Emit one 19-stage DIE trace for a candidate.

        The first loss stage is the mutually-exclusive primary attribution;
        every later stage is ``not_applicable`` with ``UPSTREAM_LOSS`` so it
        cannot be mistaken for a second terminal loss.
        """
        if cap is None:
            cap = GLOBAL_CANDIDATE_CAP
        allowed = {to_ascii(name).lower() for name in allowlist}
        events: list[TraceEvent] = []
        primary: str | None = None

        def add(stage: str, status: str, reason: str, detail: str = "") -> None:
            nonlocal primary
            if primary is not None and status in {"rejected", "failed", "skipped"}:
                events.append(event_for_stage(
                    stage, "not_applicable", "UPSTREAM_LOSS", f"after {primary}"
                ))
                return
            if status in {"rejected", "failed", "skipped"} and primary is None:
                primary = reason
            events.append(event_for_stage(stage, status, reason, detail))

        domain = candidate.domain
        add("input", "passed", "INPUT_ACCEPTED", domain)
        add("normalize", "passed", "NORMALIZED", normalize(domain))
        add("brand_association", "passed", "BRAND_ASSOCIATED", normalize(brand))
        add("generation", "passed", "GENERATED", candidate.technique)
        if is_valid_domain(domain):
            add("validation", "passed", "DOMAIN_VALID")
        else:
            add("validation", "rejected", "DOMAIN_INVALID")
        if technique_cap_exceeded:
            add("technique_cap", "rejected", "TECHNIQUE_CAP_EXCLUDED")
        else:
            add("technique_cap", "passed", "TECHNIQUE_CAP_NOT_REACHED")
        add("dedup", "passed", "DEDUP_MERGED" if dedup_collision else "DEDUP_UNIQUE")
        if candidate.registrable.lower() in allowed:
            add("allowlist_gate", "rejected", "ALLOWLIST_SUPPRESSED", candidate.registrable)
        else:
            add("allowlist_gate", "passed", "ALLOWLIST_CLEAR", candidate.registrable)
        if rank is None:
            add("ranking", "passed", "RANK_UNAVAILABLE")
        else:
            add("ranking", "passed", "RANKED", f"{rank + 1}/{total_generated or '?'}")
        if rank is not None and rank >= cap:
            add("global_cap", "rejected", "GLOBAL_CAP_EXCLUDED", f"rank {rank}")
        else:
            add("global_cap", "passed", "WITHIN_GLOBAL_CAP")

        if decision is None:
            add("scheduler_plan", "passed", "SCHEDULE_UNAVAILABLE")
            add("budget_selection", "skipped", "NOT_SELECTED")
        else:
            add("scheduler_plan", "passed", "SCHEDULE_PLANNED", decision.action)
            if decision.action == "unverified_budget":
                add("budget_selection", "skipped", "BUDGET_EXHAUSTED", decision.reason)
            elif decision.action == "reuse_evidence":
                add("budget_selection", "passed", "VERIFY_SELECTED", decision.reason)
            else:
                add("budget_selection", "passed", "VERIFY_SELECTED", decision.reason)

        if decision is not None and decision.action == "reuse_evidence":
            add("verification_attempt", "passed", "EVIDENCE_REUSED")
        elif decision is not None and decision.action in {"verify", "inspect"}:
            add("verification_attempt", "passed", "VERIFICATION_PLANNED", decision.action)
        else:
            add("verification_attempt", "skipped", "VERIFICATION_SKIPPED")

        if assessment is None:
            add("evidence_collection", "skipped", "EVIDENCE_UNAVAILABLE")
            add("evidence_eligibility", "skipped", "INELIGIBLE")
        else:
            observation = getattr(assessment.observation, "value", str(assessment.observation))
            if observation == "CURRENT_OBSERVATION":
                add("evidence_collection", "passed", "EVIDENCE_OBSERVED", observation)
            elif observation == "HISTORICAL_OBSERVATION":
                add("evidence_collection", "passed", "EVIDENCE_OBSERVED", observation)
            elif observation == "INCONCLUSIVE":
                add("evidence_collection", "skipped", "EVIDENCE_INCONCLUSIVE", assessment.reason)
            else:
                add("evidence_collection", "skipped", "EVIDENCE_UNOBSERVED", observation)
            if assessment.eligible:
                add("evidence_eligibility", "passed", "ELIGIBLE")
            else:
                add("evidence_eligibility", "skipped", "INELIGIBLE", assessment.reason)

        if finding is None:
            add("heuristic_finding", "skipped", "NO_HEURISTIC_FINDING")
            add("classification", "skipped", "NOT_ESCALATED")
        else:
            add("heuristic_finding", "passed", "HEURISTIC_FINDING", finding.candidate.registrable)
            if finding.tier in {"HIGH", "CRITICAL"}:
                add("classification", "passed", "CLASSIFIED_ESCALATED", finding.tier)
            else:
                add("classification", "skipped", "NOT_ESCALATED", finding.tier)

        if emitted is True:
            add("persistence", "passed", "PERSISTED")
            add("output", "passed", "OUTPUT_EMITTED")
        elif emitted is False:
            add("persistence", "skipped", "PERSISTENCE_CAP_DROPPED")
            add("output", "skipped", "OUTPUT_SUPPRESSED")
        else:
            add("persistence", "passed", "PERSISTED", "not observable")
            add("output", "passed", "OUTPUT_EMITTED", "not observable")

        unseen = sorted({event.reason_code for event in events} - REASON_CODES)
        if unseen:
            raise AssertionError(f"unknown DIE reason codes emitted: {unseen}")
        assert len(events) == len(STAGES)
        return EntityTrace(entity_id=to_ascii(domain).lower(), events=tuple(events))


# Module-level convenience wrappers keep the documented flat API.
def generate(brand: str, cap: int | None = None, rank: bool = True) -> list:
    return BaselineAdapter().generate(brand, cap=cap, rank=rank)


def plan(candidates: Iterable, max_requests: int | None = None):
    return BaselineAdapter().plan(candidates, max_requests=max_requests)


def trace_candidate(candidate, **kwargs) -> EntityTrace:
    return BaselineAdapter().trace_candidate(candidate, **kwargs)


__all__ = [
    "BaselineAdapter", "SOURCE_CONSTANTS", "GLOBAL_CANDIDATE_CAP",
    "TECHNIQUE_CANDIDATE_CAP", "VERIFICATION_REQUEST_CAP",
    "DISCOVERY_CANDIDATE_CAP", "scheduler_default_requests",
    "read_source_constants", "generate", "plan", "trace_candidate",
    "deduplicate_candidates", "normalize", "to_ascii", "is_valid_domain",
    "registrable_domain", "lexical_similarity", "rank_candidates",
    "analyze_candidate", "assess_verification", "budget_exhausted_assessment",
    "should_emit_finding", "VerificationScheduler",
]
