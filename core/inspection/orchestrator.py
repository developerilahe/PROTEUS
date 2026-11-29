"""Inspection orchestration service for PROTEUS.

This module is the dedicated orchestration layer for website inspection,
keeping ``app.py`` free of inspection-specific logic. It can inspect a
candidate *before* the final finding-emission gate so that a page observable
only through a live website is not lost, while never inspecting a
generated-only candidate with no live web address.

The public entry point is ``inspect_candidates()``. ``inspect_findings()`` is
retained as a delegating compatibility wrapper for callers that already hold
finalised ``Finding`` objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from core.identity import ValidationStatus, parse_domain_identity
from core.inspection.browser import (
    BrowserService,
    ConnectionFailure,
    FixturePolicyError,
    NavigationBlocked,
    NavigationTimeout,
    load_inspection_fixture,
    navigation_result_to_schema,
)
from core.inspection.models import EvidenceStatus, InspectionConfig
from core.models import Candidate, DnsFacts, Finding
from core.schemas import InspectionResultSchema


class InspectionOutcome(str, Enum):
    """Explicit result of one inspection decision — never a benignness verdict."""

    OBSERVED_PAGE = "observed_page"
    HTTP_RESPONSE = "http_response"
    REDIRECT = "redirect"
    NAVIGATION_TIMEOUT = "navigation_timeout"
    CONNECTION_FAILURE = "connection_failure"
    POLICY_BLOCKED = "policy_blocked"
    BROWSER_FAILURE = "browser_failure"
    PARTIAL_EXTRACTION = "partial_extraction"
    NOT_ATTEMPTED = "not_attempted"
    BUDGET_EXHAUSTED = "budget_exhausted"
    DISABLED = "disabled"


@dataclass(frozen=True)
class InspectionCandidate:
    """A candidate, its DNS facts, and optional scan context.

    ``context`` may carry ``inspection_enabled`` (scan-level feature flag),
    ``verification`` (an assessment or mapping), ``url`` (an explicitly
    selected web address), and ``http_status`` (a main-document status already
    collected by another channel). Generated-only or unsupported-navigation
    context is never navigated.
    """

    candidate: Candidate
    facts: DnsFacts | None = None
    context: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_finding(
        cls, finding: Finding, **context: Any
    ) -> "InspectionCandidate":
        merged: dict[str, Any] = {}
        if finding.brand:
            merged["brand"] = finding.brand
        merged.update(context)
        return cls(candidate=finding.candidate, facts=finding.facts, context=merged)


@dataclass(frozen=True)
class InspectionAttempt:
    """Non-evidence outcome record for one candidate."""

    domain: str
    outcome: InspectionOutcome
    reason: str = ""
    http_status: int | None = None
    requested_url: str | None = None
    final_url: str | None = None
    result: InspectionResultSchema | None = None
    errors: tuple[str, ...] = ()


class InspectionResults(dict[str, InspectionResultSchema]):
    """Dict-compatible result mapping with typed per-candidate outcomes.

    Existing callers keep using ``results[domain]``. Callers wiring inspection
    ahead of eligibility can also read ``results.attempts[domain].outcome``.
    """

    def __init__(self) -> None:
        super().__init__()
        self.attempts: dict[str, InspectionAttempt] = {}


class InspectionOrchestrator:
    """Orchestrates bounded, policy-checked website inspections."""

    def __init__(
        self,
        browser_service: BrowserService,
        max_inspections: int = 20,
        *,
        enabled: bool = True,
    ) -> None:
        self._browser = browser_service
        self._max_inspections = max_inspections
        self.enabled = enabled
        self._owns_browser = True
        self._last_attempts: dict[str, InspectionAttempt] = {}

    @property
    def max_inspections(self) -> int:
        return self._max_inspections

    @property
    def attempts(self) -> Mapping[str, InspectionAttempt]:
        """Outcomes from the most recent ``inspect_candidates`` call."""
        return self._last_attempts

    async def stop(self) -> None:
        """Stop the browser only when this orchestrator owns it.

        A browser service supplied by the caller (the lifespan-owned global
        service) is deliberately left running.
        """
        if self._owns_browser:
            await self._browser.stop()

    @staticmethod
    def _flag(context: Mapping[str, Any], key: str, default: bool = True) -> bool:
        value = context.get(key, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return default

    @staticmethod
    def _enum_text(value: Any) -> str:
        return str(getattr(value, "value", value) or "").upper()

    @classmethod
    def _generated_only(cls, context: Mapping[str, Any]) -> bool:
        if cls._flag(context, "generated_only", False):
            return True
        if not cls._flag(context, "navigation_supported", True):
            return True
        verification = context.get("verification")
        if verification is None:
            return False
        if isinstance(verification, Mapping):
            observation = verification.get("observation")
            polarity = verification.get("polarity")
        else:
            observation = getattr(verification, "observation", None)
            polarity = getattr(verification, "polarity", None)
        return any(
            cls._enum_text(item).endswith("GENERATED_ONLY")
            for item in (observation, polarity)
        )

    @staticmethod
    def _is_eligible(finding: Finding) -> bool:
        """Legacy predicate retained for callers that already hold a Finding."""
        return bool(
            finding.facts is not None
            and (finding.facts.a_records or finding.facts.aaaa_records)
        )

    @staticmethod
    def _has_live_web_address(facts: DnsFacts | None) -> bool:
        return bool(facts is not None and (facts.a_records or facts.aaaa_records))

    @staticmethod
    def _resolve_target(
        domain: str,
        canonical_host: str,
        context: Mapping[str, Any],
        fixtures: Mapping[str, str],
    ) -> tuple[str | None, str | None]:
        """Return (target URL, fixture domain) or (None, None) if unsupported."""
        if domain in fixtures:
            return fixtures[domain], domain
        raw_url = context.get("url")
        if raw_url is None:
            return f"http://{canonical_host}", None
        if not isinstance(raw_url, str):
            return None, None
        parts = urlsplit(raw_url)
        if (
            parts.scheme.lower() not in {"http", "https"}
            or (parts.hostname or "").lower() != canonical_host
        ):
            return None, None
        return raw_url, None

    @staticmethod
    def _observed(evidence: Any) -> bool:
        return getattr(getattr(evidence, "status", None), "value", None) == "observed"

    def _classify(
        self, nav: Any, http_status: int | None
    ) -> InspectionOutcome:
        """Classify a completed navigation without assigning benign meaning."""
        redirects = (
            nav.redirects.value if self._observed(nav.redirects) else []
        ) or []
        errors = (nav.errors.value if self._observed(nav.errors) else []) or []
        if any(isinstance(hop, dict) and hop.get("reason") == "ssrf_blocked"
               for hop in redirects):
            return InspectionOutcome.POLICY_BLOCKED
        if any(
            isinstance(hop, dict) and hop.get("redirect_type") == "http"
            for hop in redirects
        ):
            return InspectionOutcome.REDIRECT
        failed_extractors = [
            name
            for name in (
                "title", "visible_text", "metadata", "brand_mentions",
                "forms", "screenshots", "images",
            )
            if getattr(getattr(nav, name, None), "status", None) is EvidenceStatus.FAILED
        ]
        if failed_extractors or errors:
            return InspectionOutcome.PARTIAL_EXTRACTION
        page_observed = self._observed(nav.title) or self._observed(nav.visible_text)
        if http_status is not None and (http_status >= 400 or not page_observed):
            return InspectionOutcome.HTTP_RESPONSE
        return InspectionOutcome.OBSERVED_PAGE

    @staticmethod
    def _failed_schema(
        domain: str, url: str, message: str, http_status: int | None = None
    ) -> InspectionResultSchema:
        """A failure schema with no final URL: never evidence of an active site."""
        schema = InspectionResultSchema(
            domain=domain,
            url=url,
            final_url="",
            title=None,
            visible_text="",
            metadata={},
            brand_mentions=[],
            images=[],
            forms=[],
            redirects=[],
            screenshots={},
            errors=[message],
            timestamp=datetime.now(timezone.utc),
            inspection_duration_ms=0,
        )
        if http_status is not None:
            schema.metadata["http_status"] = str(http_status)
        return schema

    async def inspect_findings(
        self,
        findings: list[Finding],
        brand: str,
    ) -> InspectionResults:
        """Compatibility wrapper: inspect already-emitted findings."""
        # Legacy callers already hold emitted findings (which may use an IP
        # literal as their identity). Preserve their existing behaviour; the
        # new pre-eligibility API always enforces canonical domain identity.
        return await self.inspect_candidates(
            [
                InspectionCandidate.from_finding(f, legacy_finding=True)
                for f in findings
            ],
            brand,
        )

    async def inspect_candidates(
        self,
        items: Sequence[InspectionCandidate | Finding],
        brand: str,
    ) -> InspectionResults:
        """Inspect eligible candidates before final finding eligibility.

        Only candidates with a valid canonical domain identity, a live web
        address, an SSRF-permitted destination, an enabled feature and an
        available inspection budget are navigated. Generated-only candidates
        and unsupported navigation are left untouched.
        """
        results = InspectionResults()
        self._last_attempts = results.attempts
        seen: set[str] = set()
        attempted = 0

        for item in items:
            entry = (
                item
                if isinstance(item, InspectionCandidate)
                else InspectionCandidate.from_finding(item)
            )
            raw_domain = entry.candidate.domain
            identity = (
                parse_domain_identity(raw_domain)
                if isinstance(raw_domain, str)
                else parse_domain_identity(str(raw_domain))
            )
            canonical = (
                identity.canonical_hostname
                if identity.validation is ValidationStatus.VALID
                else str(raw_domain).lower().rstrip(".")
            )
            if canonical in seen:
                # One inspection per domain: never count the same evidence twice.
                continue
            seen.add(canonical)

            context = entry.context
            status_hint = context.get("http_status")
            http_status = status_hint if isinstance(status_hint, int) else None
            url_hint = context.get("url")
            url_display = url_hint if isinstance(url_hint, str) else f"http://{canonical}"

            def record(
                outcome: InspectionOutcome,
                reason: str = "",
                *,
                schema: InspectionResultSchema | None = None,
                requested: str | None = None,
                final: str | None = None,
                errors: tuple[str, ...] = (),
                status: int | None = None,
            ) -> None:
                results.attempts[canonical] = InspectionAttempt(
                    domain=canonical,
                    outcome=outcome,
                    reason=reason,
                    http_status=status if status is not None else http_status,
                    requested_url=requested,
                    final_url=final,
                    result=schema,
                    errors=errors,
                )

            if not self.enabled or not self._flag(context, "inspection_enabled"):
                record(InspectionOutcome.DISABLED, "Website inspection disabled")
                continue
            if not self._flag(context, "legacy_finding", False) and (
                identity.validation is not ValidationStatus.VALID
                or not identity.registrable_domain
            ):
                record(
                    InspectionOutcome.NOT_ATTEMPTED,
                    "Candidate has no valid canonical domain identity",
                )
                continue
            if self._generated_only(context):
                record(
                    InspectionOutcome.NOT_ATTEMPTED,
                    "Generated-only or unsupported navigation is never inspected",
                )
                continue
            if not self._has_live_web_address(entry.facts):
                record(
                    InspectionOutcome.NOT_ATTEMPTED,
                    "No live A/AAAA web address available",
                )
                continue
            if attempted >= self._max_inspections:
                record(
                    InspectionOutcome.BUDGET_EXHAUSTED,
                    "Inspection budget exhausted before this candidate was checked",
                )
                continue

            try:
                fixtures = load_inspection_fixture()
            except FixturePolicyError as exc:
                message = f"Navigation blocked by inspection policy: {exc}"
                schema = self._failed_schema(canonical, url_display, message, http_status)
                results[canonical] = schema
                attempted += 1
                record(
                    InspectionOutcome.POLICY_BLOCKED,
                    "Controlled inspection fixture rejected",
                    schema=schema, requested=url_display, errors=(message,),
                )
                continue

            target, fixture_domain = self._resolve_target(
                canonical, identity.canonical_hostname or canonical, context, fixtures
            )
            if target is None:
                record(
                    InspectionOutcome.NOT_ATTEMPTED,
                    "Unsupported navigation target",
                )
                continue

            # Destination policy is enforced by BrowserService.inspect before
            # it touches Playwright, and again on every redirect and final URL.
            # Controlled fixtures are exempt only for their exact mapped origin.
            inspect_kwargs: dict[str, Any] = {"brand": brand}
            if fixture_domain is not None:
                inspect_kwargs["fixture_domain"] = fixture_domain
            attempted += 1
            try:
                nav = await self._browser.inspect(target, **inspect_kwargs)
            except NavigationBlocked as exc:
                message = f"Navigation blocked by destination policy: {exc}"
                schema = self._failed_schema(canonical, url_display, message, http_status)
                results[canonical] = schema
                record(
                    InspectionOutcome.POLICY_BLOCKED, str(exc),
                    schema=schema, requested=target, errors=(message,),
                )
                continue
            except NavigationTimeout as exc:
                message = f"{exc} (website state remains unknown)"
                schema = self._failed_schema(canonical, url_display, message, http_status)
                results[canonical] = schema
                record(
                    InspectionOutcome.NAVIGATION_TIMEOUT, str(exc),
                    schema=schema, requested=target, errors=(message,),
                )
                continue
            except ConnectionFailure as exc:
                message = f"Connection failure: {exc} (website state remains unknown)"
                schema = self._failed_schema(canonical, url_display, message, http_status)
                results[canonical] = schema
                record(
                    InspectionOutcome.CONNECTION_FAILURE, str(exc),
                    schema=schema, requested=target, errors=(message,),
                )
                continue
            except Exception as exc:  # noqa: BLE001 - never let one failure kill a scan
                message = f"Browser failure: {exc} (website state remains unknown)"
                schema = self._failed_schema(canonical, url_display, message, http_status)
                results[canonical] = schema
                record(
                    InspectionOutcome.BROWSER_FAILURE, str(exc),
                    schema=schema, requested=target, errors=(message,),
                )
                continue

            nav_status = getattr(nav, "http_status", None)
            if nav_status is None:
                nav_status = http_status
            schema = navigation_result_to_schema(nav, brand=brand)
            schema.domain = canonical
            schema.url = url_display
            if nav_status is not None:
                schema.metadata["http_status"] = str(nav_status)
            outcome = self._classify(nav, nav_status)
            if outcome is InspectionOutcome.PARTIAL_EXTRACTION:
                schema.errors.append(
                    "Partial extraction: some evidence could not be collected"
                )
            nav_errors = (
                tuple(str(e) for e in (nav.errors.value or []))
                if self._observed(nav.errors)
                else ()
            )
            results[canonical] = schema
            record(
                outcome,
                requested=target,
                final=schema.final_url,
                schema=schema,
                errors=nav_errors,
                status=nav_status,
            )

        return results


def create_inspection_orchestrator(
    config: InspectionConfig | None = None,
    max_inspections: int = 20,
    *,
    browser_service: BrowserService | None = None,
    enabled: bool = True,
) -> InspectionOrchestrator:
    """Factory for an ``InspectionOrchestrator``.

    When ``browser_service`` is supplied (the lifespan-owned global service),
    the orchestrator shares its screenshot registry and does not stop it.
    When omitted, the previous lazy private-service behaviour is preserved.
    """
    owns_browser = browser_service is None
    browser = browser_service or BrowserService(config=config or InspectionConfig())
    orchestrator = InspectionOrchestrator(
        browser_service=browser, max_inspections=max_inspections, enabled=enabled
    )
    orchestrator._owns_browser = owns_browser
    return orchestrator
