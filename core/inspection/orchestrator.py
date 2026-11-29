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

import hashlib
from dataclasses import dataclass, field, fields, is_dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

# DIE-08 visual engine is optional and opt-in. Import defensively while the
# engine is authored: an import failure never fabricates a visual result and
# never fails an otherwise successful investigation.
try:
    from core.visual import ReferenceRegistry, VisualAnalyzer, VisualConfig

    _VISUAL_IMPORT_ERROR: str | None = None
except ImportError as exc:  # pragma: no cover - depends on optional module state
    ReferenceRegistry = None  # type: ignore[assignment]
    VisualAnalyzer = None  # type: ignore[assignment]
    VisualConfig = None  # type: ignore[assignment]
    _VISUAL_IMPORT_ERROR = str(exc)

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
from core.inspection.models import (
    EvidenceStatus,
    InspectionConfig,
    VisualMethodResult,
    VisualObservationSet,
)
from core.models import Candidate, DnsFacts, Finding
from core.schemas import InspectionResultSchema


_VISUAL_CONTEXT_PREFIX = "visual_"
_MAX_SCREENSHOT_BYTES = 8 * 1024 * 1024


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
        visual_enabled: bool = False,
        visual_config: Any | None = None,
        visual_reference_registry: Any | None = None,
        visual_analyzer: Any | None = None,
    ) -> None:
        self._browser = browser_service
        self._max_inspections = max_inspections
        self.enabled = enabled
        self._owns_browser = True
        self._last_attempts: dict[str, InspectionAttempt] = {}
        # DIE-08: every visual switch defaults to disabled. No new browser
        # service is created; the existing BrowserService lifecycle is reused.
        self._visual_enabled = bool(visual_enabled)
        self._visual_config = visual_config
        self._visual_registry = visual_reference_registry
        self._visual_analyzer = visual_analyzer
        self._visual_observations: dict[str, tuple[Any, ...]] = {}

    @property
    def max_inspections(self) -> int:
        return self._max_inspections

    @property
    def attempts(self) -> Mapping[str, InspectionAttempt]:
        """Outcomes from the most recent ``inspect_candidates`` call."""
        return self._last_attempts

    @property
    def visual_observations(self) -> Mapping[str, tuple[Any, ...]]:
        """DIE-08 observations from the most recent inspections, by URL/domain."""
        return self._visual_observations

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

    # ------------------------------------------------------------------
    # DIE-08: opt-in visual/behavioural analysis (additive, no scoring)
    # ------------------------------------------------------------------

    def _visual_enabled_for(self, context: Mapping[str, Any]) -> bool:
        return self._visual_enabled or self._flag(
            context, f"{_VISUAL_CONTEXT_PREFIX}enabled", False
        )

    @staticmethod
    def _tenant_id(context: Mapping[str, Any]) -> str | None:
        for key in ("visual_tenant_id", "tenant_id", "organization_id"):
            value = context.get(key)
            if isinstance(value, str) and value:
                return value
        return None

    def _build_visual_config(self, context: Mapping[str, Any]) -> Any | None:
        base = self._visual_config
        if base is None and VisualConfig is not None:
            try:
                base = VisualConfig()
            except Exception:  # noqa: BLE001 - optional engine failed to init
                return None
        if base is None:
            return None
        overrides: dict[str, bool] = {}
        explicit = context.get(f"{_VISUAL_CONTEXT_PREFIX}flags")
        if isinstance(explicit, Mapping):
            for name, value in explicit.items():
                if hasattr(base, str(name)):
                    overrides[str(name)] = self._flag({"value": value}, "value", False)
        if is_dataclass(base):
            for field_info in fields(base):
                name = field_info.name
                for key in (
                    f"{_VISUAL_CONTEXT_PREFIX}{name}",
                    name,
                ):
                    if key in context and key not in {"visual_enabled"}:
                        overrides[name] = self._flag(context, key, False)
                        break
        if not overrides:
            return base
        try:
            return replace(base, **overrides) if is_dataclass(base) else base
        except TypeError:
            return base

    def _select_visual_reference(
        self, context: Mapping[str, Any], brand: str | None, tenant_id: str | None
    ) -> Any | None:
        """Select a reference only from explicitly supplied, tenant-scoped state."""
        direct = context.get(f"{_VISUAL_CONTEXT_PREFIX}reference")
        if direct is not None:
            profile = direct
        else:
            registry = context.get(f"{_VISUAL_CONTEXT_PREFIX}reference_registry")
            if registry is None:
                registry = self._visual_registry
            if registry is None and ReferenceRegistry is not None:
                try:
                    registry = ReferenceRegistry()
                except Exception:  # noqa: BLE001
                    registry = None
                self._visual_registry = registry
            profile = None
            if registry is not None:
                if hasattr(registry, "select"):
                    try:
                        profile = registry.select(brand, tenant_id)
                    except TypeError:
                        profile = registry.select(brand)
                elif hasattr(registry, "get") and brand:
                    profile = registry.get(brand)
        if profile is None:
            return None
        profile_tenant = getattr(profile, "tenant_id", None)
        if profile_tenant is not None and profile_tenant != tenant_id:
            return None
        return profile

    def _screenshot_bytes(self, nav: Any) -> bytes | None:
        refs = nav.screenshots.value if getattr(nav.screenshots, "status", None) is EvidenceStatus.OBSERVED else {}
        if not isinstance(refs, dict):
            return None
        ref = refs.get("viewport") or next(
            (item for item in refs.values() if isinstance(item, dict)), None
        )
        if not isinstance(ref, dict):
            return None
        reference_id = ref.get("reference_id")
        if not isinstance(reference_id, str) or not reference_id:
            return None
        getter = getattr(self._browser, "get_screenshot_path", None)
        if not callable(getter):
            return None
        path = getter(reference_id)
        if not isinstance(path, Path) or not path.is_file():
            return None
        try:
            return path.read_bytes()[:_MAX_SCREENSHOT_BYTES]
        except OSError:
            return None

    @staticmethod
    def _visual_method_results(analysis: Any) -> tuple[VisualMethodResult, ...]:
        raw = getattr(analysis, "methods", {}) or {}
        items = raw.items() if isinstance(raw, Mapping) else (
            (getattr(item, "method", str(index)), item)
            for index, item in enumerate(raw)
        )
        results: list[VisualMethodResult] = []
        for name, method in items:
            details = dict(getattr(method, "details", {}) or {})
            parameters = {
                str(key)[:64]: str(value)[:128]
                for key, value in list(details.items())[:12]
                if isinstance(value, (str, int, float, bool)) or value is None
            }
            results.append(
                VisualMethodResult(
                    method=str(name),
                    status=str(getattr(method, "status", "UNAVAILABLE")),
                    outcome=str(getattr(method, "status", "UNAVAILABLE")),
                    value=dict(details),
                    algorithm_version=getattr(method, "version", None),
                    comparison_parameters=parameters,
                    reason=str(getattr(method, "reason", "") or "")[:256],
                )
            )
        return tuple(results)

    @staticmethod
    def _compare_favicons(
        favicons: list[dict[str, Any]], reference: Any
    ) -> list[dict[str, Any]]:
        """Describe favicon comparison outcomes; never assert impersonation.

        A framework default (a same-origin fallback with no declared icon) is
        never compared unless the approved reference explicitly supplies a
        favicon asset. Exact/approximate/different are comparison descriptions,
        not maliciousness claims.
        """
        assets = dict(getattr(reference, "asset_hashes", {}) or {}) if reference else {}
        expected_sha = str(assets.get("favicon_sha256") or "")
        if expected_sha.lower().startswith("sha256:"):
            expected_sha = expected_sha.split(":", 1)[1].strip().lower()
        expected_dhash = str(assets.get("favicon_dhash") or "")
        comparable = bool(expected_sha or expected_dhash)
        compared: list[dict[str, Any]] = []
        for favicon in favicons:
            item = dict(favicon)
            outcome = item.get("outcome")
            if not comparable or outcome != "observed" or (
                item.get("source") == "fallback"
                and not assets.get("favicon_explicitly_declared", True)
            ):
                item["comparison_outcome"] = "unavailable"
                compared.append(item)
                continue
            observed_sha = str(item.get("sha256") or "").lower()
            if expected_sha and observed_sha == expected_sha:
                item["comparison_outcome"] = "exact"
                compared.append(item)
                continue
            similarity = 0.0
            if expected_dhash and item.get("dhash"):
                try:
                    from core.visual.hashing import normalized_similarity, parse_hash

                    actual_bits = parse_hash(str(item["dhash"]), "dhash")
                    expected_bits = parse_hash(expected_dhash, "dhash")
                    if actual_bits is not None and expected_bits is not None:
                        similarity = normalized_similarity(actual_bits, expected_bits)
                except Exception:  # noqa: BLE001 - optional engine unavailable
                    similarity = 0.0
            item["comparison_outcome"] = (
                "approximate" if similarity >= 0.95 else "different"
            )
            item["comparison_similarity"] = round(similarity, 4)
            compared.append(item)
        return compared

    def _run_visual_analysis(
        self,
        nav: Any,
        *,
        key: str,
        canonical_url: str,
        brand: str | None,
        tenant_id: str | None,
        context: Mapping[str, Any],
    ) -> VisualObservationSet:
        """Run the opt-in engine and store additive evidence; never raise."""
        if not self._visual_enabled_for(context):
            return VisualObservationSet(
                canonical_url=canonical_url, source_group="", enabled=False
            )

        config = self._build_visual_config(context)
        reference = self._select_visual_reference(context, brand, tenant_id)
        reference_version = getattr(reference, "version", None)
        identity = getattr(nav, "inspection_started_at", 0.0)
        fallback_group = hashlib.sha256(
            f"{canonical_url}|{identity}".encode("utf-8")
        ).hexdigest()[:32]

        def unavailable(reason: str) -> VisualObservationSet:
            return VisualObservationSet(
                canonical_url=canonical_url,
                source_group=fallback_group,
                methods=(VisualMethodResult(
                    method="visual", status="UNAVAILABLE", outcome="UNAVAILABLE",
                    comparison_parameters={"reason": reason[:200]},
                ),),
                reference_version=reference_version,
                tenant_id=tenant_id,
                enabled=True,
                reason=reason[:200],
            )

        analyzer = self._visual_analyzer
        if analyzer is None and VisualAnalyzer is not None and config is not None:
            try:
                analyzer = VisualAnalyzer(config)
            except Exception as exc:  # noqa: BLE001
                return unavailable(f"visual analyzer unavailable: {exc}")
        if analyzer is None:
            return unavailable(
                _VISUAL_IMPORT_ERROR or "visual analyzer unavailable"
            )

        try:
            forms = nav.forms.value if self._observed(nav.forms) else []
            redirects = nav.redirects.value if self._observed(nav.redirects) else []
            html = nav.html.value if self._observed(nav.html) else None
            screenshot = self._screenshot_bytes(nav)
            now = datetime.now(timezone.utc)
            analysis = analyzer.analyze(
                screenshot_bytes=screenshot,
                reference=reference,
                html=html,
                forms=forms,
                redirects=redirects,
                canonical_url=canonical_url,
                now=now,
            )
            sha = str(getattr(analysis, "screenshot_sha256", None) or "")
            group = hashlib.sha256(
                f"{canonical_url}|{sha}|{now.isoformat()}".encode("utf-8")
            ).hexdigest()[:32]
            identity_data = getattr(analysis, "reference_identity", None)
            if isinstance(identity_data, Mapping):
                reference_version = identity_data.get("version") or reference_version
            generated = getattr(analysis, "generated_at", None)
            observed_at = (
                generated.isoformat() if isinstance(generated, datetime) else now.isoformat()
            )
            screenshots = nav.screenshots.value if isinstance(nav.screenshots.value, dict) else {}
            screenshot_ref = screenshots.get("viewport") or next(
                (item for item in screenshots.values() if isinstance(item, dict)), None
            )
            favicons = nav.favicons.value if isinstance(nav.favicons.value, list) else []
            favicon_compare = bool(
                getattr(config, "favicon", False)
                or getattr(config, "favicon_comparison_enabled", False)
            ) if config is not None else False
            compared_favicons = (
                self._compare_favicons(favicons, reference)
                if favicon_compare else favicons
            )
            return VisualObservationSet(
                canonical_url=canonical_url,
                source_group=group,
                methods=self._visual_method_results(analysis),
                reference_version=reference_version,
                algorithm_version=getattr(analysis, "engine_version", None),
                collected_at=now.isoformat(),
                observed_at=observed_at,
                screenshot_ref=screenshot_ref if isinstance(screenshot_ref, dict) else None,
                favicon_refs=tuple(f for f in compared_favicons if isinstance(f, dict)),
                tenant_id=tenant_id,
                enabled=True,
                uncertainty=tuple(
                    str(item)[:256]
                    for item in (getattr(analysis, "uncertainty", ()) or ())[:8]
                ),
            )
        except Exception as exc:  # noqa: BLE001 - fail closed to unavailable
            return unavailable(f"visual analysis failed: {exc}")

    def _store_visual_observations(
        self, key: str, visual_set: VisualObservationSet, domain: str
    ) -> tuple[Any, ...]:
        if not visual_set.enabled:
            return ()
        from core.intelligence.adapters import observations_from_visual

        try:
            observations = observations_from_visual(
                visual_set, domain=domain,
                collected_at=visual_set.collected_at,
                tenant_id=visual_set.tenant_id,
            )
        except Exception:  # noqa: BLE001 - evidence conversion must not fail a scan
            return ()
        self._visual_observations[key] = tuple(observations)
        return tuple(observations)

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
        self._visual_observations = {}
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
            visual_enabled = self._visual_enabled_for(context)
            if visual_enabled:
                visual_config = self._build_visual_config(context)
                tenant_id = self._tenant_id(context)
                reference = self._select_visual_reference(context, brand, tenant_id)
                inspect_kwargs["approved_domains"] = tuple(
                    getattr(reference, "official_domains", ()) or ()
                )
                inspect_kwargs["observe_favicons"] = bool(
                    getattr(visual_config, "favicon_comparison_enabled", False)
                    or getattr(visual_config, "favicon", False)
                )
                inspect_kwargs["capture_html"] = bool(
                    getattr(visual_config, "dom_comparison_enabled", False)
                    or getattr(visual_config, "dom_similarity", False)
                    or getattr(visual_config, "behavioral_analysis_enabled", False)
                    or getattr(visual_config, "behavioral", False)
                )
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

            if visual_enabled:
                canonical_url = schema.final_url or target
                visual_set = self._run_visual_analysis(
                    nav,
                    key=canonical,
                    canonical_url=canonical_url,
                    brand=brand,
                    tenant_id=self._tenant_id(context),
                    context=context,
                )
                observations = self._store_visual_observations(
                    canonical, visual_set, canonical
                )
                if canonical_url != canonical:
                    self._visual_observations[canonical_url] = observations

        return results


    async def inspect_url(
        self,
        url: str,
        brand: str | None = None,
        *,
        tenant_id: str | None = None,
        context: Mapping[str, Any] | None = None,
        fixture_domain: str | None = None,
    ) -> InspectionResultSchema:
        """Inspect one already-selected URL (URL-investigation entry point).

        Uses the same managed BrowserService, SSRF pre-flight and visual
        pipeline as domain investigations. Visual analysis is opt-in and
        additive; a missing reference yields unavailable observations rather
        than a failed URL investigation.
        """
        merged: dict[str, Any] = dict(context or {})
        if tenant_id is not None:
            merged.setdefault("tenant_id", tenant_id)
        if not self.enabled or not self._flag(merged, "inspection_enabled"):
            return self._failed_schema(urlsplit(url).hostname or "", url, "Inspection disabled")
        visual_enabled = self._visual_enabled_for(merged)
        inspect_kwargs: dict[str, Any] = {"brand": brand}
        if fixture_domain is not None:
            inspect_kwargs["fixture_domain"] = fixture_domain
        if visual_enabled:
            visual_config = self._build_visual_config(merged)
            reference = self._select_visual_reference(merged, brand, tenant_id)
            inspect_kwargs["approved_domains"] = tuple(
                getattr(reference, "official_domains", ()) or ()
            )
            inspect_kwargs["observe_favicons"] = bool(
                getattr(visual_config, "favicon_comparison_enabled", False)
                or getattr(visual_config, "favicon", False)
            )
            inspect_kwargs["capture_html"] = bool(
                getattr(visual_config, "dom_comparison_enabled", False)
                or getattr(visual_config, "dom_similarity", False)
                or getattr(visual_config, "behavioral_analysis_enabled", False)
                or getattr(visual_config, "behavioral", False)
            )
        nav = await self._browser.inspect(url, **inspect_kwargs)
        status = getattr(nav, "http_status", None)
        schema = navigation_result_to_schema(nav, brand=brand)
        schema.domain = urlsplit(url).hostname or schema.domain
        if status is not None:
            schema.metadata["http_status"] = str(status)
        if visual_enabled:
            visual_set = self._run_visual_analysis(
                nav,
                key=url,
                canonical_url=schema.final_url or url,
                brand=brand,
                tenant_id=tenant_id,
                context=merged,
            )
            self._store_visual_observations(url, visual_set, schema.domain)
        return schema


def create_inspection_orchestrator(
    config: InspectionConfig | None = None,
    max_inspections: int = 20,
    *,
    browser_service: BrowserService | None = None,
    enabled: bool = True,
    visual_enabled: bool = False,
    visual_config: Any | None = None,
    visual_reference_registry: Any | None = None,
    visual_analyzer: Any | None = None,
) -> InspectionOrchestrator:
    """Factory for an ``InspectionOrchestrator``.

    When ``browser_service`` is supplied (the lifespan-owned global service),
    the orchestrator shares its screenshot registry and does not stop it.
    When omitted, the previous lazy private-service behaviour is preserved.
    """
    owns_browser = browser_service is None
    browser = browser_service or BrowserService(config=config or InspectionConfig())
    orchestrator = InspectionOrchestrator(
        browser_service=browser, max_inspections=max_inspections, enabled=enabled,
        visual_enabled=visual_enabled, visual_config=visual_config,
        visual_reference_registry=visual_reference_registry,
        visual_analyzer=visual_analyzer,
    )
    orchestrator._owns_browser = owns_browser
    return orchestrator
