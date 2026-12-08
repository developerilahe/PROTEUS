"""Internal configuration and evidence models for the website inspection service.

These models are internal to the inspection subsystem and do not duplicate
the API contracts defined in ``core/schemas.py`` (e.g. ``InspectionResultSchema``,
``FormEvidenceSchema``, ``RedirectHopSchema``, ``ScreenshotRefSchema``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EvidenceStatus(str, Enum):
    """Status of an individual evidence observation.

    * ``observed`` — successfully collected from the target.
    * ``not_found`` — successfully checked; no matching evidence exists.
    * ``unavailable`` — could not be checked (feature not supported, etc.).
    * ``failed`` — collection attempted but errored.
    """

    OBSERVED = "observed"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"


@dataclass(frozen=True)
class EvidenceItem:
    """A single piece of extracted evidence with integrity metadata.

    Attributes:
        source: Where the evidence came from (e.g. "DOM", "HTTP response",
            "browser event", "network request").
        timestamp: Unix epoch seconds when the evidence was collected.
        status: Whether the evidence was observed, not found, unavailable,
            or failed.
        value: The extracted value (any JSON-serialisable type), or None
            when the status is not observed.
        error: Error message when status is ``failed`` or ``unavailable``.
    """

    source: str
    timestamp: float
    status: EvidenceStatus
    value: Any = None
    error: str | None = None


def _unavailable(source: str) -> EvidenceItem:
    """Additive default for observations not enabled in this inspection."""
    return EvidenceItem(source, 0.0, EvidenceStatus.UNAVAILABLE, None, "not collected")


@dataclass(frozen=True)
class VisualMethodResult:
    """Normalized per-method result from a visual analysis run.

    This is a local, provider-independent projection of ``core.visual``
    results. Every method keeps its own collection outcome and algorithm /
    reference lineage; a method that could not run stays ``unavailable``.
    """

    method: str
    status: str = "UNAVAILABLE"
    outcome: str = "UNAVAILABLE"
    value: dict[str, Any] = field(default_factory=dict)
    algorithm_version: str | None = None
    reference_version: str | None = None
    comparison_parameters: dict[str, Any] = field(default_factory=dict)
    transform_id: str | None = None
    derived_from: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class VisualObservationSet:
    """All normalized observations produced by one visual analysis act.

    ``source_group`` is shared by every method fed by the same screenshot, so
    downstream correlation can never count screenshot hash, DOM signature,
    OCR and logo results as four independent corroborations.
    """

    canonical_url: str
    source_group: str
    methods: tuple[VisualMethodResult, ...] = ()
    reference_version: str | None = None
    algorithm_version: str | None = None
    collected_at: str | None = None
    observed_at: str | None = None
    screenshot_ref: dict[str, Any] | None = None
    favicon_refs: tuple[dict[str, Any], ...] = ()
    tenant_id: str | None = None
    enabled: bool = False
    reason: str | None = None
    uncertainty: tuple[str, ...] = ()

    @property
    def ran(self) -> bool:
        return self.enabled and bool(self.methods) and self.reason is None


@dataclass(frozen=True)
class InspectionConfig:
    """Configuration for a single website inspection.

    All timeouts are in seconds unless noted. Concurrency limits apply to
    the shared browser service across all simultaneous inspections. Visual
    features are additive and all default to disabled.
    """

    # Maximum time allowed for a full page navigation (load event).
    navigation_timeout: float = 15.0

    # Maximum time allowed for DOM content extraction after navigation.
    extraction_timeout: float = 10.0

    # Maximum time allowed for screenshot capture.
    screenshot_timeout: float = 10.0

    # Maximum number of concurrent inspections across the browser service.
    max_concurrent_inspections: int = 3

    # Maximum number of redirect hops to follow before blocking.
    max_redirects: int = 5

    # Viewport width in pixels for screenshots and rendering.
    viewport_width: int = 1280

    # Viewport height in pixels for screenshots and rendering.
    viewport_height: int = 800

    # Whether to capture a viewport screenshot.
    capture_viewport_screenshot: bool = True

    # Whether to capture a full-page screenshot.
    capture_fullpage_screenshot: bool = False

    # Directory (relative to project root) where screenshots are stored.
    # Must be outside publicly served static directories.
    screenshot_dir: str = "data/screenshots"

    # Additional Chromium launch arguments beyond the secure defaults.
    extra_launch_args: tuple[str, ...] = field(default_factory=tuple)

    # --- Bounded page observation policy ---------------------------------
    # Number of DOM samples used to decide that rendering settled. The
    # policy is time-bounded and never waits for indefinite network idle.
    render_stability_samples: int = 2
    render_stability_interval_ms: int = 120
    render_stability_budget_ms: int = 600

    # Caps on passive event observations.
    max_event_observations: int = 20
    max_link_observations: int = 100

    # Bounded HTML capture used only when visual analysis is enabled.
    html_capture_bytes: int = 256 * 1024

    # Experimental bounded capture adds request-count enforcement. Transfer
    # and network isolation must additionally be enforced by its worker.
    max_requests: int = 100
    javascript_enabled: bool = True

    # --- Bounded favicon observation (disabled by default) ---------------
    observe_favicons: bool = False
    favicon_timeout: float = 2.0
    favicon_max_bytes: int = 256 * 1024
    favicon_max_count: int = 4


@dataclass(frozen=True)
class NavigationResult:
    """Internal result of a navigation attempt before conversion to a schema.

    This is not an API contract; callers are expected to convert it into
    ``core.schemas.InspectionResultSchema`` or a domain-specific structure.

    Every top-level observation carries an ``EvidenceItem`` so that
    callers can distinguish between "successfully collected", "checked but
    absent", "could not check", and "collection failed". The fields added
    for DIE-08 are additive and default to ``unavailable`` so all legacy
    constructors keep working.
    """

    url: str
    final_url: str
    title: EvidenceItem
    visible_text: EvidenceItem
    metadata: EvidenceItem
    brand_mentions: EvidenceItem
    forms: EvidenceItem
    redirects: EvidenceItem
    screenshots: EvidenceItem
    images: EvidenceItem
    errors: EvidenceItem
    duration_ms: int
    inspection_started_at: float
    blocked: bool = False
    block_reason: str | None = None

    # Main-document response and explicit navigation outcome. The HTTP
    # status is an observation, never a benignness or maliciousness verdict.
    main_document: EvidenceItem = field(
        default_factory=lambda: _unavailable("HTTP response")
    )
    navigation_outcome: EvidenceItem = field(
        default_factory=lambda: _unavailable("browser event")
    )
    render_completeness: EvidenceItem = field(
        default_factory=lambda: _unavailable("browser event")
    )
    page_errors: EvidenceItem = field(
        default_factory=lambda: _unavailable("browser event")
    )
    console_errors: EvidenceItem = field(
        default_factory=lambda: _unavailable("browser event")
    )
    failed_resources: EvidenceItem = field(
        default_factory=lambda: _unavailable("browser event")
    )
    links: EvidenceItem = field(default_factory=lambda: _unavailable("DOM"))
    favicons: EvidenceItem = field(
        default_factory=lambda: _unavailable("network request")
    )
    html: EvidenceItem = field(default_factory=lambda: _unavailable("DOM"))
