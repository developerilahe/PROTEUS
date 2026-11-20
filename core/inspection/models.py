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


@dataclass(frozen=True)
class InspectionConfig:
    """Configuration for a single website inspection.

    All timeouts are in seconds unless noted. Concurrency limits apply to
    the shared browser service across all simultaneous inspections.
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


@dataclass(frozen=True)
class NavigationResult:
    """Internal result of a navigation attempt before conversion to a schema.

    This is not an API contract; callers are expected to convert it into
    ``core.schemas.InspectionResultSchema`` or a domain-specific structure.

    Every top-level observation carries an ``EvidenceItem`` so that
    callers can distinguish between "successfully collected", "checked but
    absent", "could not check", and "collection failed".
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
