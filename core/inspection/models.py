"""Internal configuration models for the website inspection service.

These models are internal to the inspection subsystem and do not duplicate
the API contracts defined in ``core/schemas.py`` (e.g. ``InspectionResultSchema``,
``FormEvidenceSchema``, ``RedirectHopSchema``, ``ScreenshotRefSchema``).
"""

from __future__ import annotations

from dataclasses import dataclass, field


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

    # Additional Chromium launch arguments beyond the secure defaults.
    extra_launch_args: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class NavigationResult:
    """Internal result of a navigation attempt before conversion to a schema.

    This is not an API contract; callers are expected to convert it into
    ``core.schemas.InspectionResultSchema`` or a domain-specific structure.
    """

    url: str
    final_url: str
    title: str | None
    visible_text: str
    metadata: dict[str, str]
    brand_mentions: tuple[str, ...]
    forms: tuple[dict, ...]
    redirects: tuple[dict, ...]
    screenshots: dict[str, dict]
    errors: tuple[str, ...]
    duration_ms: int
    blocked: bool = False
    block_reason: str | None = None
