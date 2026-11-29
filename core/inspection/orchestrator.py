"""Inspection orchestration service for PROTEUS.

This module is the dedicated orchestration layer for website inspection,
keeping ``app.py`` free of inspection-specific logic. It:

* Selects only eligible, prioritized candidates (live DNS, not allowlisted)
* Respects a configurable maximum number of inspections per scan
* Wraps each inspection in error handling so one failure cannot terminate
  the entire scan
* Returns ``InspectionResultSchema`` objects keyed by domain for downstream
  consumption by ``assess_domain()`` and the API response
"""

from __future__ import annotations

from typing import Any

from core.inspection.browser import BrowserService, navigation_result_to_schema
from core.inspection.models import InspectionConfig
from core.models import Finding
from core.schemas import InspectionResultSchema


class InspectionOrchestrator:
    """Orchestrates website inspections for prioritized scan findings.

    Designed as a standalone service so that ``app.py`` remains a thin
    HTTP orchestration layer. All inspection business logic lives here.
    """

    def __init__(
        self,
        browser_service: BrowserService,
        max_inspections: int = 20,
    ) -> None:
        self._browser = browser_service
        self._max_inspections = max_inspections

    @property
    def max_inspections(self) -> int:
        return self._max_inspections

    async def stop(self) -> None:
        """Stop the dedicated browser service if it was started."""
        await self._browser.stop()

    def _is_eligible(self, finding: Finding) -> bool:
        """A finding is eligible for inspection if it has live web infrastructure.

        Requires at least one A or AAAA record. MX-only domains (mail servers
        without web hosting) are not eligible, as they cannot serve a website
        for the browser to inspect.
        """
        facts = finding.facts
        if facts is None:
            return False
        return bool(facts.a_records or facts.aaaa_records)

    async def inspect_findings(
        self,
        findings: list[Finding],
        brand: str,
    ) -> dict[str, InspectionResultSchema]:
        """Inspect eligible, prioritized findings and return results keyed by domain.

        Only findings with live DNS infrastructure are inspected, and the
        total is capped by ``max_inspections``. Individual inspection
        failures are recorded as error evidence — they are never silently
        treated as safe or clean.

        Args:
            findings: Prioritized list of Finding objects (already sorted
                by risk score descending).
            brand: The brand being scanned, used for brand mention detection.

        Returns:
            A mapping of candidate domain -> InspectionResultSchema. Only
            domains that were actually inspected appear as keys.
        """
        results: dict[str, InspectionResultSchema] = {}
        inspected = 0

        for finding in findings:
            if inspected >= self._max_inspections:
                break
            if not self._is_eligible(finding):
                continue

            domain = finding.candidate.domain
            try:
                nav_result = await self._browser.inspect(
                    f"http://{domain}", brand=brand
                )
                schema = navigation_result_to_schema(nav_result, brand=brand)
                results[domain] = schema
                inspected += 1
            except Exception as exc:  # noqa: BLE001 - inspection failure must not kill scan
                # Record the failure as evidence — never interpret as safe
                from datetime import datetime, timezone

                results[domain] = InspectionResultSchema(
                    domain=domain,
                    url=f"http://{domain}",
                    final_url=f"http://{domain}",
                    title=None,
                    visible_text="",
                    metadata={},
                    brand_mentions=[],
                    images=[],
                    forms=[],
                    redirects=[],
                    screenshots={},
                    errors=[f"Inspection failed: {exc}"],
                    timestamp=datetime.now(timezone.utc),
                    inspection_duration_ms=0,
                )
                inspected += 1

        return results


def create_inspection_orchestrator(
    config: InspectionConfig | None = None,
    max_inspections: int = 20,
) -> InspectionOrchestrator:
    """Factory to create an InspectionOrchestrator with its own BrowserService.

    The BrowserService is started lazily on first ``inspect()`` call.
    Callers must ensure ``stop()`` is invoked during application shutdown.
    """
    browser = BrowserService(config=config or InspectionConfig())
    return InspectionOrchestrator(browser_service=browser, max_inspections=max_inspections)
