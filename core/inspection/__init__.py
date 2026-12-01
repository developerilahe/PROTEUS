"""Secure website inspection infrastructure for PROTEUS.

This package provides the Playwright-based browser automation foundation
for inspecting candidate lookalike domains. It is intentionally focused on
secure infrastructure only: browser lifecycle, isolated contexts, SSRF
protection, timeouts, download blocking, and concurrency limits.

Visual logo matching, ML-based image analysis, and dashboard integration
are intentionally out of scope for this phase.
"""

from __future__ import annotations

from .browser import BrowserService, InspectionError, NavigationBlocked, navigation_result_to_schema
from .models import (
    EvidenceItem,
    EvidenceStatus,
    InspectionConfig,
    NavigationResult,
)
from .network import is_destination_allowed, validate_url_scheme
from .orchestrator import InspectionOrchestrator, create_inspection_orchestrator

__all__ = [
    "BrowserService",
    "EvidenceItem",
    "EvidenceStatus",
    "InspectionConfig",
    "InspectionError",
    "InspectionOrchestrator",
    "NavigationBlocked",
    "NavigationResult",
    "is_destination_allowed",
    "navigation_result_to_schema",
    "validate_url_scheme",
    "create_inspection_orchestrator",
]
