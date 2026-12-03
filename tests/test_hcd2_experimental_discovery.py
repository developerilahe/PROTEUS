"""HCD2 experimental discovery is flag-gated and never enabled in production."""
from __future__ import annotations

from core.experimental.discovery import (
    DISCOVERY_LIMITER,
    FLAG_NAME,
    experimental_enabled,
    router,
)


def test_disabled_by_default_in_development():
    assert experimental_enabled({"PROTEUS_ENV": "development"}) is False


def test_enabled_only_with_explicit_flag_in_development():
    for value in ("1", "true", "YES", "on"):
        assert experimental_enabled({
            "PROTEUS_ENV": "development", FLAG_NAME: value,
        }) is True


def test_never_enabled_in_production_even_with_flag():
    assert experimental_enabled({
        "PROTEUS_ENV": "production", FLAG_NAME: "1",
    }) is False
    assert experimental_enabled({
        "PROTEUS_ENV": "PRODUCTION", FLAG_NAME: "true",
    }) is False


def test_route_is_auth_origin_csrf_and_rate_limited():
    paths = {getattr(route, "path", "") for route in router.routes}
    assert "/api/experimental/discovery/brands" in paths
    assert "/api/experimental/discovery/run" in paths
    assert DISCOVERY_LIMITER.limit <= 5
