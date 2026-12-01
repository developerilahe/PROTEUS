"""Live DNS checks — opt-in only, excluded from the deterministic suite.

These tests require working external DNS and are skipped unless
``PROTEUS_LIVE_DNS=1`` is set. They are kept separate so that the main suite
never depends on the machine's resolver.
"""
from __future__ import annotations

import os

import pytest

from core.inspection.network import is_destination_allowed

pytestmark = [
    pytest.mark.live_dns,
    pytest.mark.skipif(
        os.environ.get("PROTEUS_LIVE_DNS") != "1",
        reason="live DNS; set PROTEUS_LIVE_DNS=1 to run",
    ),
]


def test_public_hostname_resolves_and_is_allowed() -> None:
    assert is_destination_allowed("http://example.com/") is True
