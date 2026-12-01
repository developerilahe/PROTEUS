"""Fail-closed offline boundary for benchmark execution (DIE-02)."""
from __future__ import annotations

import contextlib
import os
import socket
from typing import Iterator


class OfflineViolation(RuntimeError):
    pass


def _blocked(*args, **kwargs) -> None:
    raise OfflineViolation("benchmark execution must not open network connections")


@contextlib.contextmanager
def offline_boundary(*, allow_local: bool = False) -> Iterator[None]:
    """Block outbound sockets and reject database/NEON configuration."""
    forbidden = sorted(
        name for name, value in os.environ.items()
        if name.startswith("NEON_") and value.strip()
    )
    if forbidden:
        raise OfflineViolation("external database configuration present: " + ",".join(forbidden))
    for name in (
        "PROTEUS_DATABASE_URL", "PROTEUS_MIGRATION_DATABASE_URL",
        "PROTEUS_TEST_DATABASE_URL", "PROTEUS_TEST_MIGRATION_DATABASE_URL",
    ):
        if os.environ.get(name, "").strip():
            raise OfflineViolation(f"database configuration present: {name}")

    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked  # type: ignore[assignment]
    socket.create_connection = _blocked  # type: ignore[assignment]
    try:
        yield
    finally:
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]


def assert_no_live_collection() -> None:
    """Explicit opt-out guard for suites that must never call providers."""
    if os.environ.get("PROTEUS_EVALUATION_ALLOW_LIVE", "").strip():
        raise OfflineViolation("live evaluation is not authorized in this checkpoint")
