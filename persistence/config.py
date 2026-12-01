"""Configuration for CP4 persistence, retention, and execution leases."""
from __future__ import annotations

import os
from dataclasses import dataclass

PAYLOAD_VERSION = 1


class PersistenceConfigurationError(RuntimeError):
    pass


def _int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise PersistenceConfigurationError(f"{name} must be an integer") from exc
    if value < minimum or value > maximum:
        raise PersistenceConfigurationError(
            f"{name} must be between {minimum} and {maximum}"
        )
    return value


def _float(name: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise PersistenceConfigurationError(f"{name} must be a number") from exc
    if value < minimum or value > maximum:
        raise PersistenceConfigurationError(
            f"{name} must be between {minimum} and {maximum}"
        )
    return value


@dataclass(frozen=True)
class PersistenceSettings:
    lease_seconds: int
    progress_min_interval_seconds: float
    url_retention_days: int
    url_max_bytes: int
    cleanup_batch: int
    cleanup_interval_seconds: int

    @classmethod
    def from_env(cls) -> "PersistenceSettings":
        return cls(
            lease_seconds=_int("PROTEUS_SCAN_LEASE_SECONDS", 120, 10, 3600),
            progress_min_interval_seconds=_float(
                "PROTEUS_SCAN_PROGRESS_MIN_INTERVAL_SECONDS", 2.0, 0.5, 60.0
            ),
            url_retention_days=_int(
                "PROTEUS_URL_INSPECTION_RETENTION_DAYS", 180, 1, 3650
            ),
            url_max_bytes=_int(
                "PROTEUS_URL_INSPECTION_MAX_BYTES", 1_048_576, 1024, 8_388_608
            ),
            cleanup_batch=_int("PROTEUS_URL_INSPECTION_CLEANUP_BATCH", 500, 1, 1000),
            cleanup_interval_seconds=_int(
                "PROTEUS_URL_INSPECTION_CLEANUP_INTERVAL_SECONDS", 3600, 60, 86400
            ),
        )
