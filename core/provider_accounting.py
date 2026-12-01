"""DIE-07B durable provider accounting (synchronous SQLAlchemy).

Every billable provider call is admitted by a single database transaction that
checks the account-wide allowance and inserts the reservation through a narrow
SECURITY DEFINER function.  No live provider request, provider body, plaintext
key or registrant data is handled here.  Refunds require explicit, proven
CONFIRMED_UNCHARGED finalization; all other terminal states remain charged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_SYNC_DRIVERS = frozenset({"psycopg2", "psycopg", "pg8000"})
_SAFE_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_FORBIDDEN_PORTS = frozenset({5432, 55432})
_EXPECTED_DATABASE = "proteus"
_KNOWN_ROLES = frozenset({"proteus_app"})
_SECRET_ENV = "PROTEUS_PROVIDER_ACCOUNTING_SECRET"


class ProviderAccountingError(RuntimeError):
    """Fail-closed accounting error (bad URL, bad input or denied operation)."""


class ReservationStatus(str, Enum):
    RESERVED = "RESERVED"
    TRANSPORT_STARTED = "TRANSPORT_STARTED"
    SUCCESS = "SUCCESS"
    FAILED_UNCHARGED = "FAILED_UNCHARGED"
    UNCERTAIN = "UNCERTAIN"
    CANCELLED = "CANCELLED"
    CONFIRMED_UNCHARGED = "CONFIRMED_UNCHARGED"


@dataclass(frozen=True)
class QuotaConfig:
    """Conservative, owner-approved ceilings.  These may tighten but never
    loosen the database-owned defaults enforced by the definer."""

    whoisjson_minute_limit: int = 20
    whoisjson_monthly_limit: int = 1000
    ipinfo_minute_limit: int = 60
    ipinfo_daily_limit: int | None = None
    per_scan_cap: int = 20
    per_investigation_cap: int = 100
    ipinfo_per_scan_cap: int = 20
    whoisjson_per_scan_cap: int = 20
    organization_fairness_cap: int | None = None

    def __post_init__(self) -> None:
        for name, value, maximum in (
            ("whoisjson_minute_limit", self.whoisjson_minute_limit, 20),
            ("whoisjson_monthly_limit", self.whoisjson_monthly_limit, 1000),
            ("ipinfo_minute_limit", self.ipinfo_minute_limit, 60),
            ("per_scan_cap", self.per_scan_cap, 20),
            ("per_investigation_cap", self.per_investigation_cap, 100),
            ("ipinfo_per_scan_cap", self.ipinfo_per_scan_cap, 20),
            ("whoisjson_per_scan_cap", self.whoisjson_per_scan_cap, 20),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= maximum:
                raise ProviderAccountingError(f"invalid_quota_value:{name}")
        if self.ipinfo_daily_limit is not None and (
            not isinstance(self.ipinfo_daily_limit, int)
            or isinstance(self.ipinfo_daily_limit, bool)
            or not 1 <= self.ipinfo_daily_limit <= 100000
        ):
            raise ProviderAccountingError("invalid_quota_value:ipinfo_daily_limit")
        if self.organization_fairness_cap is not None and (
            not isinstance(self.organization_fairness_cap, int)
            or isinstance(self.organization_fairness_cap, bool)
            or not 1 <= self.organization_fairness_cap <= 1000
        ):
            raise ProviderAccountingError("invalid_quota_value:organization_fairness_cap")

    def limits_for(self, provider_id: str) -> dict[str, int]:
        normalized = _normalize_provider(provider_id)
        limits: dict[str, int] = {
            "per_scan": self.ipinfo_per_scan_cap if normalized == "ipinfo" else self.whoisjson_per_scan_cap,
            "per_investigation": self.per_investigation_cap,
        }
        if normalized == "whoisjson":
            limits["minute"] = self.whoisjson_minute_limit
            limits["monthly"] = self.whoisjson_monthly_limit
        else:
            limits["minute"] = self.ipinfo_minute_limit
            if self.ipinfo_daily_limit is not None:
                limits["daily"] = self.ipinfo_daily_limit
        if self.organization_fairness_cap is not None:
            limits["org_fairness"] = self.organization_fairness_cap
        return limits


@dataclass(frozen=True)
class Reservation:
    reservation_id: uuid.UUID | None
    provider_id: str
    capability: str
    organization_id: uuid.UUID | None
    investigation_id: uuid.UUID | None
    status: ReservationStatus
    reserved_at: datetime
    reason_code: str
    allowed: bool


def _normalize_provider(provider_id: str) -> str:
    value = str(provider_id or "").strip().lower()
    if value == "whoisjson":
        return "whoisjson"
    if value in {"ipinfo", "ipinfo_lite"}:
        return "ipinfo"
    raise ProviderAccountingError("unsupported_provider")


def _as_uuid(value: Any) -> uuid.UUID | None:
    if value is None or value == "":
        return None
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def _as_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _reservation(payload: Any) -> Reservation:
    if not isinstance(payload, dict) or payload.get("error"):
        raise ProviderAccountingError(
            str((payload or {}).get("error") or "invalid_accounting_response")
        )
    return Reservation(
        reservation_id=_as_uuid(payload.get("reservation_id")),
        provider_id=str(payload.get("provider_id") or ""),
        capability=str(payload.get("capability") or ""),
        organization_id=_as_uuid(payload.get("organization_id")),
        investigation_id=_as_uuid(payload.get("investigation_id")),
        status=ReservationStatus(str(payload["status"])),
        reserved_at=_as_datetime(payload["reserved_at"]),
        reason_code=str(payload.get("reason_code") or ""),
        allowed=bool(payload.get("allowed")),
    )


def _digest(value: str) -> str:
    secret = os.environ.get(_SECRET_ENV, "").strip().encode("utf-8")
    raw = value.encode("utf-8")
    return (hmac.new(secret, raw, hashlib.sha256) if secret else hashlib.sha256(raw)).hexdigest()


def _key_digest(value: str) -> str:
    if not isinstance(value, str) or not 8 <= len(value) <= 256:
        raise ProviderAccountingError("invalid_request_key")
    return hashlib.sha256(b"die07b-request-key\x00" + value.encode("utf-8")).hexdigest()


def validate_database_url(database_url: str) -> str:
    """db_safety-equivalent static validation for a synchronous app-role URL.

    External/shared endpoints, protected ports, async drivers and non-app
    roles are refused.  Nothing is printed or logged, and no owner ``.env``
    credential is ever read.
    """
    if not isinstance(database_url, str) or not database_url.strip():
        raise ProviderAccountingError("missing_database_url")
    if any(name.startswith("NEON_") and str(value).strip() for name, value in os.environ.items()):
        raise ProviderAccountingError("external_neon_configuration_present")
    try:
        url = make_url(database_url.strip())
    except Exception as exc:  # noqa: BLE001 - never echo the URL or its password
        raise ProviderAccountingError("malformed_database_url") from exc
    driver = (url.drivername or "").lower()
    if driver.startswith("postgresql+"):
        backend = driver.split("+", 1)[1]
    elif driver == "postgresql":
        backend = "psycopg2"
    else:
        raise ProviderAccountingError("non_postgresql_database_url")
    if backend not in _SYNC_DRIVERS:
        raise ProviderAccountingError("async_or_unsupported_driver_rejected")
    host = (url.host or "").lower()
    if host.endswith(".neon.tech"):
        raise ProviderAccountingError("shared_neon_endpoint_rejected")
    if host not in _SAFE_HOSTS:
        raise ProviderAccountingError("external_database_host_rejected")
    if url.port in _FORBIDDEN_PORTS or url.port is None:
        raise ProviderAccountingError("non_disposable_port_rejected")
    if url.database != _EXPECTED_DATABASE:
        raise ProviderAccountingError("unexpected_database_name")
    if (url.username or "") not in _KNOWN_ROLES:
        raise ProviderAccountingError("unexpected_database_role")
    return database_url.strip()


class ProviderAccountant:
    """Synchronous accounting facade.  Adapters call it from worker threads."""

    def __init__(
        self, database_url: str, *, config: QuotaConfig | None = None
    ) -> None:
        self._url = validate_database_url(database_url)
        self._config = config or QuotaConfig()
        if not isinstance(self._config, QuotaConfig):
            raise ProviderAccountingError("invalid_quota_config")
        self._engine: Engine = create_engine(self._url, pool_pre_ping=True)
        self._organization_id: uuid.UUID | None = None

    def set_organization_context(
        self, organization_id: uuid.UUID | str | None
    ) -> None:
        """Bind this accountant instance to one tenant for report/finalize."""
        self._organization_id = _as_uuid(organization_id)

    @staticmethod
    def _context(conn: Any, organization_id: uuid.UUID | None) -> None:
        conn.execute(
            text("SELECT set_config('app.current_organization_id', :org, true)"),
            {"org": str(organization_id) if organization_id is not None else ""},
        )

    def reserve(
        self,
        *,
        provider_id: str,
        capability: str,
        organization_id: uuid.UUID | str | None = None,
        investigation_id: uuid.UUID | str | None = None,
        request_key: str | None = None,
        now: datetime | None = None,
        cache_hit: bool = False,
    ) -> Reservation:
        limits = self._config.limits_for(provider_id)
        org = _as_uuid(organization_id if organization_id is not None else self._organization_id)
        investigation = _as_uuid(investigation_id)
        key_hash = _key_digest(request_key) if request_key is not None else None
        if not isinstance(capability, str) or not capability.strip():
            raise ProviderAccountingError("invalid_capability")
        if now is not None:
            if isinstance(now, (int, float)) and not isinstance(now, bool):
                try:
                    now = datetime.fromtimestamp(now, timezone.utc)
                except (OverflowError, OSError, ValueError) as exc:
                    raise ProviderAccountingError("invalid_now") from exc
            elif isinstance(now, str):
                try:
                    now = datetime.fromisoformat(now.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ProviderAccountingError("invalid_now") from exc
            elif not isinstance(now, datetime):
                raise ProviderAccountingError("invalid_now")
        with self._engine.begin() as conn:
            self._context(conn, org)
            payload = conn.execute(
                text(
                    "SELECT public.reserve_provider_accounting("
                    ":provider, :capability, :organization, :investigation, "
                    ":key_hash, :cache_hit, :now, CAST(:limits AS jsonb))"
                ),
                {
                    "provider": _normalize_provider(provider_id),
                    "capability": capability.strip().lower(),
                    "organization": str(org) if org is not None else None,
                    "investigation": str(investigation) if investigation is not None else None,
                    "key_hash": key_hash,
                    "cache_hit": bool(cache_hit),
                    "now": now,
                    "limits": json.dumps(limits),
                },
            ).scalar_one()
        return _reservation(payload)

    def finalize(
        self,
        reservation_id: uuid.UUID | str,
        *,
        status: ReservationStatus | str,
        provider_remaining: int | None = None,
        uncertainty: bool = False,
        transport_started: bool = False,
        proof: str | None = None,
    ) -> Reservation:
        try:
            value = status if isinstance(status, ReservationStatus) else ReservationStatus(str(status))
        except ValueError as exc:
            raise ProviderAccountingError("invalid_finalize_status") from exc
        if uncertainty:
            value = ReservationStatus.UNCERTAIN
        if provider_remaining is not None and (
            not isinstance(provider_remaining, int)
            or isinstance(provider_remaining, bool)
        ):
            raise ProviderAccountingError("invalid_provider_remaining")
        proof_digest = _digest(proof) if proof is not None else None
        if proof_digest is not None and not _DIGEST_RE.match(proof_digest):
            raise ProviderAccountingError("invalid_proof")
        with self._engine.begin() as conn:
            self._context(conn, self._organization_id)
            payload = conn.execute(
                text(
                    "SELECT public.finalize_provider_accounting("
                    ":id, :status, :remaining, :uncertainty, :transport, :proof)"
                ),
                {
                    "id": str(_as_uuid(reservation_id) or ""),
                    "status": value.value,
                    "remaining": provider_remaining,
                    "uncertainty": bool(uncertainty),
                    "transport": bool(transport_started),
                    "proof": proof_digest,
                },
            ).scalar_one()
        return _reservation(payload)

    def report(self, *, provider_id: str | None = None) -> dict[str, Any]:
        provider = _normalize_provider(provider_id) if provider_id is not None else None
        with self._engine.begin() as conn:
            self._context(conn, self._organization_id)
            payload = conn.execute(
                text("SELECT public.provider_accounting_report(:provider, :organization)"),
                {
                    "provider": provider,
                    "organization": (
                        str(self._organization_id)
                        if self._organization_id is not None else None
                    ),
                },
            ).scalar_one()
        if not isinstance(payload, dict) or payload.get("error"):
            raise ProviderAccountingError(
                str((payload or {}).get("error") or "invalid_accounting_report")
            )
        return payload

    def close(self) -> None:
        self._engine.dispose()
