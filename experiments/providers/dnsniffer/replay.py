"""Deterministic offline replay of controlled DNSniffer-shaped responses.

No network, no credentials, no database and no wall-clock timestamps. Fixtures
are supplied in memory by the caller (tests) or read from an explicitly supplied
directory; a secret-shaped value or key-bearing URL is stripped before use.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .client import (
    MAX_PAGES,
    MAX_PAYLOAD_BYTES,
    DnsnifferClient,
    ProvenanceRecord,
    RequestLedger,
    TransportRequest,
    TransportResponse,
    sanitize_payload,
    sanitize_text,
)

POLICY_VERSION = "dnsniffer-experimental-replay-v1"
PRODUCTION_EQUIVALENT = False


class ReplayError(ValueError):
    """Invalid replay input; messages are sanitized."""


@dataclass(frozen=True, slots=True)
class ReplayFixture:
    """One controlled response; never a live provider response."""

    payload: dict[str, Any]
    status_code: int = 200
    headers: Mapping[str, str] | None = None
    collected_at: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.payload, dict):
            raise ReplayError("replay payload must be an object")
        if isinstance(self.status_code, bool) or not isinstance(self.status_code, int) or not 100 <= self.status_code <= 599:
            raise ReplayError("invalid replay status code")
        if self.collected_at is not None and not isinstance(self.collected_at, str):
            raise ReplayError("invalid replay collection time")

    def as_dict(self) -> dict[str, Any]:
        return {
            "payload": dict(self.payload),
            "status_code": self.status_code,
            "headers": dict(self.headers or {}),
            "collected_at": self.collected_at,
        }


def sanitize_fixture(fixture: ReplayFixture) -> ReplayFixture:
    """Strip credentials and credential-shaped URLs before validation."""
    clean, _ = sanitize_payload(fixture.payload)
    if not isinstance(clean, dict):  # pragma: no cover - sanitizer preserves objects
        raise ReplayError("sanitized replay payload must be an object")
    headers = {str(k): sanitize_text(v) for k, v in (fixture.headers or {}).items()}
    return ReplayFixture(clean, fixture.status_code, headers, fixture.collected_at)


class ReplayTransport:
    """Deterministic transport: maps (endpoint, page) to a local fixture."""

    def __init__(
        self,
        fixtures: Mapping[tuple[str, int], ReplayFixture] | None = None,
        *,
        fixture_dir: Path | None = None,
    ) -> None:
        self._fixtures = dict(fixtures or {})
        self._fixture_dir = Path(fixture_dir) if fixture_dir is not None else None
        self.requests: list[dict[str, Any]] = []

    def request(self, request: TransportRequest) -> TransportResponse:
        self.requests.append(request.safe_dict())
        fixture = self._fixtures.get((request.endpoint, request.page))
        if fixture is None and self._fixture_dir is not None:
            fixture = load_fixture(f"{request.endpoint}_{request.page}.json", self._fixture_dir)
        if fixture is None:
            missing = {
                "error": {"code": "no_replay_fixture", "message": "no controlled fixture for endpoint/page"}
            }
            return TransportResponse(404, json.dumps(missing, sort_keys=True).encode("utf-8"), {})
        fixture = sanitize_fixture(fixture)
        body = json.dumps(fixture.payload, sort_keys=True).encode("utf-8")
        headers = {str(k).lower(): str(v) for k, v in (fixture.headers or {}).items()}
        if fixture.collected_at is not None:
            headers["date"] = fixture.collected_at
        return TransportResponse(fixture.status_code, body, headers)


def load_fixture(name: str, fixture_dir: Path) -> ReplayFixture:
    """Load one JSON fixture from an explicit directory; never performs I/O off disk."""
    if not name.endswith(".json") or "/" in name or "\\" in name or ".." in name:
        raise ReplayError("invalid replay fixture name")
    path = Path(fixture_dir) / name
    try:
        if path.stat().st_size > MAX_PAYLOAD_BYTES:
            raise ReplayError("replay fixture exceeds the byte cap")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise ReplayError(f"cannot read replay fixture: {type(exc).__name__}") from None
    if not isinstance(data, dict) or "payload" not in data:
        raise ReplayError("replay fixture must be an object with a payload")
    meta = data.get("_replay", {})
    meta = meta if isinstance(meta, Mapping) else {}
    return ReplayFixture(
        payload=data["payload"],
        status_code=int(meta.get("status_code", 200)),
        headers=meta.get("headers", {}),
        collected_at=meta.get("collected_at"),
    )


@dataclass(frozen=True, slots=True)
class ReplayReport:
    endpoint: str
    pages: tuple[int, ...]
    records: tuple[dict[str, Any], ...]
    requests_total: int
    provenance: tuple[ProvenanceRecord, ...]
    ledger: dict[str, Any]
    client: dict[str, Any]

    @property
    def production_equivalent(self) -> bool:
        return PRODUCTION_EQUIVALENT

    def as_dict(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "network": "none", "mode": "offline_replay",
            "endpoint": self.endpoint, "pages": list(self.pages),
            "records": [dict(record) for record in self.records],
            "requests_total": self.requests_total,
            "provenance": [item.as_dict() for item in self.provenance],
            "ledger": dict(self.ledger), "client": dict(self.client),
        }


def run_replay(
    *, endpoint: str, fixtures: Mapping[int, ReplayFixture],
    params: Mapping[str, Any] | None = None, ceiling: int = MAX_PAGES,
) -> ReplayReport:
    """Replay explicit pages with a frozen clock; fully deterministic."""
    pages = tuple(sorted(fixtures))
    if not pages:
        raise ReplayError("at least one fixture page is required")
    if any(isinstance(page, bool) or not isinstance(page, int) or not 1 <= page <= MAX_PAGES for page in pages):
        raise ReplayError(f"page numbers must be between 1 and {MAX_PAGES}")
    mapping = {(endpoint, page): fixtures[page] for page in pages}
    ledger = RequestLedger(ceiling=ceiling, clock=lambda: 0.0)
    transport = ReplayTransport(mapping)
    client = DnsnifferClient(ledger=ledger, transport=transport, clock=lambda: 0.0)
    results = [client.fetch(endpoint, params=params, page=page) for page in pages]
    records = tuple(record for result in results for record in result.records)
    return ReplayReport(
        endpoint=endpoint, pages=pages, records=records,
        requests_total=sum(result.cost_requests for result in results),
        provenance=tuple(result.provenance for result in results),
        ledger=ledger.report(), client=client.safe_report(),
    )


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "ReplayError", "ReplayFixture",
    "sanitize_fixture", "ReplayTransport", "load_fixture", "ReplayReport",
    "run_replay",
]
