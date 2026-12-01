"""Deterministic offline replay of controlled, sanitized JSON responses.

No network, no credentials, no database, no wall-clock timestamps. Fixtures are
read from a fixed directory inside the test tree; a credential-bearing URL, a
key or a personal WHOIS field in a fixture is stripped before validation.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .client import (
    MAX_PAGES,
    TransportRequest,
    TransportResponse,
    WhoisFreaksClient,
)
from .ledger import CreditLedger, DEFAULT_EXPERIMENT_CEILING
from .schema import (
    MAX_PAYLOAD_BYTES,
    ProvenanceRecord,
    sanitize_payload,
    sanitize_text,
)

POLICY_VERSION = "wf-experimental-replay-v1"
PRODUCTION_EQUIVALENT = False
FIXTURES_DIR = Path(__file__).resolve().parents[3] / "tests" / "providers" / "fixtures"
DEFAULT_FIXTURE_MAP: dict[tuple[str, int], str] = {
    ("nrd_sample", 1): "nrd_sample_ok.json",
    ("domain_available", 1): "domain_available_ok.json",
    ("domain_whois", 1): "domain_whois_ok.json",
    ("domain_bulk", 1): "domain_bulk_page_1.json",
    ("domain_bulk", 2): "domain_bulk_page_2.json",
}


class ReplayError(ValueError):
    """Invalid replay input; messages are sanitized."""


@dataclass(frozen=True, slots=True)
class ReplayResponse:
    fixture: str
    status_code: int
    payload: dict[str, Any]
    headers: dict[str, str]
    discarded_fields: int
    collected_at: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "fixture": self.fixture,
            "status_code": self.status_code,
            "payload": dict(self.payload),
            "headers": dict(self.headers),
            "discarded_fields": self.discarded_fields,
            "collected_at": self.collected_at,
        }


def load_replay_response(
    fixture_name: str, *, fixtures_dir: Path | None = None
) -> ReplayResponse:
    """Load and sanitize one controlled fixture. Never performs I/O off disk."""
    name = str(fixture_name)
    if not name.endswith(".json") or "/" in name or "\\" in name or ".." in name:
        raise ReplayError("invalid replay fixture name")
    directory = Path(fixtures_dir) if fixtures_dir is not None else FIXTURES_DIR
    path = directory / name
    try:
        if path.stat().st_size > MAX_PAYLOAD_BYTES:
            raise ReplayError("replay fixture exceeds the byte cap")
        raw = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise ReplayError(f"cannot read replay fixture: {type(exc).__name__}") from None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise ReplayError("replay fixture is not valid JSON") from None
    if not isinstance(data, dict):
        raise ReplayError("replay fixture must be a JSON object")

    meta = data.get("_replay", {})
    if not isinstance(meta, Mapping):
        raise ReplayError("replay metadata must be an object")
    status = meta.get("status_code", 200)
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise ReplayError("invalid replay status code")
    collected_at = meta.get("collected_at")
    if collected_at is not None and not isinstance(collected_at, str):
        raise ReplayError("invalid replay collection time")
    raw_headers = meta.get("headers", {})
    if not isinstance(raw_headers, Mapping):
        raise ReplayError("replay headers must be an object")
    headers = {str(k): sanitize_text(v) for k, v in raw_headers.items()}

    body = {key: value for key, value in data.items() if key != "_replay"}
    clean, discarded = sanitize_payload(body)
    if not isinstance(clean, dict):  # pragma: no cover - sanitize_payload preserves objects
        raise ReplayError("sanitized replay payload must be an object")
    return ReplayResponse(
        fixture=name,
        status_code=status,
        payload=clean,
        headers=headers,
        discarded_fields=discarded,
        collected_at=collected_at,
    )


class ReplayTransport:
    """Deterministic transport: maps (endpoint, page) to a local fixture file."""

    def __init__(
        self,
        mapping: Mapping[tuple[str, int], str] | None = None,
        *,
        fixtures_dir: Path | None = None,
    ) -> None:
        self._mapping = dict(DEFAULT_FIXTURE_MAP if mapping is None else mapping)
        self._fixtures_dir = fixtures_dir
        self.requests: list[dict[str, Any]] = []

    def request(self, request: TransportRequest) -> TransportResponse:
        self.requests.append(request.safe_dict())
        fixture = self._mapping.get((request.endpoint, request.page))
        if fixture is None:
            missing = json.dumps(
                {"status": "error", "code": "NO_REPLAY_FIXTURE",
                 "message": "no controlled fixture for this endpoint/page"},
                sort_keys=True,
            ).encode("utf-8")
            return TransportResponse(404, missing, {})
        replay = load_replay_response(fixture, fixtures_dir=self._fixtures_dir)
        body = json.dumps(replay.payload, sort_keys=True).encode("utf-8")
        return TransportResponse(replay.status_code, body, replay.headers)


@dataclass(frozen=True, slots=True)
class ReplayReport:
    endpoint: str
    pages: tuple[int, ...]
    records: tuple[dict[str, Any], ...]
    cost_total: int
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
            "network": "none",
            "mode": "offline_replay",
            "endpoint": self.endpoint,
            "pages": list(self.pages),
            "records": [dict(record) for record in self.records],
            "cost_total": self.cost_total,
            "provenance": [item.as_dict() for item in self.provenance],
            "ledger": dict(self.ledger),
            "client": dict(self.client),
        }


def run_replay(
    *,
    endpoint: str = "nrd_sample",
    fixture_pages: Mapping[int, str],
    starting_balance: int = 0,
    experiment_ceiling: int = DEFAULT_EXPERIMENT_CEILING,
    owner_authorization: str | None = None,
    fixtures_dir: Path | None = None,
    params: Mapping[str, Any] | None = None,
) -> ReplayReport:
    """Replay explicit pages from fixtures with a frozen clock — fully deterministic."""
    pages = tuple(sorted(fixture_pages))
    if not pages:
        raise ReplayError("at least one fixture page is required")
    if any(isinstance(page, bool) or not isinstance(page, int) or not 1 <= page <= MAX_PAGES for page in pages):
        raise ReplayError(f"page numbers must be between 1 and {MAX_PAGES}")
    mapping = {(endpoint, page): fixture_pages[page] for page in pages}
    ledger = CreditLedger(
        starting_balance,
        experiment_ceiling=experiment_ceiling,
        owner_authorization=owner_authorization,
        clock=lambda: 0.0,
    )
    transport = ReplayTransport(mapping, fixtures_dir=fixtures_dir)
    client = WhoisFreaksClient(
        ledger=ledger, api_key=None, transport=transport,
        clock=lambda: 0.0,
    )
    results = [client.fetch(endpoint, params=params, page=page) for page in pages]
    records = tuple(record for result in results for record in result.records)
    return ReplayReport(
        endpoint=endpoint,
        pages=pages,
        records=records,
        cost_total=sum(result.cost_charged for result in results),
        provenance=tuple(result.provenance for result in results),
        ledger=ledger.report().as_dict(),
        client=client.safe_report(),
    )


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "FIXTURES_DIR",
    "DEFAULT_FIXTURE_MAP", "ReplayError", "ReplayResponse", "ReplayTransport",
    "ReplayReport", "load_replay_response", "run_replay",
]
