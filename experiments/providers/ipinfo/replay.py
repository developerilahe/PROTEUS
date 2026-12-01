"""Deterministic offline replay for IPinfo Lite (DIE-05B-R).

No network, no credential, no wall-clock dependency. Callers supply sanitized
Lite-shaped payloads in memory (or read sanitized snapshots from a directory
outside Git). A credential-bearing URL or key in a replay payload is discarded
before validation, never used as a target.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import LICENSE_REF, POLICY_VERSION, PRODUCTION_EQUIVALENT
from .client import (
    MAX_REQUESTS_PER_RUN,
    FetchResult,
    IpinfoClient,
    ProvenanceRecord,
    TransportRequest,
    TransportResponse,
    sanitize_text,
)

REPLAY_MODE = "offline_replay"
FROZEN_CLOCK = 1_000_000.0
_CREDENTIAL_KEYS = frozenset({
    "token", "api_key", "apikey", "authorization", "secret", "password",
})


class ReplayError(ValueError):
    """Invalid replay input; messages are sanitized."""


@dataclass(frozen=True, slots=True)
class ReplayReport:
    records: tuple[dict[str, Any], ...]
    provenance: tuple[dict[str, Any], ...]
    metadata: tuple[dict[str, Any], ...]
    client: dict[str, Any]

    @property
    def production_equivalent(self) -> bool:
        return PRODUCTION_EQUIVALENT

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "die05br-ipinfo-replay-v1",
            "policy_version": POLICY_VERSION,
            "mode": REPLAY_MODE,
            "network": "none",
            "credentials_loaded": False,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "license_ref": LICENSE_REF,
            "records": [dict(item) for item in self.records],
            "provenance": [dict(item) for item in self.provenance],
            "metadata": [dict(item) for item in self.metadata],
            "client": dict(self.client),
        }


class ReplayTransport:
    """Deterministic transport mapping an IP literal to a sanitized payload."""

    def __init__(
        self,
        responses: Mapping[str, Mapping[str, Any]],
        *,
        status_by_ip: Mapping[str, int] | None = None,
    ) -> None:
        self._responses = {str(ip): dict(payload) for ip, payload in responses.items()}
        self._status = dict(status_by_ip or {})
        self.requests: list[dict[str, Any]] = []

    def request(self, request: TransportRequest) -> TransportResponse:
        self.requests.append(request.safe_dict())
        payload = self._responses.get(request.ip)
        if payload is None:
            missing = json.dumps({"error": "NO_REPLAY_RESPONSE"}, sort_keys=True).encode("utf-8")
            return TransportResponse(404, missing, {})
        body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return TransportResponse(int(self._status.get(request.ip, 200)), body, {})


def sanitize_replay_payload(payload: Any) -> dict[str, Any]:
    """Drop replay control metadata, credentials and oversized values."""
    if not isinstance(payload, Mapping):
        raise ReplayError("replay payload must be an object")
    clean: dict[str, Any] = {}
    for key, value in payload.items():
        name = str(key)
        if name == "_replay" or name.startswith("_") or name.lower() in _CREDENTIAL_KEYS:
            continue
        if isinstance(value, str):
            if len(value) > 512:
                continue
            clean[name] = sanitize_text(value)
        elif isinstance(value, (int, float, bool)) or value is None:
            clean[name] = value
        else:
            continue
    return clean


def load_replay_responses_from_dir(directory: str | Path) -> dict[str, dict[str, Any]]:
    """Read sanitized snapshots from a directory outside Git keyed by IP."""
    path = Path(directory)
    if not path.is_dir():
        raise ReplayError("replay directory does not exist")
    responses: dict[str, dict[str, Any]] = {}
    for file in sorted(path.glob("*.json")):
        try:
            raw = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            raise ReplayError("replay snapshot is not valid JSON") from None
        meta = raw.get("_replay", {}) if isinstance(raw, Mapping) else {}
        if not isinstance(meta, Mapping):
            raise ReplayError("replay metadata must be an object")
        ip = str(meta.get("ip", ""))
        if not ip:
            raise ReplayError("replay snapshot has no IP in _replay metadata")
        responses[ip] = sanitize_replay_payload(raw)
    return responses


def run_replay(
    responses: Mapping[str, Mapping[str, Any]],
    *,
    clock: Any = None,
    owner_authorization: str = "offline-replay",
    max_requests: int = MAX_REQUESTS_PER_RUN,
) -> ReplayReport:
    """Replay explicit sanitized responses with a frozen clock; fully deterministic."""
    if not responses:
        raise ReplayError("at least one replay response is required")
    frozen = FROZEN_CLOCK if clock is None else clock
    transport = ReplayTransport(responses)
    client = IpinfoClient(
        transport=transport, clock=lambda: frozen,
        owner_authorization=owner_authorization, max_requests=max_requests,
    )
    results: list[FetchResult] = []
    for ip in sorted(responses):
        result = client.fetch(ip)
        results.append(result)
        # A frozen clock makes a repeated IP a pure dedup hit with no transport.
        if result.record is not None:
            client.fetch(ip)
    return ReplayReport(
        records=tuple(
            result.record.as_dict() for result in results if result.record is not None
        ),
        provenance=tuple(result.provenance.as_dict() for result in results),
        metadata=tuple(result.metadata.as_dict() for result in results),
        client=client.safe_report(),
    )


__all__ = [
    "REPLAY_MODE", "FROZEN_CLOCK", "ReplayError", "ReplayReport",
    "ReplayTransport", "sanitize_replay_payload", "load_replay_responses_from_dir",
    "run_replay",
]
