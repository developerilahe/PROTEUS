"""Deterministic offline replay of controlled WhoisJSON-shaped fixtures.

No network, credentials, database or wall clock. Fixtures are embedded as
Python data (not files) so replay stays inside the owned source files. A
credential, a personal registrant field or a key-bearing URL in a fixture is
stripped before validation. Fixture values are synthetic/reserved-domain
shaped; no real registrant data is stored here.
"""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .client import (
    MAX_PAYLOAD_BYTES,
    FetchResult,
    ProvenanceRecord,
    TransportRequest,
    TransportResponse,
    WhoisJsonClient,
    sanitize_payload,
)

POLICY_VERSION = "wj-experimental-replay-v1"
PRODUCTION_EQUIVALENT = False
FROZEN_COLLECTION_TIME = "2026-11-29T00:00:00Z"
FROZEN_EPOCH = datetime(2026, 11, 29, tzinfo=timezone.utc).timestamp()

# (endpoint, domain) -> controlled response envelope. ``_replay`` is metadata
# only and is stripped before schema validation.
CONTROLLED_FIXTURES: dict[tuple[str, str], dict[str, Any]] = {
    ("whois", "example.com"): {
        "_replay": {"status_code": 200, "collected_at": FROZEN_COLLECTION_TIME},
        "name": "example.com",
        "status": ["clientDeleteProhibited", "clientTransferProhibited"],
        "nameserver": ["iana-servers.net.", "iana-servers.net."],
        "created": "1995-08-14 04:00:00",
        "changed": "2024-08-14 04:00:00",
        "expires": "2026-08-13 04:00:00",
        "registered": True,
        "dnssec": "unsigned",
        "whoisserver": "whois.iana.org",
        "registrar": {"id": "376", "name": "RESERVED-Internet Assigned Numbers Authority"},
        "contacts": {"owner": [{"name": "REDACTED FOR PRIVACY", "email": "private@example.invalid"}]},
    },
    ("whois", "not-registered.example"): {
        "_replay": {"status_code": 200, "collected_at": FROZEN_COLLECTION_TIME},
        "name": "not-registered.example",
        "registered": False,
    },
    ("nslookup", "example.com"): {
        "_replay": {"status_code": 200, "collected_at": FROZEN_COLLECTION_TIME},
        "A": ["93.184.215.14"],
        "AAAA": ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
        "MX": [],
        "NS": ["a.iana-servers.net.", "b.iana-servers.net."],
        "TXT": ["v=spf1 -all"],
        "SOA": {"nsname": "a.iana-servers.net.", "hostmaster": "hostmaster@example.com",
                "serial": 2024081401, "refresh": 3600, "retry": 600, "expire": 604800, "minttl": 60},
        "ttl": {"A": 3600},
    },
    ("nslookup", "missing.die05br.invalid"): {
        "_replay": {"status_code": 200, "collected_at": FROZEN_COLLECTION_TIME},
        "status": "NXDOMAIN",
    },
    ("ssl_cert_check", "example.com"): {
        "_replay": {"status_code": 200, "collected_at": FROZEN_COLLECTION_TIME},
        "domain": "example.com",
        "valid": True,
        "valid_from": "2026-09-01T00:00:00.000Z",
        "valid_to": "2027-09-01T00:00:00.000Z",
        "issuer": {"C": "US", "O": "DigiCert Inc", "CN": "DigiCert Global CA"},
        "details": {
            "subject": {"CN": "www.example.com"},
            "serialNumber": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
            "fingerprintSha256": "aa" * 32,
            "signatureAlgorithm": "sha256WithRSAEncryption",
            "subjectAltName": ["www.example.com", "example.com"],
            "chain": ["leaf", "intermediate", "root"],
        },
    },
    ("ssl_cert_check", "expired.example.com"): {
        "_replay": {"status_code": 200, "collected_at": FROZEN_COLLECTION_TIME},
        "domain": "expired.example.com",
        "valid": False,
        "valid_from": "2020-01-01T00:00:00.000Z",
        "valid_to": "2021-01-01T00:00:00.000Z",
        "issuer": {"O": "Example CA"},
        "details": {"subject": {"CN": "expired.example.com"},
                    "serialNumber": "deadbeef",
                    "subjectAltName": ["expired.example.com"]},
    },
}

ERROR_FIXTURES: dict[str, dict[str, Any]] = {
    "rate_limited": {
        "_replay": {"status_code": 200, "collected_at": FROZEN_COLLECTION_TIME},
        "status": "ERROR", "code": "RATE_LIMIT", "message": "slow down",
    },
    "unauthorized": {
        "_replay": {"status_code": 401, "collected_at": FROZEN_COLLECTION_TIME},
        "message": "invalid token TOKEN=not-a-real-key",
    },
}


class ReplayError(ValueError):
    """Invalid replay input; messages are sanitized."""


def load_controlled_fixture(endpoint: str, domain: str) -> TransportResponse:
    """Return a sanitized, deterministic response from an embedded fixture."""
    fixture = CONTROLLED_FIXTURES.get((endpoint, domain))
    if fixture is None:
        error = ERROR_FIXTURES.get(domain)
        if error is None:
            raise ReplayError("no controlled fixture for this endpoint/domain")
        fixture = error
    meta = fixture.get("_replay", {})
    if not isinstance(meta, Mapping):
        raise ReplayError("replay metadata must be an object")
    status = meta.get("status_code", 200)
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise ReplayError("invalid replay status code")
    body = {key: value for key, value in fixture.items() if key != "_replay"}
    clean, _ = sanitize_payload(body)
    if not isinstance(clean, dict):
        raise ReplayError("sanitized fixture payload must be an object")
    encoded = json.dumps(clean, sort_keys=True).encode("utf-8")
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise ReplayError("controlled fixture exceeds the byte cap")
    return TransportResponse(status, encoded, {"remaining-requests": "997"})


class ReplayTransport:
    """Deterministic transport: maps (endpoint, domain) to an embedded fixture."""

    def __init__(self, fixtures: Mapping[tuple[str, str], dict[str, Any]] | None = None) -> None:
        self._fixtures = dict(CONTROLLED_FIXTURES if fixtures is None else fixtures)
        self.requests: list[dict[str, Any]] = []

    def request(self, request: TransportRequest) -> TransportResponse:
        self.requests.append(request.safe_dict())
        domain = dict(request.params).get("domain", "")
        fixture = self._fixtures.get((request.endpoint, domain))
        if fixture is None:
            error = ERROR_FIXTURES.get(domain)
            if error is None:
                raise ReplayError("no controlled fixture for this endpoint/domain")
            fixture = error
        meta = fixture.get("_replay", {})
        status = meta.get("status_code", 200) if isinstance(meta, Mapping) else 200
        body = {k: v for k, v in fixture.items() if k != "_replay"}
        clean, _ = sanitize_payload(body)
        return TransportResponse(
            int(status), json.dumps(clean, sort_keys=True).encode("utf-8"),
            {"remaining-requests": "997"},
        )


@dataclass(frozen=True, slots=True)
class ReplayReport:
    results: tuple[FetchResult, ...]
    records: tuple[dict[str, Any], ...]
    provenance: tuple[ProvenanceRecord, ...]
    ledger: dict[str, Any]
    client: dict[str, Any]
    requests: tuple[dict[str, Any], ...]

    @property
    def production_equivalent(self) -> bool:
        return PRODUCTION_EQUIVALENT

    def as_dict(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "network": "none",
            "mode": "offline_replay",
            "results": [item.as_dict() for item in self.results],
            "records": [dict(item) for item in self.records],
            "provenance": [item.as_dict() for item in self.provenance],
            "ledger": dict(self.ledger),
            "client": dict(self.client),
            "requests": [dict(item) for item in self.requests],
        }


DEFAULT_REPLAY_PLAN: tuple[tuple[str, str], ...] = (
    ("whois", "example.com"),
    ("whois", "not-registered.example"),
    ("nslookup", "example.com"),
    ("nslookup", "missing.die05br.invalid"),
    ("ssl_cert_check", "example.com"),
    ("ssl_cert_check", "expired.example.com"),
)


def run_replay(
    plan: Sequence[tuple[str, str]] = DEFAULT_REPLAY_PLAN,
) -> ReplayReport:
    """Replay an explicit plan with a frozen clock -- fully deterministic."""
    transport = ReplayTransport()
    client = WhoisJsonClient(transport=transport, clock=lambda: FROZEN_EPOCH)
    results: list[FetchResult] = []
    for endpoint, domain in plan:
        results.append(client.fetch(endpoint, params={"domain": domain}))
    # Exercise dedup/cache without a second transport call or extra spend.
    repeat = client.fetch("whois", params={"domain": "example.com"})
    assert repeat.from_cache or repeat.dedup_hit
    results.append(repeat)
    return ReplayReport(
        results=tuple(results),
        records=tuple(result.validated.as_dict() for result in results),
        provenance=tuple(result.provenance for result in results),
        ledger=client.safe_report()["ledger"],
        client=client.safe_report(),
        requests=tuple(transport.requests),
    )


def load_sanitized_snapshot(path: str | Path) -> list[dict[str, Any]]:
    """Read a sanitized JSON array snapshot from disk; never resolve URLs."""
    target = Path(path)
    if target.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
        raise ReplayError("snapshot must be a JSON file")
    if target.stat().st_size > MAX_PAYLOAD_BYTES:
        raise ReplayError("snapshot exceeds the byte cap")
    raw = target.read_text(encoding="utf-8")
    if raw.lstrip().startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ReplayError("snapshot must be a JSON array")
        records = data
    else:
        records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    clean: list[dict[str, Any]] = []
    for record in records:
        sanitized, _ = sanitize_payload(record)
        if isinstance(sanitized, dict):
            clean.append(sanitized)
    return clean


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "FROZEN_COLLECTION_TIME",
    "CONTROLLED_FIXTURES", "ERROR_FIXTURES", "ReplayError",
    "load_controlled_fixture", "ReplayTransport", "ReplayReport",
    "DEFAULT_REPLAY_PLAN", "run_replay", "load_sanitized_snapshot",
]
