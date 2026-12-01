"""Exact, offline tests for the DIE-05A source-shaped snapshot adapters."""
from __future__ import annotations

import importlib
import inspect
import json
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from experiments.discovery import source_registry
from experiments.discovery.adapters import (
    MAX_RECORD_BYTES,
    MAX_SNAPSHOT_BYTES,
    MAX_STRING_CHARS,
    SnapshotLimitError,
    SnapshotParseError,
)
from experiments.discovery.adapters import certificate_transparency as ct
from experiments.discovery.adapters import passive_dns as pdns
from experiments.discovery.adapters import threat_report as threat
from experiments.discovery.adapters import zone_observation as zone
from experiments.discovery.contracts import (
    POLICY_VERSION,
    POSITIVE_ORIGINS,
    CollectionOutcome,
    DiscoveryOrigin,
    Freshness,
    ObservationType,
    Provenance,
)

FIXTURES = Path(__file__).parent / "fixtures"
CT_PATH = FIXTURES / "ct_snapshot.json"
ZONE_PREVIOUS = FIXTURES / "zone_previous.json"
ZONE_CURRENT = FIXTURES / "zone_current.json"
ZONE_PARTIAL = FIXTURES / "zone_partial.json"
THREAT_PATH = FIXTURES / "threat_reports.json"
PDNS_PATH = FIXTURES / "passive_dns.json"


# --- certificate transparency -------------------------------------------------


def test_ct_parses_concrete_unicode_and_source_fields() -> None:
    batch = ct.parse_snapshot(CT_PATH)
    certs = [
        o for o in batch
        if o.observation_type is ObservationType.CERTIFICATE
        and o.origin is DiscoveryOrigin.INDEPENDENT_OBSERVATION
    ]
    canonical = {o.canonical_entity for o in certs}
    assert {
        "brand.example.com",
        "www.brand.example.com",
        "xn--bcher-kva.brand.example.com",
    } <= canonical
    assert "bücher.brand.example.com" not in canonical
    brand = next(o for o in certs if o.original_entity == "brand.example.com")
    assert brand.canonical_hostname == "brand.example.com"
    assert brand.registrable_domain == "example.com"
    assert brand.upstream_source_id == "ct-log-alpha.example.net"
    assert brand.source_record_id == "ct-entry-910001"
    assert brand.snapshot_id == "ct-snap-2026-01"
    assert brand.content_fingerprint == "a" * 64
    assert brand.provenance is Provenance.PROVIDER_REPORTED
    assert brand.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert brand.source_metadata["entry_type"] == "precertificate"
    assert brand.source_metadata["fingerprint_supplied"] is True
    assert brand.observed_at == "2025-06-01T12:00:00Z"
    assert brand.availability_at == "2025-06-01T13:00:00Z"
    assert brand.collected_at == "2025-06-02T00:00:00Z"


def test_ct_preserves_wildcards_without_inventing_concrete_hosts() -> None:
    batch = ct.parse_snapshot(CT_PATH)
    wildcards = [o for o in batch if o.entity_type == "wildcard"]
    assert {o.original_entity for o in wildcards} == {
        "*.brand.example.com", "*.legacy.brand.example.org"
    }
    assert all(o.canonical_entity.startswith("*.") for o in wildcards)
    assert all(o.canonical_hostname == "" for o in wildcards)
    assert all(o.source_metadata["wildcard_names"] for o in wildcards)
    emitted = " ".join(o.canonical_entity for o in batch)
    assert "api.brand.example.com" not in emitted
    assert "login.legacy.brand.example.org" not in emitted
    assert not any(o.entity_type == "domain" and o.canonical_entity.startswith("*.") for o in batch)


def test_ct_rejects_malformed_names_and_records_with_accounting() -> None:
    batch = ct.parse_snapshot(CT_PATH)
    certs = [o for o in batch if o.observation_type is ObservationType.CERTIFICATE]
    failures = [o for o in batch if o.observation_type is ObservationType.FAILURE]
    assert batch.stats.records_read == 5
    assert batch.stats.records_rejected == 1
    assert batch.stats.names_rejected == 2
    assert batch.stats.duplicates_dropped == 5
    assert batch.stats.parse_errors == 3
    assert batch.stats.observations_emitted == len(batch) == 11
    assert {o.source_metadata["parse_error"] for o in failures} == {
        "invalid_name", "missing_source_log"
    }
    assert all(not o.is_positive_observation for o in failures)
    assert all(o.origin is DiscoveryOrigin.UNKNOWN_ORIGIN for o in failures)
    assert not any(
        o.original_entity in {"api-*.brand.example.com", "not a domain.example.com"}
        for o in certs
    )


def test_ct_dedupe_keeps_temporally_meaningful_repeats() -> None:
    batch = ct.parse_snapshot(CT_PATH)
    repeats = [
        o.observed_at for o in batch
        if o.observation_type is ObservationType.CERTIFICATE
        and o.canonical_entity == "brand.example.com"
    ]
    assert repeats == ["2025-06-01T12:00:00Z", "2025-07-01T12:00:00Z"]


def test_ct_historical_status_and_freshness() -> None:
    batch = ct.parse_snapshot(CT_PATH)
    historical = [
        o for o in batch
        if o.observation_type is ObservationType.CERTIFICATE
        and "legacy.brand.example.org" in o.canonical_entity
    ]
    assert len(historical) == 2
    assert all(o.origin is DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION for o in historical)
    assert all(o.freshness is Freshness.HISTORICAL for o in historical)
    assert all(o.source_metadata["historical"] is True for o in historical)


def test_ct_source_id_override_and_limit() -> None:
    limited = ct.parse_snapshot(CT_PATH, source_id="custom-ct", limit=1)
    assert limited.stats.records_read == 1
    assert all(o.source_id == "custom-ct" for o in limited)
    assert [o.observation_type for o in limited].count(ObservationType.CERTIFICATE) == 4
    with pytest.raises(ValueError):
        list(ct.iter_records(CT_PATH, limit=-1))


# --- zone observation ---------------------------------------------------------


def test_zone_parses_owner_names_record_types_and_duplicate_rrs() -> None:
    batch = zone.parse_snapshot(ZONE_PREVIOUS)
    observations = [o for o in batch if o.observation_type is ObservationType.ZONE_PRESENCE]
    assert len(observations) == 3
    by_name = {o.canonical_entity: o for o in observations}
    brand = by_name["brand.example.com"]
    assert brand.original_entity == "brand.example.com"
    assert brand.canonical_hostname == "brand.example.com"
    assert brand.registrable_domain == "example.com"
    assert brand.source_metadata["canonical_registrable_domain"] == "example.com"
    assert brand.source_metadata["owner_names"] == ["Example Brands"]
    assert brand.source_metadata["rr_owner_names"] == ["brand.example.com"]
    assert brand.source_metadata["record_types"] == ["A", "TXT"]
    assert brand.source_metadata["rr_count"] == 2
    assert brand.source_metadata["duplicate_rr_count"] == 1
    assert brand.source_metadata["coverage"] == "COMPLETE"
    assert brand.observed_at == "2026-01-01T00:00:00Z"
    assert brand.snapshot_id == "zone-2026-01"
    assert brand.upstream_source_id == "synthetic-registry.example.net"
    assert brand.origin is DiscoveryOrigin.INDEPENDENT_OBSERVATION
    assert brand.provenance is Provenance.PROVIDER_REPORTED
    assert "absence" in brand.source_metadata["absence_note"]


def test_zone_compare_distinguishes_presence_from_registration() -> None:
    result = zone.compare_snapshots(ZONE_PREVIOUS, ZONE_CURRENT)
    assert result["present"] == [
        "brand.example.com", "new.brand.example.com",
        "retired.brand.example.com", "www.brand.example.com",
    ]
    assert result["newly_appearing"] == ["new.brand.example.com"]
    assert result["removed"] == ["retired.brand.example.com"]
    assert result["unchanged"] == ["brand.example.com", "www.brand.example.com"]
    assert result["coverage"] == {"previous": "COMPLETE", "current": "COMPLETE"}
    assert "not new registration" in result["note"]


def test_zone_unknown_coverage_is_explicit_and_suppresses_removal() -> None:
    partial = zone.parse_snapshot(ZONE_PARTIAL)
    assert all(
        o.source_metadata["coverage"] == "PARTIAL"
        for o in partial if o.observation_type is ObservationType.ZONE_PRESENCE
    )
    result = zone.compare_snapshots(ZONE_PREVIOUS, ZONE_PARTIAL)
    assert result["coverage"]["current"] == "PARTIAL"
    assert result["newly_appearing"] == ["new.brand.example.com"]
    assert result["removed"] == []

    path = ZONE_PARTIAL.parent / "zone_unknown.json"
    try:
        path.write_text(
            json.dumps([
                {"snapshot_id": "z", "registry": "synthetic-registry.example.net",
                 "name": "unknown.example.com", "records": []},
                {"snapshot_id": "z", "registry": "synthetic-registry.example.net",
                 "name": "bad host.example.com", "records": []},
            ]),
            encoding="utf-8",
        )
        batch = zone.parse_snapshot(path)
        present = [o for o in batch if o.observation_type is ObservationType.ZONE_PRESENCE]
        failures = [o for o in batch if o.observation_type is ObservationType.FAILURE]
        assert len(present) == 1
        assert present[0].source_metadata["coverage"] == "UNKNOWN"
        assert present[0].source_metadata["rr_count"] == 0
        assert batch.stats.names_rejected == 1
        assert all(not o.is_positive_observation for o in failures)
    finally:
        path.unlink(missing_ok=True)


# --- threat reports -----------------------------------------------------------


def test_threat_report_preserves_url_host_scope_and_metadata() -> None:
    batch = threat.parse_snapshot(THREAT_PATH)
    reports = [o for o in batch if o.observation_type is ObservationType.THREAT_REPORT]
    assert len(reports) == 3
    url_report = reports[0]
    assert url_report.original_entity == "https://phish.example.com/login?token=secret-value"
    assert url_report.canonical_entity == "https://phish.example.com/login?token=REDACTED"
    assert "secret-value" not in url_report.canonical_entity
    assert url_report.entity_type == "url"
    assert url_report.canonical_hostname == "phish.example.com"
    assert url_report.registrable_domain == "example.com"
    assert url_report.origin is DiscoveryOrigin.EXTERNAL_THREAT_REPORT
    assert url_report.provenance is Provenance.PROVIDER_REPORTED
    assert url_report.upstream_source_id == "synthetic-report-publisher"
    assert url_report.source_record_id == "tr-2026-0001"
    assert url_report.observed_at == "2026-02-01T09:00:00Z"
    assert url_report.availability_at == "2026-02-01T08:00:00Z"
    metadata = url_report.source_metadata
    assert metadata["abuse_category"] == "phishing"
    assert metadata["verification_status"] == "confirmed"
    assert metadata["label_scope"] == "URL"


def test_threat_report_never_promotes_url_abuse_to_domain_verdict() -> None:
    batch = threat.parse_snapshot(THREAT_PATH)
    reports = [o for o in batch if o.observation_type is ObservationType.THREAT_REPORT]
    assert all(o.source_metadata["label_scope"] in {"URL", "HOST"} for o in reports)
    assert all(o.source_metadata["domain_wide_verdict"] is False for o in reports)
    host_report = next(o for o in reports if o.canonical_entity == "relay.example.net")
    assert host_report.entity_type == "domain"
    assert host_report.source_metadata["label_scope"] == "HOST"
    assert host_report.source_metadata["upstream_scope"] == "DOMAIN"
    assert host_report.source_metadata["scope_clamped"] is True


def test_threat_report_retracted_and_malformed_are_not_positive() -> None:
    batch = threat.parse_snapshot(THREAT_PATH)
    retracted = next(
        o for o in batch
        if o.observation_type is ObservationType.THREAT_REPORT
        and o.source_record_id == "tr-2026-0003"
    )
    assert retracted.outcome is CollectionOutcome.SUCCESS_WITHOUT_VALUE
    assert not retracted.is_positive_observation
    failures = [o for o in batch if o.observation_type is ObservationType.FAILURE]
    assert batch.stats.names_rejected == 2
    assert {o.source_metadata["detail"] for o in failures} == {"whitespace", "unsupported_scheme"}
    assert all(not o.is_positive_observation for o in failures)


# --- passive DNS --------------------------------------------------------------


def test_passive_dns_fields_and_source_local_semantics() -> None:
    batch = pdns.parse_snapshot(PDNS_PATH)
    records = [o for o in batch if o.observation_type is ObservationType.PASSIVE_DNS]
    assert len(records) == 2
    relay = records[0]
    assert relay.original_entity == "relay.example.net"
    assert relay.canonical_entity == "relay.example.net"
    assert relay.canonical_hostname == "relay.example.net"
    assert relay.registrable_domain == "example.net"
    assert relay.upstream_source_id == "sensor-alpha"
    assert relay.observed_at == "2025-03-01T00:00:00Z"
    metadata = relay.source_metadata
    assert metadata["record_type"] == "A"
    assert metadata["value"] == "192.0.2.20"
    assert metadata["first_seen"] == "2024-03-01T00:00:00Z"
    assert metadata["last_seen"] == "2025-03-01T00:00:00Z"
    assert metadata["source"] == "sensor-alpha"
    assert metadata["count"] == 7
    assert metadata["first_seen_scope"] == "source_local"
    assert metadata["global_first_seen_claim"] is False
    assert batch.stats.duplicates_dropped == 1
    assert batch.stats.records_rejected == 1
    assert batch.stats.names_rejected == 1
    failures = [o for o in batch if o.observation_type is ObservationType.FAILURE]
    assert {o.source_metadata["parse_error"] for o in failures} == {
        "invalid_hostname", "invalid_count"
    }
    assert all(not o.is_positive_observation for o in failures)


def test_passive_dns_shared_infrastructure_is_not_common_control() -> None:
    batch = pdns.parse_snapshot(PDNS_PATH)
    records = [o for o in batch if o.observation_type is ObservationType.PASSIVE_DNS]
    assert {o.source_metadata["value"] for o in records} == {"192.0.2.20"}
    assert {o.upstream_source_id for o in records} == {"sensor-alpha", "sensor-beta"}
    assert all(
        o.source_metadata["shared_infrastructure_not_common_control"] is True for o in records
    )
    assert all(o.source_metadata["global_first_seen_claim"] is False for o in records)


# --- bounded parsing, streaming and cross-adapter invariants ------------------


@pytest.mark.parametrize(
    "module,path",
    [(ct, CT_PATH), (zone, ZONE_PREVIOUS), (threat, THREAT_PATH), (pdns, PDNS_PATH)],
)
def test_iter_records_streams_source_records_in_order(module, path: Path) -> None:
    expected = json.loads(path.read_text(encoding="utf-8"))
    assert list(module.iter_records(path)) == expected
    assert len(list(module.iter_records(path, limit=2))) == 2
    assert list(module.iter_records(path, limit=0)) == []


@pytest.mark.parametrize(
    "module,path",
    [(ct, CT_PATH), (zone, ZONE_PREVIOUS), (threat, THREAT_PATH), (pdns, PDNS_PATH)],
)
def test_deterministic_ordering(module, path: Path) -> None:
    first = [o.to_dict() for o in module.parse_snapshot(path)]
    second = [o.to_dict() for o in module.parse_snapshot(path)]
    assert first == second


def test_snapshot_size_and_record_bounds(tmp_path: Path) -> None:
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b" " * (MAX_SNAPSHOT_BYTES + 1))
    with pytest.raises(SnapshotLimitError):
        ct.parse_snapshot(oversized)

    long_record = tmp_path / "long_record.json"
    long_record.write_text(
        json.dumps([{"note": "x" * (MAX_STRING_CHARS + 10)}]), encoding="utf-8"
    )
    with pytest.raises(SnapshotLimitError):
        threat.parse_snapshot(long_record)

    assert MAX_RECORD_BYTES > MAX_STRING_CHARS


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"{}",
        b"not json",
        b"[] trailing",
        b"[1, 2]",
        b"[{\"a\": 1} {\"b\": 2}]",
        b"[{\"a\": 1},]",
        b"[{\"a\": 1}",
    ],
)
def test_malformed_snapshots_are_rejected(tmp_path: Path, payload: bytes) -> None:
    path = tmp_path / "malformed.json"
    path.write_bytes(payload)
    with pytest.raises(SnapshotParseError):
        ct.parse_snapshot(path)


def test_archives_are_refused_and_no_url_following(tmp_path: Path) -> None:
    archive = tmp_path / "snapshot.tar.gz"
    archive.write_bytes(b"\x1f\x8b\x08\x00not-a-snapshot")
    with pytest.raises(SnapshotParseError):
        ct.parse_snapshot(archive)
    for module in (ct, zone, threat, pdns):
        source = inspect.getsource(module)
        for forbidden in ("urllib.request", "requests.", "socket.", "tarfile", "zipfile", "urlopen"):
            assert forbidden not in source


def test_positive_observations_keep_trusted_provenance() -> None:
    batches = [
        ct.parse_snapshot(CT_PATH), zone.parse_snapshot(ZONE_PREVIOUS),
        threat.parse_snapshot(THREAT_PATH), pdns.parse_snapshot(PDNS_PATH),
    ]
    observations = [o for batch in batches for o in batch]
    assert observations
    for observation in observations:
        assert observation.transformation_version == POLICY_VERSION
        if observation.is_positive_observation:
            assert observation.origin in POSITIVE_ORIGINS
            assert observation.provenance is Provenance.PROVIDER_REPORTED
            assert observation.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
        if observation.observation_type in (
            ObservationType.FAILURE, ObservationType.EXPLICIT_NEGATIVE
        ):
            assert not observation.can_introduce_discovery


def test_source_registry_adapter_paths_are_importable() -> None:
    for source_id in ("ct_observation", "zone_observation", "threat_report", "passive_dns"):
        spec = source_registry.get_source(source_id)
        assert spec.offline_only is True
        module = importlib.import_module(spec.adapter)
        assert callable(module.parse_snapshot)
        assert callable(module.iter_records)
