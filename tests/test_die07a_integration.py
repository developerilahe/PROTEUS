"""DIE-07A production-path integration tests (offline, controlled transports).

Exercises scan enrichment -> conditional provider labels -> DIE-03 evidence ->
infrastructure projection -> downstream enforcement. No live network, no
credential from the environment, no database.
"""
from __future__ import annotations

import json
import socket
import urllib.request
from datetime import datetime, timezone

import pytest

from core import resolver as resolver_mod
from core.enrichment.infrastructure import (
    IPINFO_LITE_ATTRIBUTION,
    IPINFO_LITE_LICENSE_REF,
    infrastructure_facts_view,
    project_infrastructure,
)
from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.intelligence.adapters import observations_from_enrichment
from core.providers import ipinfo as ipinfo_mod
from core.providers.enforcement import (
    DownstreamOperation,
    RuntimeMode,
    enforce_evidence_operation,
)
from core.providers.orchestration import IpinfoProviderEnricher

KEY = "integration-test-only-key"
OWNER = "owner-approved-controlled-test"
NOW = "2026-11-29T00:00:00+00:00"


@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("a live network call was attempted")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)


class FakeTransport:
    def __init__(self, *payloads):
        self.payloads = list(payloads)
        self.calls = []

    def request(self, request):
        self.calls.append(request.safe_dict())
        payload = self.payloads.pop(0)
        return ipinfo_mod.TransportResponse(
            200, json.dumps(payload, sort_keys=True).encode("utf-8")
        )


LITE = {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
    "country_code": "US",
    "country": "United States",
    "continent_code": "NA",
    "continent": "North America",
}


def make_enricher(*payloads):
    return IpinfoProviderEnricher(
        enabled=True,
        owner_authorization=OWNER,
        credential_path=None,
        transport=FakeTransport(*payloads),
    )


def native_infrastructure():
    return IpInfrastructure(
        "8.8.8.8",
        registration=LookupResult(
            LookupStatus.FOUND,
            data=NetworkRegistration(name="GOGL", handle="NET-8-8-8-0", country_code="US"),
            source="RDAP:arin",
            checked_at=NOW,
        ),
        ptr=LookupResult(
            LookupStatus.NO_RECORDS, source="PTR", checked_at=NOW, detail="NODATA"
        ),
    )


# --- default enablement -------------------------------------------------------

def test_default_enricher_is_inert_without_token_or_owner_authorization():
    enricher = IpinfoProviderEnricher()
    assert enricher.enabled is False
    assert enricher._adapter is None
    assert enricher(("8.8.8.8",)) == {}
    assert enricher.safe_report()["adapter"] is None


def test_enricher_requires_owner_authorization_for_live_transport():
    with pytest.raises(ipinfo_mod.LiveTransportDisabled):
        IpinfoProviderEnricher(
            enabled=True,
            owner_authorization=None,
            token=ipinfo_mod.Secret(KEY),
            enable_live_transport=True,
        )


# --- controlled provider -> projection -> evidence ---------------------------

def test_provider_labels_project_distinct_asn_without_registration_mislabel():
    enricher = make_enricher(LITE)
    labels = enricher(("8.8.8.8",))
    assert "8.8.8.8" in labels
    projected = project_infrastructure(
        (native_infrastructure(),), collected_at=NOW, provider_labels=labels
    )
    assert projected.asn == "AS15169"
    assert projected.asn_org == "Google LLC"
    # Registration name is kept in its own field, never promoted to ASN org.
    assert projected.network_registration_name == "GOGL"
    assert projected.provider_country == "United States"
    assert projected.provider_continent == "North America"
    view = infrastructure_facts_view(projected)
    assert "provider" in str(view.get("asn_basis", "")).lower()


def test_provider_attribution_and_unknown_observation_time_survive_projection():
    enricher = make_enricher(LITE)
    labels = enricher(("8.8.8.8",))
    projected = project_infrastructure(
        (native_infrastructure(),), collected_at=NOW, provider_labels=labels
    )
    view = infrastructure_facts_view(projected)
    assert view["license_ref"] == IPINFO_LITE_LICENSE_REF
    assert IPINFO_LITE_ATTRIBUTION in str(view["attribution"])
    assert view["provider_observed_at"] is None
    assert view["provider_collected_at"] is not None
    assert view["provider_observed_at"] != view["provider_collected_at"]


def test_observations_from_enrichment_carry_provider_labels():
    enricher = make_enricher(LITE)
    labels = enricher(("8.8.8.8",))
    enrichment = DomainEnrichment(
        domain="example.com",
        registrable="example.com",
        infrastructure=(native_infrastructure(),),
        provider_labels=labels,
    )
    observations = observations_from_enrichment("example.com", enrichment=enrichment)
    assert observations
    assert any(obs.entity_scope.value == "IP_ADDRESS" for obs in observations)


# --- resolver wiring ----------------------------------------------------------

def _controlled_resolver(monkeypatch, enricher=None):
    monkeypatch.setattr(
        resolver_mod,
        "lookup_dns",
        lambda *a, **k: DnsEnrichment(
            a=LookupResult(
                LookupStatus.FOUND, data=("8.8.8.8",), source="System DNS", checked_at=NOW
            )
        ),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_rdap",
        lambda *a, **k: LookupResult(
            LookupStatus.FOUND,
            data=Registration(registrar="Example Registrar", registration_date=NOW),
            source="RDAP",
            checked_at=NOW,
        ),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_reputation",
        lambda *a, **k: LookupResult(LookupStatus.NOT_COLLECTED, source="Reputation"),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_certificates",
        lambda *a, **k: LookupResult(LookupStatus.NOT_COLLECTED, source="CT"),
    )
    monkeypatch.setattr(resolver_mod, "lookup_ip", lambda *a, **k: native_infrastructure())
    return resolver_mod.DynamicResolver(
        "unused-fixtures.json", online=True, provider_enricher=enricher
    )


def test_resolver_wires_enricher_into_facts_and_evidence(monkeypatch):
    enricher = make_enricher(LITE)
    candidate = _controlled_resolver(monkeypatch, enricher)
    facts, enrichment = candidate.resolve("example.com", "example.com")
    assert facts is not None
    assert facts.asn == "AS15169"
    assert facts.asn_org == "Google LLC"
    assert "8.8.8.8" in enrichment.provider_labels
    observations = observations_from_enrichment(
        "example.com", enrichment=enrichment, facts=facts
    )
    assert observations


def test_resolver_without_enricher_never_sets_provider_labels(monkeypatch):
    candidate = _controlled_resolver(monkeypatch)
    _, enrichment = candidate.resolve("example.com", "example.com")
    assert enrichment.provider_labels == {}


def test_provider_failure_does_not_fail_scan(monkeypatch):
    def broken(_addresses):
        raise RuntimeError("provider outage")

    candidate = _controlled_resolver(monkeypatch, broken)
    facts, enrichment = candidate.resolve("example.com", "example.com")
    assert facts is not None
    assert enrichment.provider_labels == {}
    assert facts.asn is None


# --- downstream policy boundaries --------------------------------------------

def test_external_ai_forwarding_of_provider_record_is_denied():
    record = {
        "source_id": "ipinfo:lite",
        "license_ref": IPINFO_LITE_LICENSE_REF,
        "attribution": IPINFO_LITE_ATTRIBUTION,
        "value": "AS15169",
    }
    decision = enforce_evidence_operation(
        record, DownstreamOperation.EXTERNAL_AI, runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION
    )
    assert decision.allow is False


def test_unknown_runtime_mode_denies_every_operation():
    record = {"source_id": "native:dns", "value": "8.8.8.8"}
    decision = enforce_evidence_operation(
        record, DownstreamOperation.CUSTOMER_DISPLAY, runtime_mode="not-a-mode"
    )
    assert decision.allow is False
