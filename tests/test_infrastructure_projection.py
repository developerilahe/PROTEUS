"""DIE-GAP-001: collected IP registration/PTR evidence survives projection.

All providers are controlled fixtures; no network, provider activation,
scoring, migration or schema changes are involved. The same projection helper
is exercised through the domain resolver and the URL inspection path.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from core.enrichment.infrastructure import (
    PROJECTION_VERSION,
    lookup_ip,
    project_infrastructure,
)
from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
)
from core.identity import parse_ip_identity
from core.intelligence.adapters import observations_from_enrichment
from core.intelligence.evidence import (
    CollectionOutcome,
    CollectionStatus,
    EntityScope,
    EvidenceType,
    Provenance,
)
from core.models import DnsFacts
from core.resolver import DynamicResolver, FixtureResolver, is_synthetic_facts
from core.schemas import EvidenceObservationSchema, InspectionResultSchema
from core.url_risk import evaluate_url_risk

CHECKED = "2026-11-28T09:00:00+00:00"
COLLECTED = "2026-11-28T09:00:05+00:00"
IP1 = "1.1.1.1"
IP2 = "9.9.9.9"
RIR = "rir.example"
PTR_SOURCE = "DNS resolver 192.0.2.53"


def _network(name=None, handle=None, start="1.1.1.0", end="1.1.1.255", country="US"):
    return NetworkRegistration(
        name=name, handle=handle, start_address=start, end_address=end,
        country_code=country,
    )


def _found_registration(data):
    return LookupResult(LookupStatus.FOUND, data, RIR, CHECKED)


def _failed(status=LookupStatus.LOOKUP_FAILED, detail="Lookup timed out"):
    return LookupResult(status, source=RIR, checked_at=CHECKED, detail=detail)


def _skipped(detail="IP lookup budget reached"):
    return LookupResult(LookupStatus.NOT_COLLECTED, detail=detail)


def _ptr(*names):
    return LookupResult(LookupStatus.FOUND, tuple(names), PTR_SOURCE, CHECKED)


def _enrichment(*rows: IpInfrastructure) -> DomainEnrichment:
    return DomainEnrichment(
        domain="example.test", registrable="example.test",
        dns=DnsEnrichment(a=LookupResult(
            LookupStatus.FOUND, tuple(row.address for row in rows), "System DNS", CHECKED
        )),
        rdap=_failed(detail="Provider unavailable"),
        certificates=_failed(detail="Provider unavailable"),
        reputation=_failed(detail="Provider unavailable"),
        infrastructure=tuple(rows),
    )


def _resolve(enrichment, tmp_path: Path) -> tuple[DnsFacts | None, DomainEnrichment]:
    resolver = DynamicResolver(tmp_path / "fixture.json", online=True)
    resolver.lookup_enrichment = lambda domain, registrable=None: enrichment
    return resolver.resolve("example.test", "example.test")


class _InjectedResolver:
    def __init__(self, facts, enrichment):
        self.facts, self.enrichment = facts, enrichment

    def resolve(self, domain, registrable):
        return self.facts, self.enrichment


def _inspection() -> InspectionResultSchema:
    return InspectionResultSchema(
        domain="example.test", url="https://example.test/", final_url="https://example.test/",
        timestamp=datetime.now(timezone.utc), inspection_duration_ms=0,
    )


def _url_infrastructure(facts, enrichment):
    import asyncio
    return asyncio.run(evaluate_url_risk(
        "https://example.test/", resolver=_InjectedResolver(facts, enrichment),
        inspection=_inspection(),
    )).infrastructure


# --- collected registration and PTR survive into DnsFacts --------------------


def test_successful_ip_registration_survives_resolver_to_dns_facts(tmp_path):
    row = IpInfrastructure(
        IP1, registration=_found_registration(_network(name="Example Network", handle="NET-EX")),
        ptr=_ptr("z.example.", "a.example."),
    )
    facts, _ = _resolve(_enrichment(row), tmp_path)
    assert facts is not None and facts.source == "LIVE PUBLIC"
    assert facts.asn is None
    assert facts.asn_org == "Example Network"
    assert facts.country == "US"
    assert facts.netblock == "1.1.1.0 - 1.1.1.255"
    assert facts.rdns == "a.example."
    # Unsupported fields stay unavailable even when the collection succeeded.
    assert facts.infra_role is None and facts.region is None
    assert facts.abuse_contact is None and facts.past_ips == ()
    assert facts.tls_fingerprint is None and facts.tls_subject is None


def test_ptr_survives_with_all_names_and_collection_lineage(tmp_path):
    row = IpInfrastructure(IP1, registration=_found_registration(_network(name="Example Network")),
                           ptr=_ptr("b.example.", "a.example.", "c.example."))
    projection = project_infrastructure([row], collected_at=COLLECTED)
    address = projection.addresses[0]
    assert address.ptr_names == ("b.example.", "a.example.", "c.example.")
    assert address.primary_ptr == "a.example."
    assert address.ptr_outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    ptr_observation = address.observations[1]
    assert ptr_observation.observed_at == CHECKED
    assert ptr_observation.collected_at == COLLECTED
    assert "b.example." in (ptr_observation.value or "")
    assert ptr_observation.scope_key == IP1
    facts, _ = _resolve(_enrichment(row), tmp_path)
    assert facts is not None and facts.rdns == "a.example."


def test_multiple_addresses_are_retained_with_deterministic_primary(tmp_path):
    first = IpInfrastructure(IP1, registration=_found_registration(_network(name="Net One", country="US")),
                             ptr=_ptr("one.example."))
    second = IpInfrastructure(
        IP2, registration=_found_registration(_network(
            name="Net Two", start="9.9.9.0", end="9.9.9.255", country="DE"
        )), ptr=_ptr("two.example."),
    )
    projection = project_infrastructure([second, first], collected_at=COLLECTED)
    assert len(projection.addresses) == 2
    by_address = {item.address: item for item in projection.addresses}
    assert by_address[IP1].registration_name == "Net One"
    assert by_address[IP2].registration_name == "Net Two"
    assert by_address[IP2].country_code == "DE"
    assert by_address[IP2].ptr_names == ("two.example.",)
    assert projection.primary is not None and projection.primary.address == IP1
    facts, _ = _resolve(_enrichment(first, second), tmp_path)
    assert facts is not None and facts.asn_org == "Net One" and facts.country == "US"


# --- failures, skips, policy blocks and containment never fabricate ----------


def test_failed_lookup_creates_no_fabricated_value(tmp_path):
    failed = IpInfrastructure(IP1, registration=_failed(), ptr=_failed())
    projection = project_infrastructure([failed], collected_at=COLLECTED)
    address = projection.addresses[0]
    assert address.registration_outcome is CollectionOutcome.FAILED
    assert address.registration_name is None and address.country_code is None
    assert address.registration_range is None and address.ptr_names == ()
    assert projection.asn is None and projection.asn_org is None
    assert projection.country_code is None and projection.netblock is None
    assert projection.rdns is None
    observation = address.observations[0]
    assert observation.collection_outcome is CollectionOutcome.FAILED
    assert observation.status is CollectionStatus.TIMEOUT
    assert observation.current_observation_credit is False
    facts, _ = _resolve(_enrichment(failed), tmp_path)
    assert facts is not None and facts.asn is None and facts.asn_org is None
    assert facts.country is None and facts.netblock is None and facts.rdns is None

    # A handle that looks like an ASN is still never promoted as one.
    handle_only = IpInfrastructure(
        IP1, registration=_found_registration(_network(name=None, handle="AS64500")),
        ptr=_ptr("host.example."),
    )
    handle_facts, _ = _resolve(_enrichment(handle_only), tmp_path)
    assert handle_facts is not None and handle_facts.asn is None
    assert handle_facts.asn_org is None


def test_skipped_lookup_is_not_attempted():
    row = IpInfrastructure(IP1, registration=_skipped(), ptr=_skipped())
    projection = project_infrastructure([row], collected_at=COLLECTED)
    address = projection.addresses[0]
    assert address.registration_outcome is CollectionOutcome.NOT_ATTEMPTED
    assert address.ptr_outcome is CollectionOutcome.NOT_ATTEMPTED
    for observation in address.observations:
        assert observation.status is CollectionStatus.NOT_COLLECTED
        assert observation.collection_outcome is CollectionOutcome.NOT_ATTEMPTED
        assert observation.observed_at is None
        assert observation.current_observation_credit is False
    assert projection.asn_org is None and projection.country_code is None
    assert projection.netblock is None and projection.rdns is None


def test_prohibited_destination_is_never_actively_collected():
    with patch("core.enrichment.infrastructure.lookup_network_registration") as rdap, \
         patch("core.enrichment.infrastructure.lookup_ptr") as ptr:
        for address in ("169.254.169.254", "127.0.0.1", "10.0.0.1", "::1"):
            identity = parse_ip_identity(address)
            assert identity.prohibited is True
            assert identity.collection_target_allowed is False
            result = lookup_ip(address)
            assert result.registration.status is LookupStatus.NOT_COLLECTED
            assert result.ptr.status is LookupStatus.NOT_COLLECTED
        rdap.assert_not_called()
        ptr.assert_not_called()
        blocked = lookup_ip("169.254.169.254")
    projection = project_infrastructure([blocked], collected_at=COLLECTED)
    observation = projection.addresses[0].observations[0]
    assert observation.collection_outcome is CollectionOutcome.POLICY_BLOCKED
    assert observation.reason_code == "PRIVATE_DESTINATION"
    assert observation.current_observation_credit is False
    assert projection.asn_org is None and projection.country_code is None


def test_hash_generated_fixture_values_never_enter_live_facts(tmp_path):
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps({"domains": {"example.test": {
        "a_records": [IP1], "asn": "AS12345", "asn_org": "Synthetic Host",
        "country": "US", "infra_role": "VPS", "rdns": "host.synthetic.net",
    }}}), encoding="utf-8")
    synthetic = FixtureResolver(fixture).lookup("example.test")
    assert synthetic is not None and is_synthetic_facts(synthetic)
    assert synthetic.asn == "AS12345" and synthetic.source == "OFFLINE FIXTURE"
    live = DynamicResolver(fixture, online=True)
    live.lookup_enrichment = lambda domain, registrable=None: DomainEnrichment(
        domain, registrable or domain, collection_note="no providers configured"
    )
    live_facts, _ = live.resolve("example.test", "example.test")
    assert live_facts is None

    # A fixture-sourced lookup result is not promoted or corroborated.
    fixture_row = IpInfrastructure(IP1, registration=LookupResult(
        LookupStatus.FOUND, _network(name="Synthetic Host"), "OFFLINE FIXTURE", CHECKED
    ), ptr=_ptr("host.synthetic.net."))
    projection = project_infrastructure([fixture_row], collected_at=COLLECTED)
    assert projection.asn_org is None and projection.country_code is None
    assert projection.rdns is None
    for observation in projection.observations:
        assert observation.provenance is Provenance.FIXTURE
        assert observation.collection_outcome is CollectionOutcome.NOT_ATTEMPTED
        assert observation.current_observation_credit is False


# --- lineage and unsupported fields on the shared production paths ----------


def test_lineage_survives_adapter_schema_jsonb_compatible_round_trip():
    row = IpInfrastructure(IP1, registration=_found_registration(
        _network(name="Example Network", handle="NET-EX")
    ), ptr=_ptr("host.example."))
    enrichment = _enrichment(row)
    observations = observations_from_enrichment(
        "example.test", enrichment=enrichment, collected_at=COLLECTED
    )
    infrastructure_observations = [
        item for item in observations if item.evidence_type is EvidenceType.IP_INFRASTRUCTURE
    ]
    assert len(infrastructure_observations) == 2
    projection = project_infrastructure([row], collected_at=COLLECTED)
    assert set(projection.evidence_ids) == {item.observation_id for item in infrastructure_observations}
    observation = infrastructure_observations[0]
    assert observation.entity_scope is EntityScope.IP_ADDRESS
    assert observation.scope_key == IP1
    assert observation.upstream_source == RIR
    assert observation.provenance is Provenance.PROVIDER_REPORTED
    assert observation.collection_outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert observation.provider_record_id == "NET-EX"

    payload = observation.to_dict()
    # EvidenceObservationSchema declares input_scope as a string while the
    # contract serializes it as a list; normalize only that field. The schema
    # itself is used read-only and is not modified.
    assert isinstance(payload["input_scope"], list)
    payload["input_scope"] = ", ".join(payload["input_scope"]) or None
    allowed = set(EvidenceObservationSchema.model_fields)
    schema = EvidenceObservationSchema(**{k: v for k, v in payload.items() if k in allowed})
    dumped = json.loads(json.dumps(schema.model_dump(mode="json")))
    reloaded = EvidenceObservationSchema.model_validate(dumped)
    assert reloaded.observation_id == observation.observation_id
    assert reloaded.provenance == Provenance.PROVIDER_REPORTED.value
    assert reloaded.entity_scope == EntityScope.IP_ADDRESS.value
    assert reloaded.scope_key == IP1
    assert reloaded.upstream_source == RIR
    assert reloaded.collection_outcome == CollectionOutcome.SUCCESS_WITH_VALUE.value
    assert reloaded.provider_record_id == "NET-EX"
    assert reloaded.current_observation_credit is False

    # Re-projecting the same collection must not manufacture corroboration.
    from core.intelligence.evidence import SourceIndependence, correlate
    correlated = correlate(observations)
    for item in correlated.observations:
        if item.evidence_type is EvidenceType.IP_INFRASTRUCTURE:
            assert item.independence is not SourceIndependence.INDEPENDENT


def test_unsupported_fields_are_unavailable_on_both_paths(tmp_path):
    row = IpInfrastructure(IP1, registration=_found_registration(
        _network(name="Example Network", handle="AS64500")
    ), ptr=_ptr("host.example."))
    enrichment = _enrichment(row)
    facts, _ = _resolve(enrichment, tmp_path)
    assert facts is not None
    result = _url_infrastructure(facts, enrichment)
    assert result.asn is None
    assert result.asn_org == "Example Network"
    assert result.infra_role is None and result.region is None
    assert result.tls_fingerprint is None and result.tls_subject is None
    assert facts.abuse_contact is None and facts.past_ips == ()
    assert "coords" not in json.dumps(result.model_dump(mode="json"))


def test_domain_and_url_paths_share_the_projection_helper(tmp_path):
    row = IpInfrastructure(IP1, registration=_found_registration(
        _network(name="Example Network", country="US")
    ), ptr=_ptr("b.example.", "a.example."))
    enrichment = _enrichment(row)
    with patch("core.resolver.project_infrastructure", wraps=project_infrastructure) as resolver_spy:
        facts, _ = _resolve(enrichment, tmp_path)
    assert resolver_spy.call_count == 1
    with patch("core.url_risk.project_infrastructure", wraps=project_infrastructure) as url_spy:
        url_result = _url_infrastructure(facts, enrichment)
    assert url_spy.call_count == 1

    projection = project_infrastructure([row], collected_at=COLLECTED)
    assert projection.projection_version == PROJECTION_VERSION
    assert facts is not None
    assert facts.asn_org == url_result.asn_org == projection.asn_org
    assert facts.country == url_result.country_code == projection.country_code
    assert facts.netblock == url_result.netblock == projection.netblock
    assert facts.rdns == url_result.rdns == projection.rdns
    assert facts.asn is url_result.asn is None
    assert url_result.country_name == "United States"
