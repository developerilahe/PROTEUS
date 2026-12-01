"""DIE-07A: infrastructure projection semantics (offline, no provider calls).

Exact before/after semantics for ASN, ASN organization, registration country,
observation time and attribution. Legacy keys stay readable; conflicting provider
and registration observations are preserved side by side, never reconciled.
"""
from __future__ import annotations

from dataclasses import dataclass

from core.ai_analyst import _EXPLAIN_SYSTEM, _safe_finding_snapshot
from core.enrichment.infrastructure import (
    IPINFO_LITE_ATTRIBUTION,
    IPINFO_LITE_LICENSE_REF,
    ProviderIpLabels,
    infrastructure_facts_view,
    project_infrastructure,
)
from core.enrichment.models import (
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
)
from core.exporters import _facts_dict, generate_misp_event, generate_takedown_report
from core.intel import build_geo_data, build_osint_matrix
from core.models import Candidate, DnsFacts, Finding

CHECKED = "2026-11-28T09:00:00+00:00"
COLLECTED = "2026-11-28T09:00:05+00:00"
OBSERVED = "2026-11-20T12:00:00+00:00"
IP1 = "1.1.1.1"
IP2 = "9.9.9.9"
RIR = "rir.example"
PTR_SOURCE = "DNS resolver 192.0.2.53"


@dataclass(frozen=True)
class ProviderFacts(DnsFacts):
    """DnsFacts plus the explicit fields the owner wires in production."""

    provider_asn: str | None = None
    provider_asn_org: str | None = None
    provider_asn_domain: str | None = None
    provider_country: str | None = None
    provider_country_code: str | None = None
    provider_continent: str | None = None
    provider_source: str | None = None
    provider_observed_at: str | None = None
    provider_collected_at: str | None = None
    license_ref: str | None = None
    attribution: str | None = None
    network_registration_name: str | None = None
    network_registration_country: str | None = None
    ip: str | None = None
    ip_version: int | None = None
    asn_basis: str | None = None
    country_basis: str | None = None


def _network(name="GOGL", handle="NET-GOGL", start=IP1, end="1.1.1.255", country="US"):
    return NetworkRegistration(
        name=name, handle=handle, start_address=start, end_address=end,
        country_code=country,
    )


def _row(address=IP1, **kwargs):
    return IpInfrastructure(
        address,
        registration=LookupResult(LookupStatus.FOUND, _network(**kwargs), RIR, CHECKED),
        ptr=LookupResult(LookupStatus.FOUND, ("host.example.",), PTR_SOURCE, CHECKED),
    )


def _labels(**overrides):
    values = dict(
        ip=IP1, source="ipinfo:lite", asn="AS15169", asn_org="Google LLC",
        asn_domain="google.com", country="United States", country_code="US",
        continent="North America", observed_at=None, collected_at=COLLECTED,
        license_ref=IPINFO_LITE_LICENSE_REF, attribution=IPINFO_LITE_ATTRIBUTION,
    )
    values.update(overrides)
    return ProviderIpLabels(**values)


def _finding(facts):
    candidate = Candidate(
        domain="login.example.test", ascii_form="login.example.test",
        registrable="example.test", family="keyword", rule="brand_plus_token",
    )
    return Finding(brand="example", candidate=candidate, facts=facts, signals=())


# --- ASN and ASN organization ------------------------------------------------


def test_before_after_asn_population_and_registration_name_is_not_asn_org():
    row = _row()
    before = project_infrastructure([row], collected_at=COLLECTED)
    assert before.asn is None
    assert before.asn_org == "GOGL"  # legacy readable value
    assert "unverified" in before.asn_basis
    assert before.legacy_unverified == ("asn_org", "country_code")
    assert before.provider_asn is None and before.provider_asn_org is None
    assert before.network_registration_name == "GOGL"
    assert before.network_registration_handle == "NET-GOGL"

    after = project_infrastructure([row], collected_at=COLLECTED, provider_labels=_labels())
    assert after.asn == after.provider_asn == "AS15169"
    assert after.asn_org == after.provider_asn_org == "Google LLC"
    assert after.asn_basis == "provider reported / observation time unknown"
    assert after.provider_asn_domain == "google.com"
    # The registration name remains separate and is never promoted to ASN org.
    assert after.network_registration_name == "GOGL"
    assert after.legacy_unverified == ()
    assert dict(after.field_basis)["network_registration_name"].startswith("RDAP")


def test_network_handle_looking_like_an_asn_is_never_inferred():
    row = _row(name=None, handle="AS64500")
    projection = project_infrastructure([row], collected_at=COLLECTED)
    assert projection.asn is None
    assert projection.asn_org is None
    assert projection.network_registration_handle == "AS64500"

    with_labels = project_infrastructure(
        [row], collected_at=COLLECTED, provider_labels=_labels(asn=None, asn_org=None)
    )
    assert with_labels.asn is None and with_labels.asn_org is None


# --- country and conflicts ---------------------------------------------------


def test_registration_country_is_not_provider_geography():
    row = _row()
    projection = project_infrastructure([row], collected_at=COLLECTED)
    assert projection.country_code == projection.network_registration_country == "US"
    assert projection.provider_country is None and projection.provider_continent is None
    assert "not a physical server location" in projection.country_basis

    labeled = project_infrastructure(
        [row], collected_at=COLLECTED,
        provider_labels=_labels(country="The Netherlands", country_code="NL", continent="Europe"),
    )
    assert labeled.country_code == "US"  # legacy key unchanged
    assert labeled.network_registration_country == "US"
    assert labeled.provider_country == "The Netherlands"
    assert labeled.provider_country_code == "NL"
    assert labeled.provider_continent == "Europe"
    assert len(labeled.conflicts) == 2
    conflict = [item for item in labeled.conflicts
                if item["field"] == "provider_country_vs_registration_country"][0]
    assert conflict["provider_value"] == "NL" and conflict["registration_value"] == "US"
    assert conflict["semantics"] == "different fields; not reconciled"


def test_conflicting_asn_organizations_are_preserved_separately():
    projection = project_infrastructure(
        [_row()], collected_at=COLLECTED,
        provider_labels=_labels(asn_org="Wikimedia Foundation Inc.", country="United States"),
    )
    assert projection.asn_org == "Wikimedia Foundation Inc."
    assert projection.network_registration_name == "GOGL"
    assert any(
        item["field"] == "asn_org_vs_network_registration_name"
        and item["provider_value"] == "Wikimedia Foundation Inc."
        and item["registration_value"] == "GOGL"
        for item in projection.conflicts
    )
    view = infrastructure_facts_view(projection.facts_view)
    assert view["conflicts"] == projection.conflicts


# --- observation time and provenance -----------------------------------------


def test_unknown_observation_time_is_never_replaced_by_collection_time():
    projection = project_infrastructure(
        [_row()], collected_at=COLLECTED, provider_labels=_labels()
    )
    assert projection.provider_observed_at is None
    assert projection.provider_collected_at == COLLECTED
    assert projection.provider_observed_at != projection.provider_collected_at
    assert "observation time unknown" in projection.provider_provenance
    # Registration/PTR observations keep their genuine checked_at timestamp.
    assert projection.observations[0].observed_at == CHECKED
    assert projection.observations[0].collected_at == COLLECTED

    known = project_infrastructure(
        [_row()], collected_at=COLLECTED,
        provider_labels=_labels(observed_at=OBSERVED, collected_at=COLLECTED),
    )
    assert known.provider_observed_at == OBSERVED
    assert known.asn_basis == "provider reported"
    assert known.provider_provenance == "provider reported"


def test_provider_labels_are_scoped_to_one_canonical_ip():
    first, second = _row(IP1), _row(IP2, start="9.9.9.0", end="9.9.9.255")
    by_ip = {IP2: _labels(ip=IP2)}
    primary_first = project_infrastructure([first, second], collected_at=COLLECTED, provider_labels=by_ip)
    assert primary_first.primary is not None and primary_first.primary.address == IP1
    assert primary_first.asn is None  # no cross-IP inference

    only_second = project_infrastructure([second], collected_at=COLLECTED, provider_labels=by_ip)
    assert only_second.ip == IP2 and only_second.asn == "AS15169"


def test_explicit_provider_labels_can_arrive_on_legacy_facts_object():
    @dataclass(frozen=True)
    class FactsWithLabels:
        source: str = "LIVE PUBLIC"
        asn_org: str = "GOGL"
        country: str = "US"
        provider_labels: object = None

    facts = FactsWithLabels(provider_labels=_labels())
    projection = project_infrastructure([_row()], facts=facts, collected_at=COLLECTED)
    assert projection.asn == "AS15169"
    assert projection.asn_org == "Google LLC"
    assert projection.provider_observed_at is None


# --- attribution and legacy representations ----------------------------------


def test_license_and_attribution_are_explicit_in_projections_and_exports():
    projection = project_infrastructure(
        [_row()], collected_at=COLLECTED, provider_labels=_labels()
    )
    assert projection.license_ref == IPINFO_LITE_LICENSE_REF
    assert projection.attribution == IPINFO_LITE_ATTRIBUTION
    facts = ProviderFacts(
        a_records=(IP1,), registrar="Example Registrar", source="LIVE PUBLIC",
        asn="AS15169", asn_org="Google LLC", country="US",
        provider_asn="AS15169", provider_asn_org="Google LLC",
        provider_country="United States", provider_continent="North America",
        provider_observed_at=None, provider_collected_at=COLLECTED,
        license_ref=IPINFO_LITE_LICENSE_REF, attribution=IPINFO_LITE_ATTRIBUTION,
        network_registration_name="GOGL", network_registration_country="US",
        ip=IP1, ip_version=4,
    )
    exported = _facts_dict(facts)
    assert exported["license_ref"] == IPINFO_LITE_LICENSE_REF
    assert exported["attribution"] == IPINFO_LITE_ATTRIBUTION
    assert exported["provider_asn_org"] == "Google LLC"
    assert exported["network_registration_name"] == "GOGL"

    report = generate_takedown_report(_finding(facts))
    assert IPINFO_LITE_ATTRIBUTION in report
    assert "ASN org (provider):Google LLC" in report

    misp = generate_misp_event(_finding(facts))["Event"]["Attribute"]
    assert any(item.get("comment") and IPINFO_LITE_ATTRIBUTION in item["comment"] for item in misp)
    assert any(item.get("value") == IPINFO_LITE_ATTRIBUTION for item in misp)


def test_geo_and_osint_text_do_not_claim_physical_location_or_ownership():
    facts = ProviderFacts(
        a_records=(IP1,), registrar="Example Registrar", source="LIVE PUBLIC",
        country="US", asn="AS15169", asn_org="Google LLC",
        provider_asn="AS15169", provider_asn_org="Google LLC",
        provider_country="The Netherlands", provider_country_code="NL",
        provider_continent="Europe", provider_observed_at=None,
        license_ref=IPINFO_LITE_LICENSE_REF, attribution=IPINFO_LITE_ATTRIBUTION,
        network_registration_name="GOGL", network_registration_country="US",
    )
    geo = build_geo_data([_finding(facts)])[0]
    assert geo["code"] == "US"  # legacy grouping key preserved
    assert geo["registration_country"] == ["US"]
    assert geo["provider_country"] == ["The Netherlands"]
    assert geo["provider_continent"] == ["Europe"]
    assert geo["physical_server_location"] is None
    assert geo["asn_org_is_site_owner"] is False
    assert geo["attribution"] == [IPINFO_LITE_ATTRIBUTION]

    matrix = build_osint_matrix("example", _finding(facts))
    hosting = [s for section in matrix["sections"] for s in section["sources"] if s["name"] == "Censys"][0]
    assert "Google LLC" in hosting["conclusion"] and "GOGL" in hosting["conclusion"]
    assert "not ASN org" in hosting["conclusion"]
    assert IPINFO_LITE_ATTRIBUTION in hosting["conclusion"]


def test_ai_snapshot_and_prompt_carry_the_semantics():
    facts = ProviderFacts(
        a_records=(IP1,), registrar="Example Registrar", source="LIVE PUBLIC",
        asn="AS15169", asn_org="GOGL", country="US",
        provider_asn="AS15169", provider_asn_org="Google LLC",
        provider_country="US", provider_observed_at=None, provider_collected_at=COLLECTED,
        license_ref=IPINFO_LITE_LICENSE_REF, attribution=IPINFO_LITE_ATTRIBUTION,
        network_registration_name="GOGL",
    )
    snapshot = _safe_finding_snapshot("login.example.test", {"facts": _facts_dict(facts)})
    data = snapshot["facts"]
    assert data["provider_asn"] == "AS15169"
    assert data["provider_asn_org"] == "Google LLC"
    assert data["network_registration_name"] == "GOGL"
    assert data["provider_observed_at"] is None
    assert data["provider_collected_at"] == COLLECTED
    assert data["attribution"] == IPINFO_LITE_ATTRIBUTION
    assert "not a physical server location" in _EXPLAIN_SYSTEM
    assert "never website" in _EXPLAIN_SYSTEM
    assert "a verified abuse desk" in _EXPLAIN_SYSTEM


def test_legacy_payload_stays_readable_and_unverified_without_fabrication():
    legacy = DnsFacts.from_dict({
        "a_records": [IP1], "asn": "AS12345", "asn_org": "GOGL",
        "country": "US", "source": "LIVE PUBLIC", "observed_at": CHECKED,
    })
    assert legacy.asn == "AS12345" and legacy.asn_org == "GOGL" and legacy.country == "US"
    exported = _facts_dict(legacy)
    assert exported["asn"] == "AS12345"
    assert exported["asn_org"] == "GOGL"
    assert exported["country"] == "US"
    assert exported["provider_asn"] is None
    assert exported["provider_asn_org"] is None
    assert exported["provider_country"] is None
    assert exported["provider_observed_at"] is None
    assert exported["license_ref"] is None and exported["attribution"] is None
    assert exported["legacy_unverified"] == ["asn_org", "country"]

    report = generate_takedown_report(_finding(legacy))
    assert "GOGL" in report
    assert "not a physical server location" in report
    assert "not a confirmed abuse desk" in report
    hosting_report = generate_takedown_report(_finding(legacy), "Hosting Provider")
    assert "not a verified abuse desk" in hosting_report
    assert "Hosting abuse desk — GOGL" not in hosting_report
