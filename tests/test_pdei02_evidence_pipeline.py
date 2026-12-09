"""PDEI-02 evidence pipeline completeness, remediation, and experimental contract tests.

All tests run 100% offline with controlled fixtures and zero live network I/O.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import app as app_module
import persistence.service as persistence_service
from core import resolver as resolver_mod
from core.enrichment.cache import EnrichmentCache
from core.enrichment.infrastructure import IPINFO_LITE_ATTRIBUTION, IPINFO_LITE_LICENSE_REF
from core.enrichment.models import (
    DnsEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.intelligence.adapters import (
    observation_temporal_view,
    observations_from_enrichment,
)
from core.intelligence.evidence import EvidenceType, ObservationFreshness, Provenance, correlate
from core.progressive import BudgetLedger, CollectionEligibility, ProgressiveConfig, ProgressivePolicy
from core.providers import ipinfo as ip_mod
from core.providers import orchestration as orchestration_mod
from core.providers import whoisjson as wj_mod
from core.providers.enforcement import (
    DownstreamOperation,
    RuntimeMode,
    enforce_sink,
)
from core.schemas import DurableEvidenceRecordSchema, EvidenceObservationSchema
from experiments.hcd.evidence_normalization import (
    EXPERIMENTAL_COMPATIBILITY_SUMMARY,
    normalize_abuseipdb_response,
    normalize_dnsniffer_response,
    normalize_otx_response,
    normalize_pulsedive_response,
    normalize_whoisfreaks_response,
)

NOW = "2026-12-09T09:00:00+00:00"
NOW_DT = datetime(2026, 12, 9, 9, 0, tzinfo=timezone.utc)

WHOIS_FIXTURE = {
    "name": "acmecorp-login.example",
    "registered": True,
    "status": ["clientTransferProhibited", "serverDeleteProhibited"],
    "nameserver": ["a.iana-servers.net.", "b.iana-servers.net."],
    "created": "1995-08-14 04:00:00",
    "changed": "2024-08-14 04:00:00",
    "expires": "2026-08-13 04:00:00",
    "registrar": {"id": "376", "name": "IANA"},
    "dnssec": "unsigned",
    "whoisserver": "whois.iana.org",
}

IPINFO_FIXTURE = {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
    "country_code": "US",
    "country": "United States",
    "continent_code": "NA",
    "continent": "North America",
}


class _StubAccountant:
    def __init__(self) -> None:
        self.reservations: list[dict] = []
        self.finalized: list[str] = []

    def reserve(self, **kwargs):
        self.reservations.append(dict(kwargs))
        return SimpleNamespace(
            reservation_id=f"res-{len(self.reservations)}",
            allowed=True,
            reason_code="RESERVED",
        )

    def finalize(self, reservation_id, **kwargs):
        self.finalized.append(str(getattr(kwargs.get("status"), "value", kwargs.get("status"))))
        return SimpleNamespace(reservation_id=reservation_id, status=kwargs.get("status"))

    def report(self, **kwargs):
        return {"durable": True, "reservations": len(self.reservations)}

    def close(self):
        return None


def test_whoisjson_and_ipinfo_complete_existing_app_resolver_and_normalization(monkeypatch):
    monkeypatch.setattr(
        orchestration_mod,
        "load_whoisjson_key",
        lambda **kwargs: wj_mod.Secret("controlled-test-wj-key"),
    )
    wj_calls: list[dict] = []
    ip_calls: list[dict] = []

    class _WjTransport:
        def request(self, req):
            wj_calls.append(req.safe_dict())
            return wj_mod.TransportResponse(
                200,
                json.dumps(WHOIS_FIXTURE).encode("utf-8"),
                {"Remaining-Requests": "843"},
            )

    class _IpTransport:
        def request(self, req):
            ip_calls.append(req.safe_dict())
            return ip_mod.TransportResponse(
                200,
                json.dumps(IPINFO_FIXTURE).encode("utf-8"),
            )

    monkeypatch.setattr(
        resolver_mod,
        "lookup_dns",
        lambda host, *a, **k: DnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, data=("8.8.8.8",), source="System DNS", checked_at=NOW)
        ),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_rdap",
        lambda dom, *a, **k: LookupResult(
            LookupStatus.LOOKUP_FAILED, source="RDAP:controlled", checked_at=NOW, detail="HTTP_STATUS"
        ),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_certificates",
        lambda *a, **k: LookupResult(LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_reputation",
        lambda *a, **k: LookupResult(LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_ip",
        lambda ip, *a, **k: IpInfrastructure(
            ip,
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="GOGL", handle="NET-8-8-8-0", country_code="US"),
                source="RDAP:arin",
                checked_at=NOW,
            ),
            ptr=LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW),
        ),
    )

    config = ProgressiveConfig(
        ipinfo=True,
        whoisjson_whois=True,
        owner_authorization="pdei02-controlled-owner",
        environment="experimental",
        quota_available=lambda: True,
        now_fn=lambda: NOW_DT,
    )
    wj_acc = _StubAccountant()
    ip_acc = _StubAccountant()
    monkeypatch.setattr(app_module.app.state, "progressive_config", config, raising=False)
    monkeypatch.setattr(app_module.app.state, "progressive_policy", ProgressivePolicy(), raising=False)
    monkeypatch.setattr(app_module.app.state, "provider_enricher", None, raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_transport", _WjTransport(), raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_accountant", wj_acc, raising=False)
    monkeypatch.setattr(app_module.app.state, "ipinfo_transport", _IpTransport(), raising=False)
    monkeypatch.setattr(app_module.app.state, "ipinfo_accountant", ip_acc, raising=False)

    resolver = app_module._build_progressive_resolver(
        online=True,
        cache=EnrichmentCache(),
        eligibility=CollectionEligibility(candidate_eligible=True),
        budget=BudgetLedger(),
        organization_id="org-pdei02",
        investigation_id="inv-pdei02",
    )
    facts, enrichment = resolver.resolve("acmecorp-login.example", "acmecorp-login.example")
    assert len(wj_calls) == 1
    assert len(ip_calls) == 1
    assert wj_acc.reservations[0]["organization_id"] == "org-pdei02"
    assert ip_acc.reservations[0]["organization_id"] == "org-pdei02"

    observations = observations_from_enrichment(
        "acmecorp-login.example",
        enrichment=enrichment,
        facts=facts,
        collected_at=NOW,
        scan_started_at=NOW,
    )
    wj_obs = [o for o in observations if o.evidence_type is EvidenceType.RDAP_REGISTRATION]
    ip_obs = [o for o in observations if "ipinfo" in (o.provider_id + o.upstream_source).lower()]
    assert len(wj_obs) == 1
    assert len(ip_obs) == 1

    # WhoisJSON completeness & enforcement
    wj = wj_obs[0]
    assert wj.provider_id == "whoisjson"
    assert "IANA" in (wj.value or "")
    assert "376" in (wj.value or "")
    assert "1995-08-14" in (wj.value or "")
    assert "2026-08-13" in (wj.value or "")
    assert wj.license_ref and "WhoisJSON" in wj.license_ref
    assert wj.attribution and "WhoisJSON" in wj.attribution
    assert wj.comparison_parameters["registrar_id"] == "376"
    assert wj.comparison_parameters["dnssec"] == "unsigned"
    assert wj.comparison_parameters["whoisserver"] == "whois.iana.org"
    assert wj.comparison_parameters["registration_created_at"] == "1995-08-14T04:00:00Z"
    assert "REGISTRATION_TIME_UTC_UNVERIFIED" in wj.uncertainty
    assert observation_temporal_view(wj)["registration_created_at"] == "1995-08-14T04:00:00Z"

    # WhoisJSON passes persistence/display enforcement and still denies export/external AI
    wj_dict = wj.to_dict()
    assert enforce_sink(wj_dict, DownstreamOperation.POSTGRES_PERSISTENCE, runtime_mode=RuntimeMode.CONTROLLED_TEST).allow is True
    assert enforce_sink(wj_dict, DownstreamOperation.CUSTOMER_DISPLAY, runtime_mode=RuntimeMode.CONTROLLED_TEST).allow is True
    assert enforce_sink(wj_dict, DownstreamOperation.EXPORT, runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION).allow is False
    assert enforce_sink(wj_dict, DownstreamOperation.EXTERNAL_AI, runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION).allow is False

    # IPinfo completeness & enforcement
    ip_o = ip_obs[0]
    assert ip_o.provider_id == "ipinfo"
    assert ip_o.observed_at is None
    assert ip_o.license_ref == IPINFO_LITE_LICENSE_REF
    assert IPINFO_LITE_ATTRIBUTION in (ip_o.attribution or "")
    assert ip_o.comparison_parameters["asn"] == "AS15169"
    assert ip_o.comparison_parameters["asn_org"] == "Google LLC"
    assert ip_o.comparison_parameters["asn_domain"] == "google.com"
    assert ip_o.comparison_parameters["country"] == "United States"
    assert ip_o.comparison_parameters["country_code"] == "US"
    assert ip_o.comparison_parameters["continent"] == "North America"
    assert ip_o.comparison_parameters["continent_code"] == "NA"
    assert enforce_sink(ip_o.to_dict(), DownstreamOperation.POSTGRES_PERSISTENCE, runtime_mode=RuntimeMode.CONTROLLED_TEST).allow is True

    # DnsFactsSchema preserves provider fields separately from native registration
    facts_dto = app_module._to_dns_facts_schema(facts)
    assert facts_dto.provider_asn_domain == "google.com"
    assert facts_dto.provider_country == "United States"
    assert facts_dto.provider_country_code == "US"
    assert facts_dto.provider_continent == "North America"
    assert facts_dto.provider_observed_at is None

    # Deduplication on exact replay
    corr = correlate(observations + observations)
    assert corr.duplicates_collapsed == len(observations)


def test_durable_row_roundtrip_preserves_unknown_observed_at_and_value():
    ip_row = {
        "id": "obs-ip-1",
        "organization_id": "org-1",
        "investigation_id": "inv-1",
        "canonical_entity": "acmecorp.example",
        "observation_type": "IP_INFRASTRUCTURE",
        "source": "ipinfo",
        "source_record_id": "rec-1",
        "content_fingerprint": "a" * 64,
        "source_observed_at": NOW,  # DB NOT NULL fallback from collected_at
        "collected_at": NOW,
        "lifecycle_status": "ACTIVE",
        "provenance": {
            "provider_id": "ipinfo",
            "license_ref": IPINFO_LITE_LICENSE_REF,
            "attribution": IPINFO_LITE_ATTRIBUTION,
            "provenance": "PROVIDER_REPORTED",
        },
        "restrictions": ["ATTRIBUTION_REQUIRED", "SHARE_ALIKE_SA_4.0"],
        "schema_version": "1",
        "payload": {
            "normalized": {
                "domain": "8.8.8.8",
                "provider_id": "ipinfo",
                "upstream_source": "ipinfo:lite",
                "value": "ASN=AS15169; ASN organization=Google LLC (observation time unknown)",
                "status": "OBSERVED",
                "freshness": "UNKNOWN",
                "observation_freshness": "UNKNOWN",
                "collection_outcome": "SUCCESS_WITH_VALUE",
                "polarity": "POSITIVE",
                "observed_at": None,
                "source_observed_at_known": False,
                "collected_at": NOW,
                "provenance": "PROVIDER_REPORTED",
                "comparison_parameters": {"asn": "AS15169", "asn_org": "Google LLC"},
                "uncertainty": ["NO_OBSERVATION_TIME"],
            },
            "comparison_fields": {"asn": "AS15169"},
            "comparison_kind": "infrastructure",
        },
    }
    normalized = persistence_service._normalize_durable_row(ip_row)
    assert normalized is not None
    assert normalized["observed_at"] is None  # NEVER fabricated from collected_at
    assert normalized["collected_at"] == NOW
    assert normalized["domain"] == "8.8.8.8"
    assert normalized["status"] == "OBSERVED"
    assert normalized["data_provenance"] == "PROVIDER_REPORTED"
    item = persistence_service._history_item(normalized)
    schema = DurableEvidenceRecordSchema(**item)
    assert schema.observed_at is None
    assert schema.collected_at == NOW
    assert schema.value and "AS15169" in schema.value
    assert schema.provider_id == "ipinfo"
    assert schema.upstream_source == "ipinfo:lite"
    assert schema.data_provenance == "PROVIDER_REPORTED"
    assert schema.freshness == "UNKNOWN"


def test_experimental_providers_offline_normalization_and_policy_denial():
    wf_obs = normalize_whoisfreaks_response(
        {
            "domain_name": "acmecorp-login.example",
            "domain_registered": "yes",
            "create_date": "2024-01-10",
            "update_date": "2024-06-01",
            "expiry_date": "2026-01-10",
            "query_time": "2026-12-01 10:00:00",
            "domain_registrar": {"registrar_name": "Example Registrar"},
            "domain_status": ["clientTransferProhibited"],
            "name_servers": ["ns1.example.net"],
        },
        collected_at=NOW,
        historical=True,
    )
    assert len(wf_obs) == 1
    assert wf_obs[0].provider_id == "whoisfreaks"
    assert wf_obs[0].observation_freshness is ObservationFreshness.HISTORICAL
    assert wf_obs[0].current_observation_credit is False

    dn_obs = normalize_dnsniffer_response(
        {
            "data": [
                {
                    "name": "acmecorp-login.example",
                    "tld": "example",
                    "cert_issuer": "Let's Encrypt",
                    "cert_valid_from": "2026-10-01T00:00:00Z",
                    "cert_last_seen": "2026-11-15T00:00:00Z",
                    "in_zone_file_at": "2026-10-02T00:00:00Z",
                }
            ]
        },
        collected_at=NOW,
    )
    assert len(dn_obs) == 1
    assert dn_obs[0].provider_id == "dnsniffer"
    assert dn_obs[0].evidence_type is EvidenceType.CERTIFICATE_OBSERVATION
    assert dn_obs[0].observation_freshness is ObservationFreshness.HISTORICAL

    ab_obs = normalize_abuseipdb_response(
        {
            "data": {
                "ipAddress": "203.0.113.55",
                "abuseConfidenceScore": 85,
                "totalReports": 12,
                "numDistinctUsers": 4,
                "lastReportedAt": "2026-11-20T12:00:00Z",
                "isp": "Example Hosting",
                "countryCode": "NL",
                "usageType": "Data Center/Web Hosting/Transit",
            }
        },
        collected_at=NOW,
    )
    assert len(ab_obs) == 1
    assert ab_obs[0].provider_id == "abuseipdb"
    assert ab_obs[0].comparison_parameters["abuse_confidence_score"] == 85
    assert ab_obs[0].comparison_parameters["total_reports"] == 12

    pd_obs = normalize_pulsedive_response(
        {
            "results": [
                {
                    "iid": "99",
                    "indicator": "acmecorp-login.example.com",
                    "type": "domain",
                    "stamp_seen": "2026-11-18T08:00:00Z",
                    "summary": {"threats": [{"category": "phishing"}]},
                }
            ]
        },
        collected_at=NOW,
    )
    assert len(pd_obs) == 1
    assert pd_obs[0].provider_id == "pulsedive"
    assert "phishing" in (pd_obs[0].value or "")

    otx_obs = normalize_otx_response(
        {
            "indicators": [
                {
                    "id": "501",
                    "indicator": "acmecorp-login.example.com",
                    "type": "domain",
                    "created": "2026-11-10T00:00:00Z",
                }
            ]
        },
        collected_at=NOW,
        pulse={"id": "pulse-1", "TLP": "white", "tags": ["phishing", "brand-abuse"]},
    )
    assert len(otx_obs) == 1
    assert otx_obs[0].provider_id == "otx"
    assert otx_obs[0].comparison_parameters["tlp"] == "white"

    # Empty auth-only OTX response produces 0 observations (never fabricated)
    assert normalize_otx_response({"count": 0, "results": []}, collected_at=NOW) == []

    # ALL five experimental providers remain denied at durable/customer sinks
    for obs in (wf_obs[0], dn_obs[0], ab_obs[0], pd_obs[0], otx_obs[0]):
        rec = obs.to_dict()
        # API schema compatibility check
        EvidenceObservationSchema.from_observation(obs)
        allowed_persist, _ = persistence_service._operation_allowed(
            rec, DownstreamOperation.POSTGRES_PERSISTENCE, runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION
        )
        allowed_display, _ = persistence_service._operation_allowed(
            rec, DownstreamOperation.CUSTOMER_DISPLAY, runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION
        )
        assert allowed_persist is False, f"{obs.provider_id} must not be persisted"
        assert allowed_display is False, f"{obs.provider_id} must not be displayed"

    # URLhaus stays blocked; WhoisDS stays replay-only
    assert EXPERIMENTAL_COMPATIBILITY_SUMMARY["URLhaus"]["mapped_evidence_type"] == "BLOCKED"
    assert EXPERIMENTAL_COMPATIBILITY_SUMMARY["WhoisDS"]["mapped_evidence_type"] == "REPLAY_ONLY"
    whoisds_allowed, _ = persistence_service._operation_allowed(
        {"provider_id": "whoisds", "observation_id": "x"},
        DownstreamOperation.POSTGRES_PERSISTENCE,
        runtime_mode=RuntimeMode.CONTROLLED_TEST,
    )
    assert whoisds_allowed is False


def test_resolver_reuses_shared_ip_provider_labels_without_starving_later_candidates(monkeypatch):
    """Shared IP across >4 candidates in one scan must not exhaust provider_requests on duplicates."""
    import core.resolver as resolver_mod
    from core.enrichment.cache import EnrichmentCache
    from core.progressive import BudgetLedger, CollectionEligibility, ProgressiveConfig, ProgressivePolicy

    dns = DnsEnrichment(a=LookupResult(LookupStatus.FOUND, data=("8.8.8.8",), source="System DNS", checked_at=NOW))
    monkeypatch.setattr(resolver_mod, "lookup_dns", lambda *a, **k: dns)
    monkeypatch.setattr(
        resolver_mod,
        "lookup_rdap",
        lambda *a, **k: LookupResult(LookupStatus.FOUND, data=Registration(registrar="Controlled", registration_date=NOW), source="RDAP:controlled", checked_at=NOW),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_certificates",
        lambda *a, **k: LookupResult(LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_reputation",
        lambda *a, **k: LookupResult(LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW),
    )
    monkeypatch.setattr(
        resolver_mod,
        "lookup_ip",
        lambda ip, *a, **k: IpInfrastructure(
            ip,
            registration=LookupResult(LookupStatus.FOUND, data=NetworkRegistration(name="GOGL", country_code="US"), source="RDAP:arin", checked_at=NOW),
            ptr=LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW),
        ),
    )

    calls: list[tuple[str, ...]] = []

    class _IpTransport:
        def request(self, req):
            return ip_mod.TransportResponse(200, json.dumps(IPINFO_FIXTURE).encode("utf-8"))

    owner_auth = "owner-approved-controlled-pdei02"
    ip_transport = _IpTransport()
    ip_enricher = orchestration_mod.IpinfoProviderEnricher(
        enabled=True,
        owner_authorization=owner_auth,
        transport=ip_transport,
        enable_live_transport=False,
        environment="experimental",
        account_request_ceiling=4,
    )

    def counting_enricher(addresses: tuple[str, ...]):
        calls.append(tuple(addresses))
        return ip_enricher(addresses)

    ledger = BudgetLedger()  # max_provider_requests = 4
    resolver = resolver_mod.DynamicResolver(
        "fixtures.json",
        online=True,
        cache=EnrichmentCache(),
        provider_enricher=counting_enricher,
        progressive_policy=ProgressivePolicy(),
        progressive_config=ProgressiveConfig(
            ipinfo=True,
            owner_authorization=owner_auth,
            environment="experimental",
            quota_available=lambda: True,
        ),
        budget_ledger=ledger,
        eligibility=CollectionEligibility(candidate_eligible=True),
    )

    for idx in range(6):
        facts, enrichment = resolver.resolve(f"cand{idx}.acmecorp.example", f"cand{idx}.acmecorp.example")
        assert facts is not None
        assert facts.asn == "AS15169", f"candidate {idx} lost IPinfo ASN"
        assert facts.asn_org == "Google LLC", f"candidate {idx} lost IPinfo ASN org"
        assert "8.8.8.8" in (enrichment.provider_labels or {})

    assert len(calls) == 1
    assert ledger.used("provider_requests") == 1
