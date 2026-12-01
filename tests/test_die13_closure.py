"""DIE-13 closure: provenance lineage derived from the real collection mechanism.

Regression tests for the DIE-12 defect that assigned PROVIDER_REPORTED merely
because a LookupResult carried a source string and a timestamp. These tests are
offline: they construct concrete LookupResult sources and check the exact
Provenance outcome, including that fixtures, synthetic values and failures are
never promoted for eligibility.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    LookupResult,
    LookupStatus,
)
from core.intelligence.adapters import (
    _lookup_observation,
    observations_from_enrichment,
    observations_from_url_evaluation,
    observations_from_visual,
)
from core.intelligence.evidence import (
    CollectionStatus,
    EvidenceType,
    Provenance,
    VerificationDimension,
)
from core.models import DnsFacts
from core.relationships.eligibility import EligibilityOutcome, RelationshipEligibilityGate

# A genuinely recent collection time so freshness resolves to CURRENT.
NOW = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()


def _found(
    source: str,
    data: tuple[str, ...] = ("198.51.100.10",),
    collected_at: str | None = None,
) -> LookupResult:
    return LookupResult(LookupStatus.FOUND, data, source, collected_at or NOW)


def _provenance_for(source: str, evidence_type: EvidenceType = EvidenceType.DNS_A) -> Provenance:
    observation = _lookup_observation(
        domain="acmecorp-login.com",
        evidence_type=evidence_type,
        dimension=VerificationDimension.DNS,
        result=_found(source),
        provider_id=source.split(":")[0],
        collected_at=NOW,
    )
    assert observation is not None
    return observation.provenance


def test_native_dns_collection_is_direct_observation():
    assert _provenance_for("System DNS") is Provenance.DIRECT_OBSERVATION


def test_native_rdap_collection_is_direct_observation():
    assert _provenance_for("RDAP:arin") is Provenance.DIRECT_OBSERVATION
    assert _provenance_for("rdap.org") is Provenance.DIRECT_OBSERVATION


def test_native_ct_and_ptr_collection_is_direct_observation():
    assert _provenance_for("CT:controlled", EvidenceType.CERTIFICATE_OBSERVATION) is Provenance.DIRECT_OBSERVATION
    assert _provenance_for("PTR") is Provenance.DIRECT_OBSERVATION
    assert _provenance_for("IP infrastructure") is Provenance.DIRECT_OBSERVATION


def test_external_provider_response_is_provider_reported():
    assert _provenance_for("VirusTotal", EvidenceType.THREAT_REPORT) is Provenance.PROVIDER_REPORTED
    assert _provenance_for("ipinfo:lite") is Provenance.PROVIDER_REPORTED
    assert _provenance_for("whoisjson:whois+RDAP") is Provenance.PROVIDER_REPORTED


def test_unknown_source_is_never_upgraded_by_timestamp():
    assert _provenance_for("unknown") is Provenance.LEGACY_UNKNOWN
    assert _provenance_for("unlabeled-resolver") is Provenance.LEGACY_UNKNOWN


def test_fixture_source_stays_fixture_even_with_timestamp():
    assert _provenance_for("fixture:controlled") is Provenance.FIXTURE
    assert _provenance_for("OFFLINE FIXTURE") is Provenance.FIXTURE


def test_failed_lookup_is_not_promoted_to_evidence_lineage():
    failed = LookupResult(
        LookupStatus.LOOKUP_FAILED, None, "System DNS", NOW, detail="timeout"
    )
    observation = _lookup_observation(
        domain="acmecorp-login.com", evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS, result=failed,
        provider_id="dns", collected_at=NOW,
    )
    assert observation is not None
    assert observation.provenance is Provenance.LEGACY_UNKNOWN
    assert observation.current_observation_credit is False


def test_cache_hit_preserves_the_original_mechanism():
    observation = _lookup_observation(
        domain="acmecorp-login.com", evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS, result=_found("System DNS"),
        provider_id="dns", collected_at=NOW, from_cache=True,
    )
    assert observation is not None
    assert observation.status is CollectionStatus.CACHE_HIT
    assert observation.provenance is Provenance.DIRECT_OBSERVATION


def test_inspection_and_fixture_facts_keep_distinct_lineage():
    enrichment = DomainEnrichment("acmecorp-login.com", "acmecorp-login.com")
    inspected = observations_from_enrichment(
        "acmecorp-login.com", enrichment=enrichment,
        inspection={"final_url": "http://127.0.0.1:8123/v1.html",
                    "timestamp": NOW, "title": "Controlled Brand"},
        collected_at=NOW,
    )
    assert inspected and inspected[0].provenance is Provenance.DIRECT_OBSERVATION

    fixture = DnsFacts(a_records=("198.51.100.10",), source="OFFLINE FIXTURE",
                       observed_at=NOW)
    fallback = observations_from_enrichment(
        "acmecorp-login.com", facts=fixture, collected_at=NOW,
    )
    assert fallback and fallback[0].provenance is Provenance.FIXTURE
    assert fallback[0].current_observation_credit is False


def test_url_evaluation_observations_are_direct_browser_observations():
    records = observations_from_url_evaluation({
        "hostname": "acmecorp-login.com", "evaluated_at": NOW,
        "inspection": {"final_url": "http://127.0.0.1:8123/v1.html",
                       "timestamp": NOW, "title": "Controlled Brand"},
        "registration": {"registrar": "Controlled Registrar",
                         "registration_date": "2026-01-01"},
        "infrastructure": {"tls_issuer": "Controlled CA",
                           "tls_not_before": "2026-02-01"},
    })
    assert len(records) == 3
    for record in records:
        assert record["provenance"] == Provenance.DIRECT_OBSERVATION.value
    assert records[1]["source_times"]["registration_created_at"] == "2026-01-01"
    assert records[2]["source_times"]["certificate_issuance_at"] == "2026-02-01"


def test_visual_derived_lineage_is_preserved():
    class Method:
        status = "OBSERVED"
        method = "screenshot_hash"
        details = {}
        similarity = 0.99
        algorithm_version = "sha256"

    class VisualSet:
        enabled = True
        observed_at = NOW
        canonical_url = "http://127.0.0.1:8123/v1.html"
        screenshot_ref = {"sha256": "ab" * 32, "reference_id": "controlled"}
        methods = (Method(),)
        favicon_refs = ()
        tenant_id = None
        reference_version = "die13-controlled-1"
        algorithm_version = "sha256"
        uncertainty = ()

    observations = observations_from_visual(VisualSet(), domain="acmecorp-login.com")
    assert observations[0].provenance is Provenance.DIRECT_OBSERVATION
    derived = [item for item in observations if item.provenance is Provenance.DERIVED]
    assert derived and derived[0].derived_from == (observations[0].observation_id,)
    assert derived[0].transform_id == "VISUAL_SCREENSHOT_HASH"
    assert derived[0].reference_version == "die13-controlled-1"


def test_eligibility_gate_rejects_unknown_and_fixture_but_admits_native_collection():
    # Freshness is evaluated against wall-clock time; a module-level timestamp
    # goes stale in a long full-suite run, so compute it per invocation.
    now = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
    gate = RelationshipEligibilityGate()
    ctx = {"canonical_entity": "acmecorp-login.com",
           "tenant_id": "tenant-a", "comparator_kind": "DNS"}
    native = _lookup_observation(
        domain="acmecorp-login.com", evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS, result=_found("System DNS", collected_at=now),
        provider_id="dns", collected_at=now,
    )
    assert native is not None
    native_decision = gate.evaluate(native.to_dict(), context=ctx)
    assert native_decision.eligible is True

    unknown = _lookup_observation(
        domain="acmecorp-login.com", evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS, result=_found("unknown", collected_at=now),
        provider_id="unknown", collected_at=now,
    )
    fixture = _lookup_observation(
        domain="acmecorp-login.com", evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS, result=_found("fixture:controlled", collected_at=now),
        provider_id="fixture", collected_at=now,
    )
    assert unknown is not None and fixture is not None
    assert gate.evaluate(unknown.to_dict(), context=ctx).reason_codes == ("INCOMPLETE_LINEAGE",)
    assert gate.evaluate(fixture.to_dict(), context=ctx).reason_codes == ("PROVENANCE_FIXTURE",)
