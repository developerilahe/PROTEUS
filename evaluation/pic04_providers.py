"""PIC-04 provider-contract probes and integration-flow validation (offline).

    python -m evaluation.pic04_providers --phase before
    python -m evaluation.pic04_providers --phase after
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.enrichment.models import (  # noqa: E402
    Certificate, DomainEnrichment, DnsEnrichment, LookupResult, LookupStatus, Registration,
)
from core.intelligence.adapters import observations_from_enrichment  # noqa: E402
from core.intelligence.evidence import (  # noqa: E402
    EvidenceType, SourceIndependence, VerificationDimension, correlate, make_observation,
)
from core.models import Candidate, DnsFacts  # noqa: E402
from core.providers.ipinfo import MalformedResponse, validate_lite_payload  # noqa: E402
from core.providers.whoisjson import (  # noqa: E402
    AdapterCapability, SchemaValidationError, evidence_from_observation,
    merge_registration, validate_response,
)
from core.schemas import EvidenceObservationSchema  # noqa: E402
from core.verification import EvidencePolarity, assess_verification  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-04"
COLLECTED = "2026-12-01T00:00:00Z"
CHECKED = "2026-12-01T00:00:00+00:00"


def _obs(**kw):
    base = dict(domain="acmecorp.example", evidence_type=EvidenceType.DNS_A,
                dimension=VerificationDimension.DNS, provider_id="system-dns",
                upstream_source="System DNS", observed_at=CHECKED,
                collected_at="2026-12-01T00:01:00+00:00",
                polarity=EvidencePolarity.POSITIVE, value="203.0.113.10")
    base.update(kw)
    return make_observation(**base)


def probes() -> dict[str, Any]:
    results: dict[str, Any] = {}

    def rec(name, passed, detail):
        results[name] = {"invariant_holds": bool(passed), "detail": detail}

    # P1 subject mismatch must be rejected
    try:
        obs = validate_response(
            "whois", {"name": "victim.com", "registered": True},
            collection_time=COLLECTED, query_domain="attacker.com")
        rec("whoisjson_subject_mismatch_rejected", False,
            f"accepted with entity={obs.entity!r} for query attacker.com")
    except SchemaValidationError as exc:
        rec("whoisjson_subject_mismatch_rejected",
            "SUBJECT_MISMATCH" in exc.reasons, f"rejected: {exc.reasons}")

    # P2 matching subject (case/trailing-dot variants) accepted
    try:
        obs = validate_response(
            "whois", {"name": "EXAMPLE.com.", "registered": True},
            collection_time=COLLECTED, query_domain="example.com")
        rec("whoisjson_subject_match_accepted", obs.entity == "example.com",
            f"entity={obs.entity!r}")
    except SchemaValidationError as exc:
        rec("whoisjson_subject_match_accepted", False, f"rejected: {exc.reasons}")

    # P3 stored timestamp fields are normalized ISO-Z
    obs = validate_response(
        "whois", {"name": "a.com", "created": "2019-04-02 00:00:00",
                  "expires": "2030-01-01T05:00:00+05:00"},
        collection_time=COLLECTED, query_domain="a.com")
    rec("whoisjson_timestamp_fields_normalized",
        obs.fields.get("created") == "2019-04-02T00:00:00Z"
        and obs.fields.get("expires") == "2030-01-01T00:00:00Z",
        f"created={obs.fields.get('created')!r} expires={obs.fields.get('expires')!r}")

    # P4 same instant, different formats -> no false conflict in merge
    ev = evidence_from_observation(
        AdapterCapability.WHOIS_FALLBACK, "whois",
        validate_response("whois", {"name": "a.com", "created": "2019-04-02 00:00:00",
                                    "registrar": {"name": "R"}},
                          collection_time=COLLECTED, query_domain="a.com"))
    merged = merge_registration({"registration_date": "2019-04-02T00:00:00Z"}, ev)
    rec("whoisjson_merge_no_false_timestamp_conflict",
        not merged.conflicts and merged.provider_only.get("registrar") == "R",
        f"conflicts={merged.conflicts} provider_only={merged.provider_only}")

    # P5 genuinely different instants -> conflict preserved, native wins
    ev2 = evidence_from_observation(
        AdapterCapability.WHOIS_FALLBACK, "whois",
        validate_response("whois", {"name": "a.com", "created": "2021-06-15T00:00:00Z"},
                          collection_time=COLLECTED, query_domain="a.com"))
    merged2 = merge_registration({"registration_date": "2019-04-02T00:00:00Z"}, ev2)
    rec("whoisjson_merge_true_conflict_preserved",
        len(merged2.conflicts) == 1 and "registration_date" not in merged2.provider_only,
        f"conflicts={merged2.conflicts}")

    # P6 IPinfo IP mismatch rejected (pre-existing correct behaviour)
    try:
        validate_lite_payload({"ip": "198.51.100.9", "asn": "AS65001"},
                              expected_ip="203.0.113.9", collected_at=COLLECTED)
        rec("ipinfo_ip_mismatch_rejected", False, "accepted mismatched IP")
    except MalformedResponse:
        rec("ipinfo_ip_mismatch_rejected", True, "MalformedResponse on IP mismatch")

    # P7 IPinfo empty payload rejected (never becomes negative/safety)
    try:
        validate_lite_payload({}, expected_ip="203.0.113.9", collected_at=COLLECTED)
        rec("ipinfo_empty_rejected", False, "accepted empty payload")
    except MalformedResponse:
        rec("ipinfo_empty_rejected", True, "MalformedResponse on empty payload")

    # P8 duplicate observations collapse, not independent corroboration
    first = _obs(provider_id="VirusTotal", upstream_source="shared-feed", observation_identity="r1")
    second = _obs(provider_id="URLhaus", upstream_source="shared-feed", observation_identity="r1")
    corr = correlate([first, second])
    rec("duplicate_collapsed_not_corroborated",
        corr.duplicates_collapsed == 1 and len(corr.observations) == 1
        and corr.observations[0].independence is SourceIndependence.SHARED_UPSTREAM,
        f"collapsed={corr.duplicates_collapsed} kept={len(corr.observations)}")

    # P9 contradictory observations both retained
    pos = _obs(value="203.0.113.10", observation_identity="a")
    neg = make_observation(
        domain="acmecorp.example", evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS, provider_id="system-dns",
        upstream_source="System DNS", observed_at=CHECKED,
        collected_at="2026-12-01T00:01:00+00:00",
        polarity=EvidencePolarity.NEGATIVE, value="no-record",
        observation_identity="b")
    corr2 = correlate([pos, neg])
    retained = {o.polarity.value for o in corr2.observations}
    rec("contradictions_preserved",
        retained == {"POSITIVE", "NEGATIVE"},
        f"retained polarities={sorted(retained)} conflicts={len(corr2.conflicts)}")

    passed = sum(1 for v in results.values() if v["invariant_holds"])
    return {"total": len(results), "passed": passed, "probes": results}


def failure_isolation() -> dict[str, Any]:
    """One provider failed (certificates) alongside successful DNS/RDAP."""
    enrichment = DomainEnrichment(
        domain="acmecorp.example", registrable="acmecorp.example",
        rdap=LookupResult(status=LookupStatus.FOUND, source="whoisjson:whois+RDAP",
                          checked_at=COLLECTED,
                          data=Registration(registration_date="2019-04-02T00:00:00Z",
                                            registrar="Example Registrar")),
        dns=DnsEnrichment(a=LookupResult(status=LookupStatus.FOUND, source="System DNS",
                                          checked_at=COLLECTED, data=("203.0.113.10",))),
        certificates=LookupResult(status=LookupStatus.LOOKUP_FAILED,
                                  source="certificate-transparency", checked_at=COLLECTED),
    )
    facts = DnsFacts(a_records=("203.0.113.10",), created_days_ago=2500,
                     registrar="Example Registrar", source="LIVE PUBLIC",
                     dns_status="resolved")
    observations = observations_from_enrichment(
        "acmecorp.example", enrichment=enrichment, facts=facts, collected_at=COLLECTED)
    corr = correlate(observations)
    by_type = {o.evidence_type.value: o for o in corr.observations}
    candidate = Candidate(domain="acmec0rp.example", ascii_form="acmec0rp.example",
                          registrable="acmec0rp.example", family="substitution",
                          rule="digit_for_letter", technique="character_substitution",
                          importance="High", weight=70)
    assessment = assess_verification("acmecorp.example", candidate, facts,
                                     enrichment=enrichment)
    schema_roundtrip = [
        EvidenceObservationSchema.from_observation(o).model_dump(mode="json")
        for o in corr.observations]
    dns_schema = next((s for s in schema_roundtrip if s.get("evidence_type") == "DNS_A"), {})
    return {
        "rdap_observation_retained": "RDAP_REGISTRATION" in by_type,
        "dns_observation_retained": "DNS_A" in by_type,
        "certificate_failure_distinct": (
            by_type.get("CERTIFICATE_OBSERVATION") is not None
            and by_type["CERTIFICATE_OBSERVATION"].status.value not in ("OBSERVED",)),
        "certificate_status": (by_type["CERTIFICATE_OBSERVATION"].status.value
                               if "CERTIFICATE_OBSERVATION" in by_type else None),
        "assessment_eligible_despite_cert_failure": assessment.eligible,
        "schema_preserves_provider_and_timestamps": bool(
            dns_schema.get("provider_id") and (dns_schema.get("observed_at") or dns_schema.get("collected_at"))),
        "observation_count": len(corr.observations),
        "duplicates_collapsed": corr.duplicates_collapsed,
    }


def integration_flow() -> dict[str, Any]:
    iso = failure_isolation()
    return {
        "stages": ["provider response (fixture)", "validated observation",
                   "normalized evidence", "correlation", "verification eligibility",
                   "schema serialization (dossier/report snapshot source)"],
        "failure_isolation": iso,
        "passed": all(iso[k] for k in (
            "rdap_observation_retained", "dns_observation_retained",
            "certificate_failure_distinct", "assessment_eligible_despite_cert_failure",
            "schema_preserves_provider_and_timestamps")),
        "note": "PDF/report rendering covered by existing suites (test_die15_reports); "
                "no AI inference invoked; deterministic fixtures only.",
    }


PROVIDER_READINESS: dict[str, Any] = {
    "whoisjson": {
        "adapter": "core/providers/whoisjson.py (production)", "enabled_by_default": False,
        "live_validated_historically": "PDEI-01 (2026-12-09)",
        "license_verified": "Terms of Service 2026-02-09 (whoisjson.com/terms-of-service): Basic free 1000 req/mo, 20/min; display in own products permitted with attribution where feasible; reselling/redistributing data or key prohibited absent commercial agreement; GDPR responsibility on customer",
        "quota_in_code": "20/min, 1000/mo defaults match published Basic limits",
        "classification": "production adapter, default-off; live readiness NOT ESTABLISHED in PIC-04 (offline validation only, PIC-04 fixes applied)",
    },
    "ipinfo_lite": {
        "adapter": "core/providers/ipinfo.py IpinfoLiteAdapter (production)", "enabled_by_default": False,
        "live_validated_historically": "PDEI-01 (2026-12-09)",
        "license_verified": "IPinfo Lite data/API CC BY-SA 4.0 (ipinfo.io/lite): commercial use permitted with attribution; general IPinfo API terms separately require Commercial/OEM license for selling products built on non-Lite API data",
        "quota_in_code": "Lite unlimited per publisher; code budget caps per-scan (20) as internal controls",
        "classification": "production adapter, default-off; attribution carried in provenance (ATTRIBUTION_NOTE); live readiness NOT ESTABLISHED in PIC-04",
    },
    "whoisfreaks": {
        "adapter": "experiments/discovery/adapters/whoisfreaks.py (experimental)",
        "classification": "offline contract validated; blocked for production (terms/licensing, DEMO-03C); sinks denied",
    },
    "dnsniffer": {
        "adapter": "experiments/discovery/adapters/dnsniffer.py (experimental)",
        "classification": "offline contract validated; customer rights unresolved; offline only",
    },
    "abuseipdb_pulsedive_otx": {
        "adapter": "none in core/providers (HCD operations only)",
        "classification": "offline contract validated (transport suites); no production adapter/policy",
    },
    "urlhaus_abusech": {
        "adapter": "reputation path (blocked)", "classification": "BLOCKED by licensing; URLHAUS_AUTH_KEY blank; restrictions preserved",
    },
}


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = argv if argv is not None else sys.argv[1:]
    phase = args[args.index("--phase") + 1] if "--phase" in args else "after"
    OUT.mkdir(parents=True, exist_ok=True)
    probe_results = probes()
    payload = {"checkpoint": "PIC-04", "phase": phase, **probe_results}
    fname = "provider-contract-results.json" if phase == "before" else "provider-contract-results.json"
    (OUT / fname).write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
    if phase == "after":
        (OUT / "evidence-normalization-results.json").write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "failure-isolation-results.json").write_text(
            json.dumps({"checkpoint": "PIC-04", "failure_isolation": failure_isolation()}, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "integration-flow-results.json").write_text(
            json.dumps({"checkpoint": "PIC-04", **integration_flow()}, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "provider-readiness.json").write_text(
            json.dumps({"checkpoint": "PIC-04", "verification_date": "2026-12-11",
                        "providers": PROVIDER_READINESS,
                        "live_checks_performed": False,
                        "note": "No live provider requests in PIC-04; PDEI-01 live evidence is historical."},
                       indent=1, sort_keys=True), encoding="utf-8")
    return {"phase": phase, "passed": probe_results["passed"], "total": probe_results["total"]}


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
