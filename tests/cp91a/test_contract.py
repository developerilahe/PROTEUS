"""CP9.1A API contract characterization. Production schemas are unchanged."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from core.exporters import CSV_COLUMNS, export_csv, export_json
from core.schemas import (
    DnsFactsSchema,
    FindingSchema,
    ScanRequest,
    ScanResults,
    SignalSchema,
    Status,
    Tier,
)
from tests.cp91a import fixtures

FUTURE_SPEC = Path(__file__).resolve().parent / "specs" / "future_api_fields.json"

CURRENT_FINDING_FIELDS = {
    "brand", "candidate", "facts", "signals", "tier", "score", "similarity_pct",
    "mutation_type", "status", "osint", "osint_matrix", "timeline", "dna",
    "drift", "drift_data", "inspection", "confidence_score", "confidence_level",
    "confidence_factors", "confidence_missing", "business_impact", "signal_total",
    "score_capped", "initial_score", "initial_tier", "initial_signals",
    # CP9.1B/CP9.1C-2 additive fields; all pre-existing fields are retained.
    "verification", "evidence_observations", "evidence_correlation", "verification_budget",
    # CP9.1D/E additive evidence-aware assessment fields.
    "threat_assessment", "primary_threat_tier", "assessment_basis",
    # DIE-09 additive durable-evidence projection; all pre-existing fields retained.
    "historical_intelligence",
    # DIE-10 additive shadow assessment; legacy fields retained.
    "unified_assessment",
}

CURRENT_SCAN_RESULTS_FIELDS = {
    "scan_id", "brand", "scan_pass", "online_enrich", "inspect_websites",
    "generated", "tiers", "impact", "findings", "geo", "clusters", "completed_at",
    # CP9.1B additive fields; all pre-existing fields are retained.
    "discovery_candidates", "discovery_candidates_total", "evidence_tier_counts",
    "discovery_candidates_total_is_exact",
    # DIE-11 additive descriptive relationship context.
    "relationship_associations",
}


def _candidate_dict() -> dict:
    return {
        "domain": "acmecorp-4uth.example",
        "ascii_form": "acmecorp-4uth.example",
        "registrable": "acmecorp-4uth.example",
        "family": "keyword",
        "rule": "append_token",
        "technique": "suffix_addition",
        "importance": "High",
        "weight": 70,
        "provenance": {"source": "permutation", "technique": "suffix_addition"},
    }


def _finding_dict(status: Status = Status.UNRESOLVED, *, facts=None) -> dict:
    return {
        "brand": fixtures.BRAND,
        "candidate": _candidate_dict(),
        "facts": facts,
        "signals": [
            {
                "key": "technique_baseline",
                "label": "Technique baseline",
                "points": 35,
                "evidence": "heuristic",
                "provenance": "heuristic",
            }
        ],
        "tier": Tier.WATCH,
        "score": 47,
        "similarity_pct": 96,
        "mutation_type": "Suffix token addition",
        "status": status,
    }


def test_finding_schema_fields_are_unchanged() -> None:
    assert set(FindingSchema.model_fields) == CURRENT_FINDING_FIELDS


def test_status_and_tier_enums_are_unchanged() -> None:
    assert {s.value for s in Status} == {
        "LIVE INFRA", "FIXTURE", "DRIFT DETECTED", "UNRESOLVED"
    }
    assert {t.value for t in Tier} == {"CRITICAL", "HIGH", "WATCH", "LOW"}


def test_unresolved_representation_is_backward_compatible() -> None:
    finding = FindingSchema.model_validate(_finding_dict())
    assert finding.status is Status.UNRESOLVED
    assert finding.facts is None
    assert finding.score == 47
    assert finding.tier is Tier.WATCH
    assert finding.model_dump()["status"] == "UNRESOLVED"


def test_fixture_and_live_provenance_labels() -> None:
    fixture_facts = DnsFactsSchema(source="OFFLINE FIXTURE", dns_status="fixture")
    live_facts = DnsFactsSchema(source="LIVE PUBLIC", dns_status="resolved")
    fixture_finding = FindingSchema.model_validate(_finding_dict(Status.FIXTURE, facts=fixture_facts.model_dump()))
    live_finding = FindingSchema.model_validate(_finding_dict(Status.LIVE_INFRA, facts=live_facts.model_dump()))
    assert fixture_finding.facts is not None and fixture_finding.facts.source == "OFFLINE FIXTURE"
    assert live_finding.facts is not None and live_finding.facts.source == "LIVE PUBLIC"
    assert fixture_finding.model_dump()["status"] == "FIXTURE"
    assert live_finding.model_dump()["status"] == "LIVE INFRA"


def test_signal_provenance_is_preserved_in_current_contract() -> None:
    evidence = fixtures.evidence_by_id("threat_match")
    from core.scoring import analyze_candidate
    finding = analyze_candidate(
        fixtures.BRAND, evidence.candidate, evidence.facts,
        allowlist=evidence.allowlist, threat_intel=evidence.threat_intel,
    )
    assert finding is not None
    provenances = {s.provenance for s in finding.signals}
    assert "threat_intel" in provenances
    assert "heuristic" in provenances
    schema = SignalSchema.model_validate(
        next(s for s in finding.signals if s.provenance == "threat_intel").__dict__
    )
    assert schema.provenance == "threat_intel"


def test_scan_results_shape_is_unchanged() -> None:
    assert set(ScanResults.model_fields) == CURRENT_SCAN_RESULTS_FIELDS
    payload = ScanResults(
        scan_id=uuid4(),
        brand=fixtures.BRAND,
        scan_pass=1,
        online_enrich=False,
        inspect_websites=False,
        generated=100,
        tiers={"WATCH": 1},
        impact={},
        findings=[FindingSchema.model_validate(_finding_dict())],
        geo=[],
        clusters=[],
        completed_at=datetime.now(timezone.utc),
    )
    data = payload.model_dump()
    assert data["findings"][0]["status"] == "UNRESOLVED"
    assert "verification_state" not in data["findings"][0]


def test_scan_request_defaults_preserve_offline_first_behavior() -> None:
    request = ScanRequest(brand=fixtures.BRAND)
    assert request.online_enrich is False
    assert request.inspect_websites is False
    assert request.allowlist == []


def test_export_behavior_is_unchanged() -> None:
    from core.scoring import analyze_candidate
    evidence = fixtures.evidence_by_id("generated_only")
    finding = analyze_candidate(
        fixtures.BRAND, evidence.candidate, evidence.facts, allowlist=evidence.allowlist
    )
    assert finding is not None
    csv_text = export_csv([finding])
    header = csv_text.splitlines()[0].split(",")
    assert header == CSV_COLUMNS
    assert "facts_source" in header and "dns_status" in header
    payload = json.loads(export_json([finding], brand=fixtures.BRAND))
    assert set(payload) == {"brand", "count", "findings"}
    assert payload["count"] == 1
    assert "verification_state" not in payload["findings"][0]


def test_future_api_fields_are_documented_not_applied() -> None:
    spec = json.loads(FUTURE_SPEC.read_text(encoding="utf-8"))
    assert spec["checkpoint"] == "CP9.1B"
    assert set(spec["proposed_finding_fields"]) >= {
        "verification_state", "evidence_quality", "confidence", "confirmed_abuse"
    }
    assert set(FindingSchema.model_fields).isdisjoint(spec["proposed_finding_fields"])
