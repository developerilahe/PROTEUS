"""CP9.2F safety, ownership and provider-decision tests."""
from __future__ import annotations

import json
import socket
from dataclasses import replace
from pathlib import Path

import pytest

from core.normalize import is_valid_domain

from tests.cp92e import models

from . import association, benchmark, capability, cost, fixtures, ownership, zonefile

RESULT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"


def test_ownership_state_transitions() -> None:
    evidence = benchmark.evidence_set()
    cases = {
        "acmecorp.com": ownership.VERIFIED_OWNED,
        "acmecorp-partner.example": ownership.VERIFIED_AUTHORIZED,
        "acmecorp-login.com": ownership.VERIFIED_NOT_OWNED,
        "acmecorp-conflict.example": ownership.CONFLICTED,
        "acmecorp-stale.example": ownership.UNKNOWN,
        "unrelated.com": ownership.UNKNOWN,
    }
    for domain, expected in cases.items():
        result = ownership.classify(domain, evidence, now=fixtures.COLLECTED_AT)
        assert result["state"] == expected


def test_verified_ownership_evidence_types() -> None:
    for evidence_type in ownership.NON_EVIDENCE_TYPES:
        item = ownership.OwnershipEvidence(
            "example.net", evidence_type, ownership.VERIFIED_OWNED,
            "untrusted", fixtures.COLLECTED_AT,
        )
        result = ownership.classify(
            "example.net", (item,), now=fixtures.COLLECTED_AT
        )
        assert result["state"] == ownership.UNKNOWN
        assert evidence_type in result["ignored_non_evidence"]


def test_conflicting_and_stale_evidence() -> None:
    result = ownership.classify(
        "acmecorp-conflict.example", benchmark.evidence_set(),
        now=fixtures.COLLECTED_AT
    )
    assert result["state"] == ownership.CONFLICTED
    stale = ownership.classify(
        "acmecorp-stale.example", benchmark.evidence_set(),
        now=fixtures.COLLECTED_AT
    )
    assert stale["state"] == ownership.UNKNOWN
    assert "OWNER_INVENTORY" in stale["stale_evidence"]


def test_reserved_domain_handling() -> None:
    for domain in ("example.com", "example.net", "example.org",
                   "host.example.test"):
        result = ownership.classify(domain, (), now=fixtures.COLLECTED_AT)
        assert result["reserved_name"] is True
        assert result["state"] == ownership.UNKNOWN


def test_authorized_regional_and_sibling_tld() -> None:
    authorized = ownership.classify(
        "acmecorp-partner.example", benchmark.evidence_set(),
        now=fixtures.COLLECTED_AT
    )
    sibling = ownership.classify(
        "example.net", benchmark.evidence_set(), now=fixtures.COLLECTED_AT
    )
    assert authorized["state"] == ownership.VERIFIED_AUTHORIZED
    assert sibling["state"] == ownership.UNKNOWN
    assert sibling["reserved_name"] is True


def test_lexical_association_separation() -> None:
    observation = fixtures.observed("acmecorp-login.com")
    decision = association.assess(
        observation, "acmecorp.com",
        ownership_result=ownership.classify(
            "acmecorp-login.com", benchmark.evidence_set(),
            now=fixtures.COLLECTED_AT
        ),
    )
    assert decision.lexical_association == "STRONG"
    assert decision.ownership_state == ownership.VERIFIED_NOT_OWNED
    assert decision.investigation_eligible is True
    assert decision.threat_points == 0


def test_investigation_eligibility_matrix() -> None:
    expected = {
        "acmecorp.com": False,
        "acmecorp-partner.example": False,
        "acmecorp-login.com": True,
        "acmecorp-conflict.example": False,
        "acmecorp-stale.example": False,
    }
    for domain, eligible in expected.items():
        item = fixtures.observed(domain)
        decision = association.assess(
            item, "acmecorp.com",
            ownership_result=ownership.classify(
                domain, benchmark.evidence_set(), now=fixtures.COLLECTED_AT
            ),
        )
        assert decision.investigation_eligible is eligible
        assert decision.threat_points == 0


def test_no_automatic_threat_escalation() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["before_after"]["any_threat_points"] == 0
    assert payload["cp92e_reserved_regression"]["threat_points"] == 0
    assert payload["zone_file_experiment"]["automatic_threat_points"] == 0


def test_cp92e_reserved_regression() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    regression = payload["cp92e_reserved_regression"]
    assert regression["strong_lexical_before"] == 6
    assert regression["eligible_after"] == 0
    assert len(regression["recorded_live_names"]) == 6


def test_false_suppression_control() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["false_suppression_control"][
        "eligible_with_independent_evidence"
    ] == 1


def test_provider_failure_keeps_ownership_unknown() -> None:
    item = ownership.OwnershipEvidence(
        "provider-failed.example", "PROVIDER_FAILURE",
        ownership.VERIFIED_OWNED, "sslmate", fixtures.COLLECTED_AT,
    )
    result = ownership.classify(
        "provider-failed.example", (item,), now=fixtures.COLLECTED_AT
    )
    assert result["state"] == ownership.UNKNOWN
    assert "PROVIDER_FAILURE" in result["ignored_non_evidence"]


def test_zone_file_parsing_and_limits() -> None:
    result = zonefile.ingest_zone(
        fixtures.ZONE_LINES, "acmecorp.com",
        snapshot_date=fixtures.SNAPSHOT_DATE,
        collected_at=fixtures.COLLECTED_AT,
        ownership_evidence=benchmark.evidence_set(),
    )
    assert result["accepted_records"] == 4
    assert any(reject["reason"] == "DUPLICATE" for reject in result["rejected"])
    assert any(reject["reason"] == "INVALID_DOMAIN" for reject in result["rejected"])
    with pytest.raises(ValueError):
        zonefile.ingest_zone(
            ["x.com"] * (zonefile.MAX_LINES + 1), "acmecorp.com",
            snapshot_date=fixtures.SNAPSHOT_DATE,
            collected_at=fixtures.COLLECTED_AT,
            ownership_evidence=(),
        )


def test_zone_file_idna_and_provenance() -> None:
    result = zonefile.ingest_zone(
        ["acmecorp-login.com. 3600 IN A 192.0.2.1"],
        "acmecorp.com", snapshot_date=fixtures.SNAPSHOT_DATE,
        collected_at=fixtures.COLLECTED_AT,
        ownership_evidence=benchmark.evidence_set(),
    )
    observation = result["observations"][0]["observation"]
    assert is_valid_domain(observation["domain"])
    assert observation["source_record_id"].startswith("zone:")
    assert observation["provenance"]["source"] == "synthetic-zone-fixture"
    assert result["note"].startswith("synthetic fixture only")


def test_offline_network_prohibition(monkeypatch) -> None:
    def fail(*args, **kwargs):
        socket.create_connection(("example.com", 80), timeout=1)
        return {}

    monkeypatch.setattr(benchmark.zonefile, "ingest_zone", fail)
    with pytest.raises(benchmark.OfflineViolation):
        benchmark.run_offline()
    assert callable(socket.socket.connect)


def test_label_leakage_prevention() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["incremental_real_discovery_coverage"] == "NOT MEASURABLE"
    assert payload["claims"]["synthetic_results_are_not_real_world"] is True
    assert payload["claims"]["provider_account_created"] is False


def test_eight_request_budget_preservation() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["verification_budget"]["requests"] == 8
    assert payload["verification_budget"]["selected"] == 8


def test_determinism() -> None:
    first = zonefile.ingest_zone(
        fixtures.ZONE_LINES, "acmecorp.com",
        snapshot_date=fixtures.SNAPSHOT_DATE,
        collected_at=fixtures.COLLECTED_AT,
        ownership_evidence=benchmark.evidence_set(),
    )
    second = zonefile.ingest_zone(
        fixtures.ZONE_LINES, "acmecorp.com",
        snapshot_date=fixtures.SNAPSHOT_DATE,
        collected_at=fixtures.COLLECTED_AT,
        ownership_evidence=benchmark.evidence_set(),
    )
    assert first == second


def test_capability_matrix_and_recommendation() -> None:
    report = capability.category_report()
    assert "B" in report["sslmate_ct_search"]["categories"]
    assert "A" not in report["sslmate_ct_search"]["categories"]
    assert "A" in report["icann_czds"]["categories"]
    assert capability.RECOMMENDATION["mvp_option"].startswith("Option 2")
    assert capability.RECOMMENDATION["owner_actions_required"]


def test_cost_model_assumptions() -> None:
    result = cost.model()
    assert result["sizes"]["growing_mvp"]["protected_brands"] == 500
    assert result["sizes"]["small_pilot"]["ct_monthly_cost_usd"] == 0
    assert result["published_option_costs_usd_per_month"]["sslmate_firehose"] == 1000
    assert result["claims"]["prices_are_publisher_listed_or_unknown"] is True


def test_no_production_code_changes() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["claims"]["production_code_changed"] is False
    assert payload["claims"]["owner_action_taken"] is False
    assert models.ProviderError.error_class == "PROVIDER_ERROR"
