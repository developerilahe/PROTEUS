"""DIE-08: synthetic visual indicators are removed and genuine, source-attributed
visual/behavioral evidence is surfaced through the API DTOs.

These tests exercise the real functions: get_brand_dna, the app DTO conversion
path, the app visual config seam and the backend evidence builders.
"""
from __future__ import annotations

from datetime import datetime, timezone

import app
from core.analysis import assess_domain
from core.intel import (
    NOT_COLLECTED,
    SYNTHETIC_PROVENANCE,
    build_osint_matrix,
    get_brand_dna,
)
from core.models import Candidate, DnsFacts, Finding
from core.schemas import (
    FormEvidenceSchema,
    InspectionResultSchema,
    RedirectHopSchema,
)
from core.visual import ReferenceProfile, ReferenceRegistry, VisualConfig


DOMAINS = (
    "login.acmecorp-verify.test",
    "acmecorp-support.test",
    "verify-acmecorp-secure.test",
    "acmecorp-4uth.example",
)


def _finding(domain: str = DOMAINS[0], similarity: int = 91) -> Finding:
    candidate = Candidate(
        domain=domain,
        ascii_form=domain,
        registrable=domain,
        family="keyword",
        rule="brand_plus_token",
        technique="combosquatting",
        importance="High",
        weight=70,
    )
    facts = DnsFacts(
        a_records=("203.0.113.10",),
        source="LIVE PUBLIC",
        dns_status="resolved",
        observed_at="2026-11-28T09:00:00+00:00",
    )
    return Finding(
        brand="acmecorp.com",
        candidate=candidate,
        facts=facts,
        signals=(),
        similarity_pct=similarity,
    )


def test_get_brand_dna_replaces_hash_derived_visual_indicators() -> None:
    for domain in DOMAINS:
        dna = get_brand_dna("acmecorp.com", _finding(domain), 1)
        assert dna is not None
        # Legacy fields are retained for compatibility but never hold a
        # hash-derived or random live value.
        assert dna["logo_match"] is None
        assert dna["visual_match"] is None
        assert dna["login_form"] is None
        assert dna["matched_phrases"] == []
        assert set(dna["match_status"].values()) == {NOT_COLLECTED}
        assert dna["visual_evidence_status"] == "UNAVAILABLE"
        assert dna["eligible_for_evidence"] is False
        assert dna["synthetic"] is True
        assert dna["provenance"] == SYNTHETIC_PROVENANCE
        assert "heuristic" in dna["basis"]
        for field in (
            "logo_match", "visual_match", "login_form", "similarity_pct",
            "visual_evidence_status", "lexical_similarity", "lexical_lure_hints",
        ):
            assert dna["field_basis"][field]["eligible_for_evidence"] is False
            assert dna["field_basis"][field]["collection_status"] == NOT_COLLECTED
        lexical = dna["lexical_similarity"]
        assert lexical["value_pct"] == 91
        assert "domain-name lexical similarity" in lexical["basis"]
        assert "not visual evidence" in lexical["basis"]
        assert "not a threat probability" in lexical["basis"]


def test_synthetic_dna_cannot_create_visual_risk_signals() -> None:
    finding = _finding()
    dna = get_brand_dna("acmecorp.com", finding, 1)
    result = assess_domain(
        brand="acmecorp.com",
        candidate=finding.candidate,
        dns_facts=finding.facts,
        inspection=None,
        dna=dna,
    )
    keys = {signal["key"] for signal in result["signals"]}
    assert "brand_logo_impersonation" not in keys
    assert "visual_layout_clone" not in keys


def test_osint_matrix_does_not_claim_login_or_logo_observations() -> None:
    matrix = build_osint_matrix("acmecorp.com", _finding())
    rows = [source for section in matrix["sections"] for source in section["sources"]]
    assert all("impersonation indicators present" not in row["conclusion"] for row in rows)
    assert matrix["conclusions"]["login_form_observed"].startswith(NOT_COLLECTED)
    assert matrix["conclusions"]["similar_logo_observed"].startswith(NOT_COLLECTED)
    impersonation = matrix["conclusions"]["brand_impersonation"]
    assert "domain-name similarity" in impersonation
    assert "not visual evidence" in impersonation
    assert "not a threat probability" in impersonation


def test_visual_config_flags_default_off_and_are_explicit() -> None:
    default = VisualConfig().to_dict()
    assert set(default) == {
        "screenshot_hash_enabled", "structural_similarity_enabled",
        "logo_comparison_enabled", "favicon_comparison_enabled",
        "ocr_enabled", "dom_comparison_enabled", "behavioral_analysis_enabled",
    }
    assert not any(default.values())
    assert not any(VisualConfig.from_env({}).to_dict().values())
    enabled = VisualConfig.from_env({"PROTEUS_VISUAL_OCR": "true"}).to_dict()
    assert enabled["ocr_enabled"] is True
    assert not any(
        value for key, value in enabled.items() if key != "ocr_enabled"
    )
    config, registry = app._visual_settings()
    assert isinstance(config, VisualConfig)
    assert isinstance(registry, ReferenceRegistry)
    assert not any(config.to_dict().values())


def _enabled_config() -> VisualConfig:
    return VisualConfig(
        screenshot_hash=True,
        structural=True,
        logo=True,
        favicon=True,
        ocr=True,
        dom_similarity=True,
        behavioral=True,
    )


def test_missing_reference_produces_unavailable_evidence_not_failure() -> None:
    evidence = app._visual_evidence("acmecorp.com", _enabled_config(), ReferenceRegistry())
    assert evidence.status == "UNAVAILABLE"
    assert evidence.reason == "reference_not_registered"
    assert evidence.reference is None
    assert evidence.ocr_text is None
    assert evidence.metrics
    for metric in evidence.metrics:
        assert metric.status != "OBSERVED"
        assert metric.value is None
        assert metric.algorithm


def test_registered_reference_without_inputs_stays_unavailable() -> None:
    registry = ReferenceRegistry()
    registry.register(ReferenceProfile(
        brand="acmecorp.com", tenant_id="tenant-1", version="v3",
        official_domains=("acmecorp.com",),
    ))
    evidence = app._visual_evidence("acmecorp.com", _enabled_config(), registry)
    assert evidence.status == "UNAVAILABLE"
    assert evidence.reference is not None
    assert evidence.reference.reference_id == "tenant-1/acmecorp.com"
    assert evidence.reference.version == "v3"
    assert evidence.metrics
    assert all(metric.value is None for metric in evidence.metrics)


def test_finding_dto_conversion_attaches_evidence_without_synthetic_values() -> None:
    config, registry = app._visual_settings()
    finding = app._to_finding_schema(
        _finding(), "acmecorp.com", 1, False,
        visual_config=config, reference_registry=registry,
    )
    assert finding.dna is not None
    assert finding.dna["logo_match"] is None
    assert finding.dna["visual_match"] is None
    assert finding.dna["login_form"] is None
    assert finding.dna["visual_evidence"]["status"] == "UNAVAILABLE"
    assert finding.dna["behavioral_evidence"]["status"] == "UNAVAILABLE"
    payload = finding.model_dump(mode="json")
    assert payload["dna"]["visual_evidence"]["status"] == "UNAVAILABLE"
    assert payload["dna"]["behavioral_evidence"]["reason"] == "feature_disabled"


def test_behavioral_evidence_uses_only_collected_form_and_redirect_facts() -> None:
    inspection = InspectionResultSchema(
        domain="acmecorp-verify.test",
        url="https://acmecorp-verify.test/",
        final_url="https://acmecorp-verify.test/",
        title="Sign in",
        forms=[FormEvidenceSchema(
            form_index=0,
            action="https://drop.example/collect",
            method="POST",
            external_destination=True,
            destination_domain="drop.example",
            form_type="login",
        )],
        redirects=[RedirectHopSchema(
            from_url="https://acmecorp-verify.test/",
            to_url="https://drop.example/",
            redirect_type="http",
        )],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=10,
    )
    evidence = app._behavioral_evidence(inspection, _enabled_config())
    assert evidence.status == "AVAILABLE"
    assert evidence.collection_status == "OBSERVED"
    assert "login" in evidence.form_categories
    assert evidence.external_destinations == ["drop.example"]
    assert len(evidence.redirects) == 1

    disabled = app._behavioral_evidence(inspection, VisualConfig())
    assert disabled.status == "UNAVAILABLE"
    assert disabled.reason == "feature_disabled"
    assert disabled.form_categories == []
