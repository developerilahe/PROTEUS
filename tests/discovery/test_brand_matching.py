"""Exact outcomes for experimental DIE-05A brand relevance (offline)."""
from __future__ import annotations

import pytest

from core.identity import parse_domain_identity
from experiments.discovery.brand_matching import M1, M2, M3, M4, explain, match
from experiments.discovery.contracts import (
    BrandProfile,
    DiscoveryObservation,
    Freshness,
    ObservationType,
    Provenance,
)
from experiments.discovery.normalization import normalize_entity, normalize_observation

ACME = BrandProfile("acme", "Acme Example", "acme-example.com")
NORTH = BrandProfile("north", "North Star", "north-star.com")
OTHER_NORTH = BrandProfile("other-north", "North Star", "north-star.org")
SOLARA = BrandProfile("solara", "Solara", "solara.com")
SOLARA_LABS = BrandProfile("solara-labs", "Solara", "solara-labs.com")
ACE = BrandProfile("ace", "Ace", "ace.com")
BANK = BrandProfile("bank", "Acme Bank", "acme-bank.com")
COURIER = BrandProfile("courier", "Курьер", "kurer.com", aliases=("kurer",))
EXCLUDED = BrandProfile(
    "excluded", "Acme Example", "acme-example.com",
    known_exclusions=("acme-example.net",),
)
AUTHORIZED = BrandProfile(
    "authorized", "Acme Example", "acme-example.com",
    approved_assets=("secure.acme-example.com",),
)


def _observation(entity: str, **metadata: object) -> DiscoveryObservation:
    return DiscoveryObservation(
        source_id="ct_observation",
        observation_type=ObservationType.CERTIFICATE,
        original_entity=entity,
        canonical_entity=entity,
        provenance=Provenance.PROVIDER_REPORTED,
        source_metadata=metadata,
    )


def test_normalization_preserves_original_and_url_scope() -> None:
    raw = "https://login.Acme-Example.COM:443/path?q=1"
    normalized = normalize_entity(raw)
    assert normalized.original == raw
    assert normalized.input_form == "url"
    assert normalized.canonical_hostname == "login.acme-example.com"
    assert normalized.registrable_domain == "acme-example.com"
    assert normalized.public_suffix == "com"
    assert normalized.private_public_suffix == "com"
    assert normalized.validation == "valid"
    assert normalized.url_scope is not None
    assert normalized.url_scope.scheme == "https"
    assert normalized.url_scope.port == 443
    assert normalized.url_scope.path == "/path"
    assert normalized.url_scope.query == "q=1"
    assert normalized.url_scope.fragment == ""


def test_normalization_separates_wildcard_and_private_suffix() -> None:
    raw = "*.pages.example.github.io"
    normalized = normalize_entity(raw, private=True)
    assert normalized.original == raw
    assert normalized.input_form == "wildcard"
    assert normalized.wildcard_input is True
    assert normalized.wildcard is True
    assert normalized.canonical_hostname == "pages.example.github.io"
    assert normalized.registrable_domain == "github.io"
    assert normalized.private_registrable_domain == "example.github.io"
    assert normalized.public_suffix == "io"
    assert normalized.private_public_suffix == "github.io"
    assert normalized.suffix_match == "icann"
    assert normalized.private_suffix_match == "private"


def test_normalization_keeps_both_contract_representations() -> None:
    observation = DiscoveryObservation(
        source_id="ct_observation",
        observation_type=ObservationType.CERTIFICATE,
        original_entity="ACME-EXAMPLE.COM.",
        canonical_entity="acme-example.com",
        provenance=Provenance.PROVIDER_REPORTED,
        freshness=Freshness.CURRENT,
    )
    normalized = normalize_observation(observation)
    assert normalized.original == "ACME-EXAMPLE.COM."
    assert normalized.canonical_entity == "acme-example.com"
    assert normalized.root_dot is True
    assert normalized.canonical_hostname == "acme-example.com"
    assert normalized.identity_key == parse_domain_identity(
        "acme-example.com"
    ).identity_key


def test_m1_exact_primary_domain_and_boundary_token() -> None:
    assert match("acme-example.com", [ACME], M1) == {"acme": 1.0}
    assert match("login.acme-example.com", [ACME], M1) == {"acme": 1.0}
    assert match("unrelated-example.com", [ACME], M1) == {}


def test_m4_exact_primary_and_different_tld_are_distinct() -> None:
    assert match("acme-example.com", [ACME], M4) == {"acme": 1.0}
    assert match("login.acme-example.com", [ACME], M4) == {"acme": 1.0}
    assert match("acme-example.net", [ACME], M4) == {"acme": 0.9}
    detail = explain("acme-example.net", [ACME], M4)
    assert detail["abstained"] is False
    assert detail["abstention_reasons"] == []
    assert detail["brands"]["acme"]["uncertain"] is True
    assert detail["brands"]["acme"]["ownership_asserted"] is False


def test_ambiguous_multiple_brands_abstain() -> None:
    brands = [SOLARA, SOLARA_LABS]
    assert match("solara.example", brands, M1) == {}
    assert match("solara.example", brands, M2) == {}
    assert match("solara.example", brands, M4) == {}
    detail = explain("solara.example", brands, M4)
    assert detail["abstained"] is True
    assert detail["abstention_reasons"] == ["multiple_possible_brands"]
    assert detail["scores"] == {}

    other = [NORTH, OTHER_NORTH]
    assert match("north-star.net", other, M4) == {}
    assert explain("north-star.net", other, M4)["abstention_reasons"] == [
        "multiple_possible_brands"
    ]


def test_short_and_generic_brands_abstain_except_exact_primary() -> None:
    assert match("ace.info", [ACE], M4) == {}
    assert explain("ace.info", [ACE], M4)["abstention_reasons"] == [
        "generic_or_short_term"
    ]
    assert match("ace.com", [ACE], M4) == {"ace": 1.0}
    assert explain("ace.com", [ACE], M4)["abstained"] is False


def test_hosted_customer_subdomain_abstains() -> None:
    assert match("acme-example.myhosting.com", [ACME], M4) == {}
    assert match("www.acme-example.myhosting.com", [ACME], M4) == {}
    assert explain("acme-example.myhosting.com", [ACME], M4)[
        "abstention_reasons"
    ] == ["hosted_subdomain_ambiguous"]


def test_known_exclusions_and_authorized_context() -> None:
    assert match("acme-example.net", [EXCLUDED], M4) == {}
    excluded_detail = explain("acme-example.net", [EXCLUDED], M4)
    assert excluded_detail["brands"]["excluded"]["excluded"] is True
    assert excluded_detail["brands"]["excluded"]["reason"] == "known_exclusion"

    assert match("secure.acme-example.com", [AUTHORIZED], M4) == {
        "authorized": 1.0
    }
    authorized_detail = explain("secure.acme-example.com", [AUTHORIZED], M4)
    assert authorized_detail["brands"]["authorized"]["authorized_context"] is True
    assert authorized_detail["brands"]["authorized"]["reason"] == "authorized_context"

    metadata_observation = _observation(
        "acme-example.com", authorized_context=True
    )
    assert match(metadata_observation, [ACME], M4) == {"acme": 1.0}
    assert explain(metadata_observation, [ACME], M4)[
        "abstention_reasons"
    ] == []


def test_confusable_similarity_never_asserts_ownership() -> None:
    homoglyph = "аcme-bank.com"  # Cyrillic 'a' in place of Latin 'a'
    assert match(homoglyph, [BANK], M3) == {"bank": 0.6}
    assert match(homoglyph, [BANK], M4) == {"bank": 0.6}
    detail = explain(homoglyph, [BANK], M4)
    assert detail["ownership_claim"] is False
    assert detail["brands"]["bank"]["uncertain"] is True
    assert detail["brands"]["bank"]["ownership_asserted"] is False
    assert detail["brands"]["bank"]["reason"] == "confusable_skeleton_equal"
    assert normalize_entity(homoglyph).mixed_script is True


def test_threat_labels_and_ai_verdicts_are_not_inputs() -> None:
    clean = _observation("acme-example.com")
    labelled = _observation(
        "acme-example.com",
        threat_label="PHISHING",
        ai_verdict="MALICIOUS",
        brand_association="ASSOCIATED",
        ownership_state="VERIFIED_OWNED",
    )
    assert match(clean, [ACME], M4) == {"acme": 1.0}
    assert match(labelled, [ACME], M4) == match(clean, [ACME], M4)
    assert explain(labelled, [ACME], M4) == explain(clean, [ACME], M4)


def test_regional_and_multiscript_aliases() -> None:
    assert match("kurer.example", [COURIER], M1) == {"courier": 1.0}
    assert match("kurer.example", [COURIER], M4) == {"courier": 0.9}
    detail = explain("kurer.example", [COURIER], M4)
    assert detail["brands"]["courier"]["reason"] == "boundary_token_registrable"
    assert detail["brands"]["courier"]["uncertain"] is True


def test_regional_aliases_similar_names_and_service_providers() -> None:
    regional = BrandProfile(
        "regional", "Banco Regional", "banco-regional.com",
        aliases=("banco regional", "bancoregional"),
    )
    provider = BrandProfile("provider", "MyHosting", "myhosting.com")
    assert match("bancoregional.com", [regional], M4) == {"regional": 0.9}
    assert match("myhosting.com", [provider], M4) == {"provider": 1.0}

    vertex = BrandProfile("vertex", "Vertex", "vertex.com")
    vortex = BrandProfile("vortex", "Vortex", "vortex.com")
    assert match("vertex.com", [vertex, vortex], M4) == {
        "vertex": 1.0,
        "vortex": 0.8333333333333334,
    }
    assert explain("vertex.com", [vertex, vortex], M4)["abstained"] is False


def test_explain_reports_each_strategy_transparently() -> None:
    detail = explain("acme-example.net", [ACME], M4)
    assert detail["strategy"] == M4
    assert detail["entity"]["original"] == "acme-example.net"
    assert detail["entity"]["canonical_hostname"] == "acme-example.net"
    assert detail["scores"] == {"acme": 0.9}
    assert detail["brands"]["acme"]["components"] == {
        M1: {"score": 1.0, "reason": "boundary_token_registrable"},
        M2: {"score": 1.0, "reason": "normalized_lexical"},
        M3: {"score": 0.0, "reason": "no_confusable_match"},
    }


def test_invalid_strategy_and_no_brands_abstain() -> None:
    with pytest.raises(ValueError, match="unknown brand matching strategy"):
        match("acme-example.com", [ACME], "AI_VERDICT")
    assert match("acme-example.com", [], M4) == {}
    assert explain("acme-example.com", [], M4)["abstention_reasons"] == [
        "no_brands"
    ]
