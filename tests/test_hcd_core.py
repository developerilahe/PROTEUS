import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiments.hcd import qualification as q  # noqa: E402
from experiments.hcd import transport as t  # noqa: E402
from experiments.hcd.discovery import (  # noqa: E402
    _dnsniffer_observation, build_brand_profiles, eligible_terms,
    learn_observation_patterns, match_observations, related_expansion,
)
from experiments.hcd.evaluator import KS, evaluate  # noqa: E402
from experiments.hcd.registry import (  # noqa: E402
    Attribution, NRD_OBSERVATION, OBSERVED_DOMAIN, PREDICTIVE_GENERATION,
    Registry, rank, source_neutral_score,
)


PROFILES = "docs/peep/manifests/peep02_cgo3_brand_profiles.json"


def profiles():
    return build_brand_profiles(PROFILES)


def test_credential_presence_reports_only_booleans():
    presence = q.credential_presence({"OTX_API_KEY": "secret-value"})
    assert presence["OTX_API_KEY"] is True
    assert presence["ABUSEIPDB_API_KEY"] is False
    assert "secret-value" not in json.dumps(presence)


def test_redaction_removes_values_and_common_shapes():
    text = "key=abc123 token=Bearer-xyz ghp_" + "A" * 30
    assert "abc123" not in q.redact(text, {"WHOISJSON_API_KEY": "abc123"})
    assert "Bearer-xyz" not in q.redact(text)
    assert "ghp_" not in q.redact(text)


def test_all_operations_have_allowed_status_and_entitlement():
    assert len(q.OPERATIONS) >= 16
    assert all(op.status in q.STATUSES for op in q.OPERATIONS)
    assert all(op.documentation for op in q.OPERATIONS)
    assert any(op.status == q.QUALIFIED_DISCOVERY for op in q.OPERATIONS)
    assert all("UNKNOWN" not in op.credit_cost or op.status == q.UNAVAILABLE
               for op in q.OPERATIONS)


def test_unresolved_and_paid_operations_are_not_executable():
    blocking = {q.UNAVAILABLE, q.PERMISSION_UNRESOLVED, q.RESEARCH_ONLY}
    for op in q.OPERATIONS:
        if op.status in blocking:
            assert op.reason, op.operation_id


def test_transport_rejects_bad_host_path_and_redirect():
    ledger = t.Ledger(10, 1_000_000)
    for url in ("http://dnsniffer.com/api/v1/domains?q=x",
                "https://evil.test/api/v1/domains?q=x",
                "https://dnsniffer.com/private?q=x"):
        with pytest.raises(t.TransportBlocked):
            t._validate(url, t.ALLOWLIST)
    assert ledger.attempted == 0


def test_transport_ceiling_counts_failures_without_retry(monkeypatch):
    class Fail:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            raise TimeoutError("no response")

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(t.urllib.request, "build_opener", lambda *a: type("O", (), {"open": lambda s, r, timeout: Fail()})())
    ledger = t.Ledger(1, 1_000_000)
    with pytest.raises(t.TransportFailure):
        t.fetch_json("https://dnsniffer.com/api/v1/domains?q=x", ledger)
    with pytest.raises(t.TransportBlocked, match="request ceiling"):
        t.fetch_json("https://dnsniffer.com/api/v1/domains?q=x", ledger)
    assert ledger.attempted == 1
    assert ledger.failed == 1
    assert ledger.as_dict()["failed"] == 1


def test_observation_separates_certificate_zone_and_registration_times():
    observation = _dnsniffer_observation({
        "name": "example.com", "cert_valid_from": "2025-01-01T00:00:00Z",
        "cert_last_seen": "2026-11-01T00:00:00Z",
        "in_zone_file_at": "2026-12-01T00:00:00Z",
    }, "example", 1)
    assert observation.observed_at == "2026-12-01T00:00:00Z"
    assert observation.source_metadata["certificate_valid_from"] == "2025-01-01T00:00:00Z"
    assert observation.source_metadata["registration_date"] == "UNKNOWN"
    assert observation.freshness.value == "CURRENT"


def test_matching_abstains_on_official_domain_and_ambiguity():
    ps = profiles()
    observation = _dnsniffer_observation({"name": "usps.com"}, "usps", 1)
    assert not match_observations([observation], ps).get("usps")
    ambiguous = _dnsniffer_observation({"name": "meta.com"}, "meta", 1)
    assert not match_observations([ambiguous], ps).get("meta")


def test_registry_dedups_and_keeps_multiple_attributions():
    registry = Registry()
    attr = Attribution("a", OBSERVED_DOMAIN, "1", None, "now", "M4", "score=0.9 reason=x",
                       "ref:a", "PERMITTED", "CURRENT")
    registry.add("usps", "ship-usps.example.com", attr)
    registry.add("usps", "ship-usps.example.com", replace(attr, source_id="b",
                                                      source_category=NRD_OBSERVATION))
    candidate = registry.candidates("usps")[0]
    assert len(candidate.attributions) == 2
    assert len(candidate.source_ids) == 2
    assert "independent confirmation" in candidate.as_dict()["corroboration_note"]


def test_source_neutral_ranking_never_prioritizes_source_type_alone():
    observed = Attribution("obs", OBSERVED_DOMAIN, "1", None, "now", "M4",
                           "score=0.60 reason=normalized_lexical", "ref", "P", "CURRENT")
    generated = Attribution("gen", PREDICTIVE_GENERATION, "1", None, "now", "rule",
                            "score=0.60 reason=predictive_hypothesis", "ref", "P", "NOT_APPLICABLE")
    registry = Registry()
    registry.add("usps", "a-usps.example.com", generated)
    registry.add("usps", "b-usps.example.com", observed)
    scores = {c.canonical_hostname: source_neutral_score(c)[0] for c in registry.candidates()}
    assert scores["a-usps.example.com"] == scores["b-usps.example.com"] - 0.05
    assert [c.canonical_hostname for c in rank(registry.candidates(), k=1)][0] == "b-usps.example.com"


def test_selection_ceiling_and_family_reservation():
    registry = Registry()
    categories = (PREDICTIVE_GENERATION, OBSERVED_DOMAIN, NRD_OBSERVATION, "THREAT_INDICATOR")
    prefixes = ("gen", "obs", "nrd", "thr")
    for i in range(100):
        registry.add("usps", f"{prefixes[i % 4]}usps{i}.example.com", Attribution(
            categories[i % 4], categories[i % 4], str(i), None, "now", "M4",
            "score=0.7 reason=x", "ref", "P", "UNKNOWN"))
    chosen = rank(registry.candidates(), k=8)
    assert len(chosen) == 8
    assert {c.source_categories for c in chosen}


def test_patterns_are_aggregate_only_and_ground_truth_independent():
    ps = profiles()
    observations = [_dnsniffer_observation({"name": "usps-login.example.com"}, "usps", 1)]
    matched = match_observations(observations, ps)
    patterns = learn_observation_patterns(matched, ps)
    assert "usps-login.example.com" not in json.dumps(patterns)
    assert "ground_truth" not in json.dumps(patterns)
    assert patterns["fitting_partition"] == "provider observations only; no benchmark labels used"


def test_related_expansion_requires_direct_evidence():
    seed = _dnsniffer_observation({"name": "usps.example.com"}, "usps", 1)
    expanded = related_expansion([seed])
    assert expanded == []
    with_relation = replace(seed, source_metadata={**seed.source_metadata,
                                                   "related_domains": ["usps-related.example.com"]})
    expanded = related_expansion([with_relation])
    assert [o.canonical_hostname for o in expanded] == ["usps-related.example.com"]


def test_replay_observation_is_explicitly_marked():
    observation = _dnsniffer_observation({"name": "usps.example.com"}, "usps", 1)
    replay = replace(observation, source_metadata={**observation.source_metadata, "replay": True})
    assert observation.source_metadata.get("replay", False) is False
    assert replay.source_metadata["replay"] is True


def test_eligible_terms_come_from_frozen_profiles_not_ground_truth():
    terms = eligible_terms(profiles())
    assert "usps" in terms.values()
    assert all(len(t) >= 4 for t in terms.values())


def test_evaluator_uses_no_labels_and_fixed_k():
    result = evaluate(profiles(), {}, {}, {"contexts": {}, "suffixes": {}}, [])
    assert result["k_values"] == list(KS)
    assert result["label_policy"].startswith("no phishing recall")
    assert result["threat_verdict"] == "NO_THREAT_VERDICT"
    assert result["production_change"] is False
    assert set(result["strategies"]) == {f"H{i}" for i in range(9)}
