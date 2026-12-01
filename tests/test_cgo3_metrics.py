import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.eval.peep02_cgo3_evaluate import measure
from scripts.eval.peep02_cgo3_evaluate import make_candidates


def test_metrics_include_misses_and_displacements():
    profiles = {"alpha": {"dns_representations": ["alpha"], "official_primary_domain": "alpha.com"}}
    rows = [{"brand": "alpha", "hostname": "alpha-login.net", "domain": "alpha-login.net", "label": "phish"},
            {"brand": "alpha", "hostname": "alpha-pay.net", "domain": "alpha-pay.net", "label": "phish"}]
    result = measure(rows, {"alpha": ["unrelated.org", "alpha-login.net"]}, profiles,
                     {"alpha": ["alpha-pay.net"]})
    assert result["positive_pairs"] == 2
    assert result["pool_coverage"] == 0.5
    assert result["mrr"] == 0.25
    assert result["incremental_at_250"] == result["displaced_at_250"] == 1


def test_empty_population_never_claims_zero_effectiveness():
    result = measure([], {}, {}, {})
    assert result["recall_at_k"]["250"] is None
    assert result["mrr"] is None


def test_official_domain_guard_uses_profile_not_outcome_labels():
    profile = {"dns_representations": ["example"], "official_primary_domain": "example.com"}
    model = {"support": {}, "tlds": {}}
    pool, trace = make_candidates("B5", "example", "example", profile, 500, model, model)
    assert "example.com" not in pool
    assert trace["official_domain_rejected"] > 0
