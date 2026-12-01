import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation.generation_partitions import reconstruct


def test_absent_trace_never_becomes_validation():
    rows = [{"url": "https://a.example.org/x", "label": "phish", "target": "Brand"},
            {"url": "https://excluded.example.net", "label": "phish", "target": "Brand"},
            {"url": "https://benign.example.com", "label": "benign"}]
    traces = [{"brand": "Brand", "known_domain": "a.example.org"}]
    records, membership, summary = reconstruct(rows, traces)
    assert len(records) == len(membership) == 1
    assert summary["excluded"] == {"no_prior_eligibility_evidence": 1,
                                   "not_published_phishing": 1}
    assert summary["historical_validation"] == "NON_REPRODUCIBLE"


def test_domain_groups_stay_together_and_reconstruct_identically():
    rows = [{"url": "https://" + h, "label": "phish", "target": "brand"}
            for h in ["a.example.co.uk", "b.example.co.uk", "another.org"]]
    traces = [{"brand": r["target"], "known_domain": r["url"]} for r in rows]
    first = reconstruct(rows, traces)
    assert first == reconstruct(rows, traces)
    assert first[0][0]["partition"] == first[0][1]["partition"]
    assert len({r["id"] for r in first[0]}) == 3
