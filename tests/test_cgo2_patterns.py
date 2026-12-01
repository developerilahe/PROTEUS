import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evaluation.generation_allocation import allocate


def test_adaptation_responds_to_duplicate_yield_not_outcomes():
    def streams():
        return {"a": iter(["same.test"] * 30), "b": iter(f"b{i}.test" for i in range(30))}
    fixed, ftrace = allocate(streams(), 12)
    adapted, atrace = allocate(streams(), 12, adaptive=True)
    assert atrace["attempts"] < ftrace["attempts"]
    assert len(fixed) == len(adapted) == 12


def test_family_ceiling():
    _, trace = allocate({"a": iter(str(i) for i in range(100))}, 20, family_limit=3)
    assert trace["attempts"] == 3
    assert trace["unused"] == 17


def test_patterns_do_not_retain_training_identities():
    from evaluation.generation_patterns import fit, expand
    rows = [{"brand": b, "hostname": f"{b}-login.net"} for b in ("alpha", "bravo", "charlie")]
    model = fit(rows)
    assert "alpha" not in str(model)
    assert model["support"]["context"] == 3
    result, trace = expand("delta", 50, model, adaptive=True)
    assert len(result) <= 50
    assert len({r["identity"] for r in result}) == len(result)
    assert all("alpha" not in r["identity"] for r in result)


def test_supported_composition_changes_expansion():
    from evaluation.generation_patterns import fit, expand
    rows = [{"brand": b, "hostname": f"secure-{b}-login.net"}
            for b in ("alpha", "bravo", "charlie")]
    model = fit(rows)
    assert model["compositions"] == ["secure-{brand}-login"]
    learned, _ = expand("delta", 100, model, uniform=True, rerank=False)
    fixed, _ = expand("delta", 100, uniform=True, rerank=False)
    assert "secure-delta-login.net" in {c["identity"] for c in learned}
    assert "secure-delta-login.net" not in {c["identity"] for c in fixed}


def test_rank_only_preserves_production_pool():
    from scripts.eval.peep02_cgo2_research import candidates
    model = {"support": {"context": 3}, "tlds": {"net": 3}}
    baseline, _ = candidates("R0", "example", 100, model)
    ranked, _ = candidates("R7", "example", 100, model)
    assert set(baseline) == set(ranked)
    assert baseline != ranked


def test_fit_rejects_validation_records():
    import pytest
    from evaluation.generation_patterns import fit
    with pytest.raises(ValueError, match="development"):
        fit([{"partition": "validation", "brand": "alpha", "hostname": "alpha-login.net"}])
