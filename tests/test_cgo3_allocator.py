import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation.generation_allocation_guarded import allocate_guarded


def streams():
    return {"baseline": iter(f"base{i}" for i in range(100)),
            "tld": iter([f"base{i}" for i in range(100)] + [f"tld{i}" for i in range(100)]),
            "context": iter(f"context{i}" for i in range(100)),
            "hybrid": iter(f"hybrid{i}" for i in range(100))}


def test_duplicate_prefix_cannot_starve_tld():
    selected, trace = allocate_guarded(streams(), 100)
    assert len(selected) == len(set(selected)) == 100
    assert all(n >= 10 for n in trace["accepted"].values())
    assert max(trace["accepted"].values()) <= 50
    assert (selected, trace) == allocate_guarded(streams(), 100)


def test_exhausted_families_redistribute_capacity():
    selected, trace = allocate_guarded({"a": iter([]), "b": iter(map(str, range(100)))}, 30)
    assert len(selected) == 30
    assert trace["concentration_relaxed"]


def test_attempt_limit_and_zero_budget():
    from itertools import repeat
    selected, trace = allocate_guarded({"a": repeat("same"), "b": repeat("same")}, 30, attempt_limit=12)
    assert selected == ["same"]
    assert trace["attempts"] == 12
    assert allocate_guarded({}, 0)[0] == []


def test_supported_priorities_change_selection_without_labels():
    uniform, _ = allocate_guarded(streams(), 100)
    weighted, trace = allocate_guarded(streams(), 100, weights={"tld": 4})
    assert set(uniform) != set(weighted)
    assert 10 <= trace["accepted"]["tld"] <= 50
