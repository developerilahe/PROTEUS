"""Controlled checks for bounded experimental family allocation."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation.generation_allocation import allocate


def test_uniform_is_deterministic_and_diverse():
    families = {"a": iter(["a.test", "shared.test", "c.test"]),
                "b": iter(["b.test", "shared.test", "d.test"])}
    selected, trace = allocate(families, 4)
    assert selected == ["a.test", "b.test", "shared.test", "c.test"]
    assert trace["duplicates"] == 1
    assert sum(trace["accepted"].values()) == len(selected)


def test_weighted_allocation_changes_selection_without_labels():
    def streams():
        return {k: iter([f"{k}{i}.test" for i in range(20)]) for k in ("a", "b")}
    uniform, _ = allocate(streams(), 8)
    weighted, trace = allocate(streams(), 8, weights={"a": 3, "b": 1})
    assert uniform != weighted
    assert trace["accepted"] == {"a": 6, "b": 2}
    assert len(set(weighted)) == 8


def test_exhaustion_reallocates_capacity():
    selected, trace = allocate({"a": iter([]), "b": iter(["b.test"])}, 8)
    assert selected == ["b.test"]
    assert trace["unused"] == 7


def test_duplicate_stream_cannot_run_forever():
    import itertools
    selected, trace = allocate({"a": itertools.repeat("a.test")}, 5, attempt_limit=12)
    assert selected == ["a.test"]
    assert trace["attempts"] == 12
    assert trace["attempt_limit_reached"]


@pytest.mark.parametrize("budget", [-1, 5001])
def test_invalid_budget(budget):
    with pytest.raises(ValueError):
        allocate({}, budget)


def test_zero_budget_does_not_consume_stream():
    def forbidden():
        raise AssertionError("consumed")
        yield
    assert allocate({"a": forbidden()}, 0)[0] == []


@pytest.mark.parametrize("weight", [0, -1, float("inf"), float("nan")])
def test_reject_invalid_priorities(weight):
    with pytest.raises(ValueError):
        allocate({"a": iter([])}, 1, weights={"a": weight})


def test_adaptation_changes_selected_candidates_deterministically():
    def streams():
        return {"a": iter(["shared"] * 5 + ["a1", "a2", "a3"]),
                "b": iter(["shared", "b1", "b2", "b3", "b4", "b5"]),
                "c": iter(["c1", "c2", "c3", "c4", "c5"])}
    uniform, _ = allocate(streams(), 8)
    adaptive = allocate(streams(), 8, adaptive=True)
    assert adaptive == allocate(streams(), 8, adaptive=True)
    assert set(uniform) != set(adaptive[0])
    assert sum(adaptive[1]["accepted"].values()) == 8


def test_global_and_family_attempt_ceilings():
    from itertools import count
    streams = {name: (f"{name}{i}" for i in count()) for name in ("a", "b")}
    _, trace = allocate(streams, 20, attempt_limit=5, family_limit=3)
    assert trace["attempts"] == 5
    assert max(trace["family_attempts"].values()) <= 3
