"""Experimental deterministic allocation; no outcome labels or network access."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
import math


def allocate(
    families: Mapping[str, Iterator[str]],
    budget: int,
    *,
    weights: Mapping[str, float] | None = None,
    attempt_limit: int = 50000,
    family_limit: int = 10000,
    adaptive: bool = False,
) -> tuple[list[str], dict]:
    """Weighted fair expansion with capacity reclaimed from exhausted families.

    Inputs must already be canonical, eligible candidate identities. Weights
    are frozen configuration, never verification feedback. Duplicate attempts
    consume expansion work but not selection capacity.
    """
    if not 0 <= budget <= 5000 or attempt_limit < 0 or family_limit < 0:
        raise ValueError("budget must be 0..5000; attempt limit must be nonnegative")
    priority = {name: (weights or {}).get(name, 1.0) for name in families}
    if any(not math.isfinite(w) or w <= 0 for w in priority.values()):
        raise ValueError("family weights must be finite and positive")
    active = {name: iter(stream) for name, stream in families.items()}
    accepted = dict.fromkeys(active, 0)
    turns = dict.fromkeys(active, 0)
    selected: list[str] = []
    seen: set[str] = set()
    attempts = duplicates = 0
    while active and len(selected) < budget and attempts < attempt_limit:
        def cost(n):
            novelty = (accepted[n] + 1) / (turns[n] + 1) if adaptive else 1
            return ((turns[n] + 1) / (priority[n] * novelty), n)
        name = min(active, key=cost)
        if turns[name] >= family_limit:
            del active[name]
            continue
        try:
            identity = next(active[name])
        except StopIteration:
            del active[name]
            continue
        attempts += 1
        turns[name] += 1
        if identity in seen:
            duplicates += 1
            continue
        seen.add(identity)
        selected.append(identity)
        accepted[name] += 1
    return selected, {
        "accepted": accepted,
        "attempts": attempts,
        "duplicates": duplicates,
        "unused": budget - len(selected),
        "attempt_limit_reached": attempts == attempt_limit and len(selected) < budget,
        "weights": priority,
        "family_attempts": turns,
        "adaptive": adaptive,
    }
