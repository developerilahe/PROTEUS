"""CGO3 reserved family allocation, independent of evaluation outcomes."""
import math


def allocate_guarded(families, budget, *, weights=None, attempt_limit=50000,
                     family_limit=10000, reservation_fraction=0.1, max_fraction=0.5):
    if not isinstance(budget, int) or not 0 <= budget <= 5000:
        raise ValueError("budget must be an integer in 0..5000")
    if attempt_limit < 0 or family_limit < 0:
        raise ValueError("attempt ceilings must be nonnegative")
    if not 0 <= reservation_fraction <= max_fraction <= 1:
        raise ValueError("invalid reservation/concentration fractions")
    names = sorted(families)
    weights = {n: (weights or {}).get(n, 1.0) for n in names}
    if any(not math.isfinite(w) or w <= 0 for w in weights.values()):
        raise ValueError("weights must be positive and finite")
    active = {n: iter(families[n]) for n in names}
    accepted = dict.fromkeys(names, 0)
    attempts = dict.fromkeys(names, 0)
    target = min(int(budget * reservation_fraction), budget // max(1, len(names)))
    ceiling = math.ceil(budget * max_fraction)
    selected, seen = [], set()
    total = duplicates = 0
    relaxed = False
    while active and len(selected) < budget and total < attempt_limit:
        reserving = [n for n in active if accepted[n] < target]
        eligible = reserving or [n for n in active if accepted[n] < ceiling]
        if not eligible:
            # All remaining productive families have reached the concentration
            # cap: reclaim capacity only after the other streams are exhausted.
            eligible = list(active)
            relaxed = True
        name = min(eligible, key=lambda n: (
            attempts[n] if reserving else (accepted[n] + 1) / weights[n], n))
        if attempts[name] >= family_limit:
            del active[name]
            continue
        try:
            identity = next(active[name])
        except StopIteration:
            del active[name]
            continue
        attempts[name] += 1
        total += 1
        if identity in seen:
            duplicates += 1
            continue
        seen.add(identity)
        selected.append(identity)
        accepted[name] += 1
    return selected, {
        "version": "cgo3-reserved-v1", "accepted": accepted,
        "family_attempts": attempts, "attempts": total, "duplicates": duplicates,
        "reservation": target, "concentration_ceiling": ceiling,
        "concentration_relaxed": relaxed, "weights": weights,
        "reservation_shortfall": {n: max(0, target-accepted[n]) for n in names},
        "unused": budget-len(selected),
        "attempt_limit_reached": total == attempt_limit and len(selected) < budget,
    }
