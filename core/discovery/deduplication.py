from dataclasses import replace

from ..models import Candidate
from ..normalize import to_ascii


def deduplicate_candidates(
    candidates: list[Candidate],
) -> list[Candidate]:

    grouped: dict[str, Candidate] = {}

    for candidate in candidates:
        # Use normalized ASCII domain as the unique key.
        key = to_ascii(candidate.domain).lower()

        if not key:
            continue

        existing = grouped.get(key)

        # First occurrence of this domain.
        if existing is None:
            grouped[key] = replace(
                candidate,
                ascii_form=key,
            )
            continue

        # Merge provenance without losing discovery evidence.
        provenance = set(existing.provenance)
        provenance.update(candidate.provenance)

        # CP9.1C-1 Defect C: retain the highest-weight transformation as the
        # canonical one so technique/family/importance/weight stay consistent.
        # The maximum weight (and therefore current scoring) is preserved;
        # only the misleading first-seen metadata is corrected. Ties are
        # resolved lexicographically for deterministic output.
        canonical = min(
            (existing, candidate),
            key=lambda c: (-c.weight, c.technique, c.rule, c.ascii_form),
        )
        grouped[key] = replace(
            canonical,
            ascii_form=key,
            provenance=tuple(sorted(provenance)),
        )

    return [
        grouped[key]
        for key in sorted(grouped)
    ]
