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

        # Keep the original technique and rule so existing
        # scoring logic continues to work.
        grouped[key] = replace(
            existing,
            provenance=tuple(sorted(provenance)),
            weight=max(existing.weight, candidate.weight),
        )

    return [
        grouped[key]
        for key in sorted(grouped)
    ]
