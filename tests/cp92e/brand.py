"""Bounded, deterministic brand association for passive observations.

Association strength describes lexical relatedness to a protected brand, not
maliciousness. It never produces a threat score or tier.
"""
from __future__ import annotations

import re
from dataclasses import replace

from core.normalize import registrable_domain, to_ascii
from core.similarity import similarity_ratio

from . import models


def _label(domain: str) -> str:
    """Brand-bearing label of the registrable domain, not a subdomain prefix."""
    return to_ascii(registrable_domain(domain)).split(".")[0].casefold()


def _token_present(label: str, token: str) -> tuple[bool, bool]:
    """Return (contiguous-exact, substring) for a brand token."""
    if not token:
        return False, False
    contiguous = bool(re.search(r"(^|[-_.])" + re.escape(token) + r"($|[-_.])", label))
    return contiguous, token in label


def associate(observation: models.CandidateObservation,
              official_domain: str,
              *,
              aliases: tuple[str, ...] = ()) -> str:
    """Return STRONG / MODERATE / WEAK / NONE for one observation."""
    label = _label(observation.domain)
    official_label = _label(official_domain)
    brand_tokens = {official_label, *(_label(alias) for alias in aliases)}
    brand_tokens.discard("")

    if observation.domain.lower() == official_domain.lower():
        return "STRONG"
    if registrable_domain(observation.domain) == registrable_domain(official_domain):
        return "STRONG"

    best_contiguous = False
    best_substring = False
    best_similarity = 0.0
    for token in brand_tokens:
        contiguous, substring = _token_present(label, token)
        best_contiguous = best_contiguous or contiguous
        best_substring = best_substring or substring
        best_similarity = max(best_similarity, similarity_ratio(label, token))

    if best_contiguous:
        return "STRONG"
    if best_similarity >= 0.75:
        return "MODERATE"
    if best_substring or best_similarity >= 0.60:
        return "WEAK"
    return "NONE"


def apply_association(batch: models.DiscoveryBatch, official_domain: str,
                      *, aliases: tuple[str, ...] = ()) -> models.DiscoveryBatch:
    """Return a batch with bounded brand association labels filled in."""
    return replace(batch, observations=tuple(
        replace(item, brand_association=associate(item, official_domain, aliases=aliases))
        for item in batch.observations
    ))
