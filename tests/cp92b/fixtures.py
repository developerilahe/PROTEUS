"""Synthetic fixtures for benchmark correctness tests only."""
from __future__ import annotations

from core.models import Candidate
from core.normalize import to_ascii

BRAND = "acmecorp.com"
POSITIVES = ("acmecorpp.com", "acmecorp-login.com")
BENIGN = ("acmecorp.co", "acmecorp.example")


def candidate(domain: str, technique: str = "exp_tld_swap", weight: int = 60) -> Candidate:
    return Candidate(
        domain=domain, ascii_form=to_ascii(domain), registrable=domain,
        family="keyword", rule="fixture", technique=technique,
        importance="Medium", weight=weight,
        provenance=(("source", "fixture"), ("technique", technique)),
    )
