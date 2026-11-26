"""Synthetic samples used only to validate benchmark correctness.

These fixtures must never be presented as real-world detection performance.
"""
from __future__ import annotations

from . import manifest, schema

CUTOFF = manifest.EVALUATION_CUTOFF
OFFICIAL = "acmecorp.com"
SEEN = "2023-05-01T12:00:00+00:00"


def sample(
    domain: str,
    label: str = schema.PHISHING,
    *,
    official: str | None = OFFICIAL,
    brand: str | None = "acmecorp",
    observed_at: str | None = SEEN,
    original: str | None = None,
    with_evidence: bool = True,
) -> schema.DatasetSample:
    return schema.DatasetSample(
        source_id="zenodo-8041387",
        sample_id=schema.make_sample_id(
            "zenodo-8041387", domain, label, observed_at, brand
        ),
        domain=domain,
        original_domain=original or domain,
        label=label,
        label_source="synthetic-fixture",
        observed_at=observed_at,
        brand_id=brand,
        official_domain=official,
        license_status=manifest.APPROVED,
        historical=schema.HistoricalEvidence(
            registration_created_at="2022-01-01T00:00:00+00:00" if with_evidence else None,
            registrar="Fixture Registrar" if with_evidence else None,
            ip_addresses=("203.0.113.10",) if with_evidence else (),
            tls_state="secure" if with_evidence else None,
            tls_not_before="2023-01-01T00:00:00+00:00" if with_evidence else None,
        ) if with_evidence else schema.HistoricalEvidence(),
    )


SAMPLES = (
    sample("acmecorpp.com"),
    sample("acmecorp-login.com"),
    sample("random-abused.example", official=None, brand=None),
    sample("acmecorp.example", original="login.acmecorp.example"),
    sample(OFFICIAL, label=schema.BENIGN, official=OFFICIAL, brand=None),
)
