"""Offline tests for the Task 3 alternative discovery PoC.

These tests never touch the network: every provider response is injected. They
live outside ``tests/`` so the production database conftest is not imported.
"""
from __future__ import annotations

import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from alt_discovery.dedupe import merge_candidates, temporal_summary
from alt_discovery.filtering import candidate_match, derive_query, psl_registrable
from alt_discovery.http import Response
from alt_discovery.models import (
    Observation,
    SourceStats,
    VALIDATION_SOURCES,
    utc_now,
)
from alt_discovery.pipeline import run_discovery
from alt_discovery.report import to_csv, to_json
from alt_discovery.sources.base import SourceContext
from alt_discovery.sources.crtsh import CrtShSource
from alt_discovery.sources.openphish import OpenPhishSource
from alt_discovery.sources.subdomain_center import SubdomainCenterSource
from alt_discovery.sources.urlscan import UrlscanSource


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def test_derive_query_domain_and_keyword():
    domain = derive_query("PayPal.com")
    assert domain.official_domain == "paypal.com"
    assert domain.official_registrable == "paypal.com"
    assert domain.brand_label == "paypal"
    assert "paypal.com" in domain.owned_domains

    keyword = derive_query("Pasha Bank")
    assert keyword.official_domain is None
    assert keyword.brand_label == "pashabank"


def test_psl_registrable_handles_multi_part_suffixes():
    assert psl_registrable("a.b.paypal.com.by") == "paypal.com.by"
    assert psl_registrable("app.paypal.com.pe") == "paypal.com.pe"
    assert psl_registrable("foo.blogspot.com") == "blogspot.com"
    assert psl_registrable("service.paypal.pages.dev") == "pages.dev"


def test_filter_strength_flags_and_owned_exclusion():
    query = derive_query("paypal.com")

    strong = candidate_match("paypal-support-portal.com", query)
    assert strong.matched and strong.strength == "STRONG"
    assert strong.requires_content_review
    assert "brand_composite_label" in strong.flags

    typo = candidate_match("paypa1.com", query)
    assert typo.matched and typo.strength in ("MODERATE", "STRONG")

    sibling = candidate_match("paypal.net", query)
    assert sibling.matched and sibling.sibling_of_official
    assert "sibling_tld" in sibling.flags

    shared = candidate_match("service-paypal-online.pages.dev", query)
    assert shared.matched and shared.shared_hosting
    assert shared.brand_in_subdomain and shared.requires_content_review

    subdomain_only = candidate_match("paypal.evil.com", query)
    assert subdomain_only.matched and subdomain_only.brand_in_subdomain
    assert subdomain_only.strength == "WEAK"

    owned = candidate_match("www.paypal.com", query)
    assert not owned.matched and "owned" in owned.flags

    reserved = candidate_match("example.edu", query)
    assert not reserved.matched and reserved.reserved_name


def test_shared_hosting_policy_can_exclude_subdomain_brand():
    query = derive_query("paypal.com")
    result = candidate_match(
        "paypal.evil.com", query, include_subdomain_brand=False,
    )
    assert not result.matched
    assert result.brand_in_subdomain


def test_merge_deduplicates_and_keeps_temporal_facts_separate():
    query = derive_query("paypal.com")
    match = candidate_match("paypal-support-portal.com", query)
    now = utc_now()
    observations = (
        Observation(
            domain="paypal-support-portal.com", source_id="crt.sh",
            source_kind="certificate_transparency", source_record_id="c1",
            collected_at=now, cert_not_before=_ago(10), certificate_id="111",
        ),
        Observation(
            domain="paypal-support-portal.com", source_id="urlscan.io",
            source_kind="historical_web_scan", source_record_id="u1",
            collected_at=now, observed_at=_ago(1),
            registration_age_days=400, registration_source="urlscan.io page.domainAgeDays",
        ),
    )
    stats = {
        "crt.sh": SourceStats("crt.sh", "ok"),
        "urlscan.io": SourceStats("urlscan.io", "ok"),
    }
    records = merge_candidates(observations, {observations[0].domain: match}, stats, now=now)
    assert len(records) == 1
    record = records[0]
    assert record.source_count == 2
    assert record.exclusive_source is None
    assert record.certificate["state"] == "NEWLY_OBSERVED_CERTIFICATE"
    assert record.registration["state"] == "ESTABLISHED_DOMAIN"
    assert record.certificate["state"] != record.registration["state"]
    assert stats["crt.sh"].merged_candidates == 1
    assert stats["urlscan.io"].merged_candidates == 1

    summary = temporal_summary(records)
    assert summary["newly_observed_certificate_count"] == 1
    assert summary["newly_registered_domain_count"] == 0


def test_newly_registered_domain_is_not_a_new_certificate():
    query = derive_query("paypal.com")
    match = candidate_match("paypal-login-help.com", query)
    now = utc_now()
    record = merge_candidates(
        (Observation(
            domain="paypal-login-help.com", source_id="urlscan.io",
            source_kind="historical_web_scan", source_record_id="u2",
            collected_at=now, registration_age_days=5,
            registration_source="urlscan.io page.domainAgeDays",
        ),),
        {"paypal-login-help.com": match},
        {"urlscan.io": SourceStats("urlscan.io", "ok")},
        now=now,
    )[0]
    assert record.registration["state"] == "NEWLY_REGISTERED_DOMAIN"
    assert record.certificate["state"] == "UNKNOWN_CERTIFICATE_AGE"


def _fake_crt(url: str, **kwargs) -> Response:
    payload = [
        {"id": 1, "name_value": "paypal-support-portal.com\nwww.paypal.com", "not_before": _ago(10)},
        {"id": 2, "name_value": "paypa1.com", "not_before": _ago(200)},
    ]
    return Response(200, json.dumps(payload).encode(), {}, url)


def _fake_urlscan(url: str, **kwargs) -> Response:
    payload = {
        "total": 2, "search_date_limit_days": 30,
        "results": [
            {
                "task": {"uuid": "u1", "time": _ago(1), "url": "https://paypal-support-portal.com/", "source": "certstream-suspicious"},
                "page": {"domain": "paypal-support-portal.com", "domainAgeDays": 12, "tlsValidFrom": _ago(2), "tlsAgeDays": 2, "asn": "AS1"},
            },
            {
                "task": {"uuid": "u2", "time": _ago(2), "url": "https://paypa1.com/"},
                "page": {"domain": "paypa1.com", "domainAgeDays": 5, "tlsValidFrom": _ago(1), "tlsAgeDays": 1},
            },
        ],
    }
    return Response(200, json.dumps(payload).encode(), {"x-ratelimit-limit": "30"}, url)


def test_crtsh_parser_offline():
    source = CrtShSource()
    ctx = SourceContext(fetcher=_fake_crt, limit=100, now=utc_now())
    result = source.discover(derive_query("paypal.com"), ctx)
    assert result.status == "ok"
    assert result.raw_records == 2
    assert result.raw_names == 3
    assert result.unique_names == 3
    assert any(item.domain == "paypa1.com" for item in result.observations)


def test_urlscan_parser_offline():
    source = UrlscanSource()
    ctx = SourceContext(fetcher=_fake_urlscan, limit=100, now=utc_now())
    result = source.discover(derive_query("paypal.com"), ctx)
    assert result.status == "ok"
    assert result.unique_names == 2
    first = next(item for item in result.observations if item.domain == "paypa1.com")
    assert first.registration_age_days == 5
    assert first.cert_not_before is not None


def test_subdomain_center_parser_offline():
    def fake(url: str, **kwargs) -> Response:
        return Response(
            200,
            json.dumps(["paypal-support-portal.com", "www.paypal.com", "paypa1.com"]).encode(),
            {"x-engine": "octopus", "x-tier": "anonymous", "x-truncated": "false"},
            url,
        )

    source = SubdomainCenterSource()
    result = source.discover(
        derive_query("paypal.com"),
        SourceContext(fetcher=fake, limit=100, now=utc_now()),
    )
    assert result.status == "ok"
    assert result.unique_names == 3
    assert len(result.observations) == 3


def test_openphish_is_discovery_only_offline():
    def fake(url: str, **kwargs) -> Response:
        return Response(
            200,
            b"https://paypal-support-portal.com/login\nhttps://unrelated.example/a\n",
            {}, url,
        )

    source = OpenPhishSource()
    result = source.discover(
        derive_query("paypal.com"),
        SourceContext(fetcher=fake, limit=100, now=utc_now()),
    )
    assert result.status == "ok"
    assert any(item.domain == "paypal-support-portal.com" for item in result.observations)
    assert all(item.metadata_dict.get("discovery_only") == "true" for item in result.observations)
    assert VALIDATION_SOURCES == frozenset()


def test_pipeline_offline_dedupes_and_reports_source_contributions():
    def fake(url: str, **kwargs) -> Response:
        if "crt.sh" in url:
            return _fake_crt(url)
        if "urlscan.io" in url:
            return _fake_urlscan(url)
        raise AssertionError(f"unexpected URL: {url}")

    result = run_discovery(
        "paypal.com",
        source_names=("crt.sh", "urlscan.io"),
        limit_per_source=100,
        rdap_top=0,
        baseline_mode="permutation",
        fetcher=fake,
        rate_limit=False,
    )
    assert len(result.records) == 2
    merged = next(item for item in result.records if item.domain == "paypal-support-portal.com")
    assert merged.source_count == 2
    assert merged.exclusive_source is None
    assert merged.certificate["state"] == "NEWLY_OBSERVED_CERTIFICATE"
    assert merged.registration["state"] == "NEWLY_REGISTERED_DOMAIN"
    assert result.baseline["alternative_only_count"] >= 1
    assert result.safeguards["validation_policy"]
    assert result.temporal["new_certificate_and_new_registration"] >= 1

    stats = {item.source_id: item for item in result.sources}
    assert stats["crt.sh"].excluded_owned == 1
    assert stats["crt.sh"].merged_candidates == 2
    assert stats["urlscan.io"].merged_candidates == 2
    assert stats["urlscan.io"].exclusive_candidates == 0

    payload = json.loads(to_json(result))
    assert payload["validation_policy"]["discovery_sources_are_not_validation_sources"] is True
    assert "registrable domain" in payload["deduplication"]["key"]
    assert all(candidate["discovery_only"] for candidate in payload["candidates"])
    csv_text = to_csv(result)
    assert "paypal-support-portal.com" in csv_text
    assert "crt.sh|urlscan.io" in csv_text


def test_supplied_baseline_file_is_marked_approved():
    def fake(url: str, **kwargs) -> Response:
        if "crt.sh" in url:
            return _fake_crt(url)
        if "urlscan.io" in url:
            return _fake_urlscan(url)
        raise AssertionError(f"unexpected URL: {url}")

    handle = tempfile.NamedTemporaryFile(
        mode="w", suffix="-baseline.json", delete=False, encoding="utf-8",
    )
    baseline = Path(handle.name)
    try:
        handle.write(json.dumps({"domains": ["paypal-support-portal.com", "example.org"]}))
        handle.close()
        result = run_discovery(
            "paypal.com",
            source_names=("crt.sh", "urlscan.io"),
            limit_per_source=100,
            rdap_top=0,
            baseline_mode="file",
            baseline_path=baseline,
            fetcher=fake,
            rate_limit=False,
        )
        assert result.baseline["approved_external_baseline_supplied"] is True
        assert result.baseline["overlap_count"] == 1
        assert "-baseline.json" in result.baseline["baseline_source"]
    finally:
        handle.close()
        baseline.unlink(missing_ok=True)
