from experiments.hcd.indicators import parse_indicators
from experiments.hcd.discovery import build_brand_profiles, match_observations
from experiments.hcd.evaluator import _merge, _observed_registry, strategy_pools
from experiments.hcd.registry import OBSERVED_DOMAIN, THREAT_INDICATOR, Registry


def test_url_identity_category_and_timestamp_preserved():
    rows = parse_indicators("abuse.ch", {"urls": [{
        "id": 1, "url": "https://PAYPAL-login.com./payload.exe",
        "date_added": "2026-12-02 10:00:00", "threat": "malware_download",
    }]}, "2026-12-02T12:00:00Z")
    assert len(rows) == 1
    assert rows[0].canonical_hostname == "paypal-login.com"
    assert rows[0].source_metadata["provider_threat_category"] == "malware_download"
    assert rows[0].observed_at == "2026-12-02 10:00:00"
    assert rows[0].source_metadata["maliciousness"] == "UNKNOWN"


def test_otx_tlp_restricts_display_and_excludes_file_hashes():
    payload = {"indicators": [
        {"type": "domain", "indicator": "paypal-login.com"},
        {"type": "FileHash-SHA256", "indicator": "a" * 64},
    ]}
    rows = parse_indicators("OTX", payload, "2026-12-02T12:00:00Z",
                            pulse={"id": "pulse1", "TLP": "amber", "tags": ["malware"]})
    assert len(rows) == 1
    assert rows[0].source_metadata["display_allowed"] is False
    assert rows[0].source_metadata["pulse_reference"] == "pulse1"


def test_cross_source_dedup_preserves_evidence():
    profiles = build_brand_profiles("docs/peep/manifests/peep02_cgo3_brand_profiles.json")
    a = parse_indicators("WhoisFreaks", {"whois_domains_historical": [
        {"domain_name": "paypal-login.com"}]}, "2026-12-02T12:00:00Z")
    b = parse_indicators("abuse.ch", {"urls": [
        {"url": "https://paypal-login.com/a", "threat": "malware_download"}]},
        "2026-12-02T12:00:00Z")
    first = _observed_registry(match_observations(a, profiles, contextual=True), OBSERVED_DOMAIN, "RESEARCH")
    second = _observed_registry(match_observations(b, profiles, contextual=True), THREAT_INDICATOR, "RESEARCH")
    merged = _merge(first, second, second)
    assert len(merged.candidates()) == 1
    candidate = merged.candidates()[0]
    assert len(candidate.attributions) == 2
    assert candidate.threat_verdict == "NO_THREAT_VERDICT"
    assert candidate.attributions[1].threat_category == "malware_download"


def test_h6_contains_full_observation_union():
    profiles = build_brand_profiles("docs/peep/manifests/peep02_cgo3_brand_profiles.json")[:1]
    pools = strategy_pools(profiles, Registry(), {}, {}, {}, [])
    assert pools["H6"].identities() == pools["H5"].identities()


def test_context_extension_rejects_generic_official_and_substring():
    profiles = build_brand_profiles("docs/peep/manifests/peep02_cgo3_brand_profiles.json")
    for name in ("apple-login.com", "login.paypal.com", "notpaypal-login.com"):
        observations = parse_indicators("WhoisFreaks", {
            "whois_domains_historical": [{"domain_name": name}],
        }, "2026-12-02T12:00:00Z")
        assert not match_observations(observations, profiles, contextual=True)
