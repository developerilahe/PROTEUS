"""Hermetic offline unit tests for Task 2 standalone commercial intelligence PoCs.

No test in this module performs live network I/O. Every HTTP interaction uses
deterministic injected transports or committed sanitized sample fixtures.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.commercial_intel import PRODUCTION_INTEGRATED  # noqa: E402
from experiments.commercial_intel.base import (  # noqa: E402
    AuthenticationError,
    ConfigurationError,
    HttpRequestSpec,
    HttpResponseData,
    ProviderAPIError,
    ProviderTimeoutError,
    QuotaExceededError,
    RateLimitError,
    RequestBudget,
    SafeHttpsTransport,
    Secret,
    load_env_secret,
    redact_secrets,
    validate_domain,
    validate_keyword,
    validate_public_ip,
)
from experiments.commercial_intel.certspotter_poc import (  # noqa: E402
    CertSpotterPoCClient,
    main as certspotter_main,
)
from experiments.commercial_intel.evaluate_usps_validation import (  # noqa: E402
    SAMPLES_DIR,
    compute_evaluation_summary,
    load_replay_samples,
)
from experiments.commercial_intel.mnemonic_pdns_poc import (  # noqa: E402
    MnemonicPassiveDnsPoCClient,
    main as mnemonic_main,
)
from experiments.commercial_intel.shodan_internetdb_poc import (  # noqa: E402
    ShodanInternetDBPoCClient,
    main as shodan_main,
)
from experiments.commercial_intel.urlscan_poc import (  # noqa: E402
    UrlscanPoCClient,
    main as urlscan_main,
)


class FakeTransport:
    """Deterministic in-memory transport recording outbound requests without network."""

    def __init__(self, responses: list[HttpResponseData | BaseException]) -> None:
        self._queue = list(responses)
        self.requests: list[HttpRequestSpec] = []

    def send(self, spec: HttpRequestSpec) -> HttpResponseData:
        self.requests.append(spec)
        if not self._queue:
            raise AssertionError("FakeTransport queue exhausted")
        item = self._queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _json_response(
    payload: object,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    elapsed_ms: float = 42.5,
) -> HttpResponseData:
    raw = json.dumps(payload).encode("utf-8")
    merged = {"content-type": "application/json"}
    if headers:
        merged.update(headers)
    return HttpResponseData(status_code=status_code, body=raw, headers=merged, elapsed_ms=elapsed_ms)


def test_package_remains_isolated_from_production():
    assert PRODUCTION_INTEGRATED is False


def test_secret_never_leaks_in_repr_str_or_redaction():
    raw_secret = "super-secret-api-token-998877"
    secret = Secret(raw_secret)
    assert raw_secret not in repr(secret)
    assert raw_secret not in str(secret)
    assert len(secret.fingerprint()) == 12
    assert raw_secret not in secret.fingerprint()

    noisy = (
        f"Authorization: Bearer {raw_secret}; API-Key: {raw_secret}; "
        "Argus-API-Key=another-token contact=researcher@university.edu"
    )
    cleaned = redact_secrets(noisy, secret, redact_emails=True)
    assert raw_secret not in cleaned
    assert "another-token" not in cleaned
    assert "researcher@university.edu" not in cleaned
    assert "[REDACTED]" in cleaned
    assert "[REDACTED_EMAIL]" in cleaned


def test_load_env_secret_parses_env_file_without_polluting_os_environ(tmp_path: Path):
    env_file = tmp_path / "poc.env"
    env_file.write_text(
        "# Comment line\n"
        "DATABASE_URL=postgresql://never-read\n"
        "URLSCAN_API_KEY='valid-urlscan-test-token'\n"
        "WHOISFREAKS_API_KEY=your-api-key-here\n",
        encoding="utf-8",
    )
    loaded = load_env_secret("URLSCAN_API_KEY", environ={}, env_file=env_file, required=True)
    assert loaded is not None
    assert loaded.reveal() == "valid-urlscan-test-token"

    placeholder = load_env_secret("WHOISFREAKS_API_KEY", environ={}, env_file=env_file, required=False)
    assert placeholder is None

    with pytest.raises(ConfigurationError, match="WHOISFREAKS_API_KEY"):
        load_env_secret("WHOISFREAKS_API_KEY", environ={}, env_file=env_file, required=True)


def test_input_validators_reject_invalid_domains_and_private_ips():
    assert validate_domain("USPS.COM.") == "usps.com"
    assert validate_keyword("USPS") == "usps"
    assert validate_public_ip("56.0.134.100") == "56.0.134.100"

    for bad_domain in ("", "http://usps.com", "usps", "../etc/passwd"):
        with pytest.raises(ConfigurationError):
            validate_domain(bad_domain)

    for private_ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "0.0.0.0"):
        with pytest.raises(ConfigurationError, match="non-public"):
            validate_public_ip(private_ip)


def test_safe_https_transport_url_guard_blocks_unsafe_schemes_hosts_and_query_keys():
    transport = SafeHttpsTransport(
        allowed_hosts=frozenset({"urlscan.io"}),
        allowed_path_prefixes=("/api/v1/search/",),
    )
    transport.validate_url("https://urlscan.io/api/v1/search/?q=domain:example.com&size=5")

    unsafe_urls = (
        "http://urlscan.io/api/v1/search/?q=test",
        "https://attacker.example/api/v1/search/?q=test",
        "https://urlscan.io/api/v1/scan/",
        "https://user:pass@urlscan.io/api/v1/search/?q=test",
        "https://urlscan.io/api/v1/search/?q=test&apiKey=leaked",
    )
    for bad in unsafe_urls:
        with pytest.raises(ConfigurationError):
            transport.validate_url(bad)


def test_request_budget_enforces_hard_ceiling():
    budget = RequestBudget(max_requests=2)
    budget.consume_one()
    budget.consume_one()
    assert budget.remaining == 0
    with pytest.raises(QuotaExceededError):
        budget.consume_one()


def test_urlscan_client_switches_wildcard_syntax_and_parses_rate_limits():
    payload = {
        "total": 2,
        "search_date_limit_days": 30,
        "results": [
            {
                "_id": "scan-1",
                "task": {
                    "time": "2026-12-02T07:00:00.000Z",
                    "domain": "track.uspsssyg.com",
                    "apexDomain": "uspsssyg.com",
                },
                "page": {
                    "domain": "track.uspsssyg.com",
                    "apexDomain": "uspsssyg.com",
                    "ip": "35.165.9.77",
                    "asn": "AS16509",
                    "asnname": "AMAZON-02",
                    "apexDomainAgeDays": 22,
                    "domainAgeDays": 21,
                    "status": "200",
                    "title": "Contact support@uspsssyg.com",
                },
            }
        ],
    }
    headers = {
        "x-rate-limit-limit": "30",
        "x-rate-limit-remaining": "29",
        "x-rate-limit-window": "minute",
        "x-rate-limit-scope": "ip-address",
    }

    anon_transport = FakeTransport([_json_response(payload, headers=headers)])
    anon_client = UrlscanPoCClient(transport=anon_transport, max_requests=2)
    anon_res = anon_client.discover_newly_registered_domains("usps", max_age_days=30, exclude_apex="usps.com")
    assert "task.domain%3Ausps%2A" in anon_transport.requests[0].url
    assert "API-Key" not in anon_transport.requests[0].headers
    assert anon_res.unique_task_domains == ("track.uspsssyg.com",)
    assert anon_res.rate_limit.limit == 30
    assert anon_res.rate_limit.remaining == 29
    assert "[REDACTED_EMAIL]" in (anon_res.observations[0].page_title or "")

    secret = Secret("urlscan-secret-999")
    auth_transport = FakeTransport([_json_response(payload, headers=headers)])
    auth_client = UrlscanPoCClient(api_key=secret, transport=auth_transport, max_requests=2)
    assert "urlscan-secret-999" not in repr(auth_client)
    auth_res = auth_client.discover_keyword_domains("usps", exclude_apex="usps.com")
    assert "task.domain%3A%2Ausps%2A" in auth_transport.requests[0].url
    assert auth_transport.requests[0].headers["API-Key"] == "urlscan-secret-999"
    assert auth_res.authenticated is True


def test_urlscan_handles_auth_failure_rate_limit_and_timeout_without_key_leak():
    secret = Secret("secret-key-xyz-123")
    err_body = {"status": 401, "message": f"Invalid key {secret.reveal()}"}
    t_auth = FakeTransport([_json_response(err_body, status_code=401)])
    client_auth = UrlscanPoCClient(api_key=secret, transport=t_auth)
    with pytest.raises(AuthenticationError) as auth_exc:
        client_auth.discover_keyword_domains("usps")
    assert secret.reveal() not in str(auth_exc.value)
    assert "[REDACTED]" in str(auth_exc.value)

    t_rate = FakeTransport(
        [
            _json_response(
                {"status": 429, "message": "Too many requests"},
                status_code=429,
                headers={"x-rate-limit-remaining": "0", "x-rate-limit-reset-after": "45"},
            )
        ]
    )
    client_rate = UrlscanPoCClient(api_key=secret, transport=t_rate)
    with pytest.raises(RateLimitError) as rate_exc:
        client_rate.discover_keyword_domains("usps")
    assert rate_exc.value.rate_limit.remaining == 0
    assert rate_exc.value.rate_limit.retry_after_seconds == 45

    t_timeout = FakeTransport([ProviderTimeoutError("Provider request timed out after 12.0s")])
    client_timeout = UrlscanPoCClient(transport=t_timeout)
    with pytest.raises(ProviderTimeoutError):
        client_timeout.discover_keyword_domains("usps")


def test_mnemonic_pdns_parses_timestamps_and_maps_http_402_to_rate_limit():
    payload = {
        "responseCode": 200,
        "count": 2,
        "data": [
            {
                "query": "usps.com",
                "answer": "56.0.134.100",
                "rrtype": "a",
                "rrclass": "in",
                "tlp": "white",
                "times": 146063,
                "minTtl": 5,
                "maxTtl": 3600,
                "firstSeenTimestamp": 1485775922000,
                "lastSeenTimestamp": 1790752706000,
                "createdTimestamp": 1485942274000,
                "lastUpdatedTimestamp": 1790782926000,
            }
        ],
    }
    transport = FakeTransport(
        [
            _json_response(payload),
            _json_response({"responseCode": 402, "messages": ["ResourceLimitExceeded"]}, status_code=402),
        ]
    )
    client = MnemonicPassiveDnsPoCClient(api_key=Secret("mnemonic-token-1"), transport=transport, max_requests=3)
    res = client.lookup_historical_dns("usps.com", rrtype="A", limit=5)
    assert res.unique_ips == ("56.0.134.100",)
    assert res.records[0].first_seen_at == "2017-01-30T11:32:02Z"
    assert transport.requests[0].headers["Argus-API-Key"] == "mnemonic-token-1"

    with pytest.raises(RateLimitError) as exc_info:
        client.lookup_reverse_ip_dns("56.0.134.100", limit=5)
    assert exc_info.value.status_code == 402


def test_certspotter_separates_subdomains_from_related_external_san_domains():
    payload = [
        {
            "id": "16505431560",
            "cert_sha256": "4f36c4399d7a5ebc44b044fee805fcccec87a82f492b0cc6d4b96154b13b5b44",
            "tbs_sha256": "24113b912cd0fd8c19abe93cd35ff5834f7d1cb7df7f4ca46d06b8d009fd9cd3",
            "pubkey_sha256": "674f887e1567e697951f3083f75f8ce3f78fd8e58d05b975d4d51f9099262387",
            "dns_names": [
                "*.usps.com",
                "usps.com",
                "store.usps.com",
                "shippingapis.com",
                "uspsconnect.com",
            ],
            "issuer": {"friendly_name": "DigiCert", "name": "CN=DigiCert Global G2"},
            "not_before": "2026-08-14T00:00:00Z",
            "not_after": "2027-02-28T23:59:59Z",
            "revoked": False,
        }
    ]
    transport = FakeTransport(
        [_json_response(payload, headers={"x-ratelimit-limit": "100", "x-ratelimit-remaining": "99"})]
    )
    client = CertSpotterPoCClient(api_key=Secret("cs-bearer-token"), transport=transport)
    result = client.discover_issuances("usps.com", include_subdomains=False, limit=10)
    assert transport.requests[0].headers["Authorization"] == "Bearer cs-bearer-token"
    assert result.discovered_subdomains == ("store.usps.com",)
    assert result.related_external_domains == ("shippingapis.com", "uspsconnect.com")
    assert result.rate_limit.limit == 100
    assert result.rate_limit.remaining == 99


def test_shodan_internetdb_handles_200_and_404_not_found_gracefully():
    found_payload = {
        "ip": "56.0.134.100",
        "hostnames": ["emergingtech.usps.com", "usps.com"],
        "ports": [80, 443],
        "cpes": [],
        "tags": [],
        "vulns": [],
    }
    transport = FakeTransport(
        [
            _json_response(found_payload),
            _json_response({"detail": "No information available"}, status_code=404),
            HttpResponseData(status_code=200, body=b"{not-json", headers={}, elapsed_ms=10.0),
        ]
    )
    client = ShodanInternetDBPoCClient(transport=transport, max_requests=4)

    res_ok = client.lookup_ip("56.0.134.100")
    assert res_ok.found is True
    assert res_ok.hostnames == ("emergingtech.usps.com", "usps.com")
    assert res_ok.ports == (80, 443)
    assert res_ok.licensing_scope == "NON_COMMERCIAL_RESEARCH_ONLY"

    res_missing = client.lookup_ip("93.184.215.14")
    assert res_missing.found is False
    assert res_missing.hostnames == ()

    with pytest.raises(ProviderAPIError, match="invalid JSON"):
        client.lookup_ip("1.1.1.1")


def test_cli_entrypoints_fail_cleanly_on_invalid_arguments(capsys):
    assert urlscan_main(["--mode", "keyword"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "error"
    assert out["error_kind"] == "CONFIGURATION_ERROR"

    assert mnemonic_main(["--mode", "ip", "--target", "127.0.0.1"]) == 1
    out2 = json.loads(capsys.readouterr().out)
    assert out2["error_kind"] == "CONFIGURATION_ERROR"

    assert certspotter_main(["--domain", "invalid_domain"]) == 1
    out3 = json.loads(capsys.readouterr().out)
    assert out3["error_kind"] == "CONFIGURATION_ERROR"

    assert shodan_main(["--ip", "10.0.0.1"]) == 1
    out4 = json.loads(capsys.readouterr().out)
    assert out4["error_kind"] == "CONFIGURATION_ERROR"


def test_sanitized_samples_and_replay_evaluator_are_reproducible_and_secret_free():
    samples = load_replay_samples(SAMPLES_DIR)
    assert len(samples) == 7

    summary = compute_evaluation_summary(samples, mode="replay")
    assert summary["benchmark_brand"] == "usps"
    assert summary["proteus_predictive_baseline_count"] >= 200
    assert summary["combined_commercial_candidates"] >= 50
    assert summary["net_new_unique_candidates_count"] == summary["combined_commercial_candidates"] - summary[
        "overlap_with_proteus_generator_count"
    ]

    token_leak_re = re.compile(r"(?i)(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,})")
    email_re = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

    for sample_file in sorted(SAMPLES_DIR.glob("*.json")):
        raw_text = sample_file.read_text(encoding="utf-8")
        assert not token_leak_re.search(raw_text), f"Token shape leaked in {sample_file.name}"
        assert not email_re.search(raw_text), f"Email PII leaked in {sample_file.name}"

    env_example = (REPO_ROOT / "experiments" / "commercial_intel" / ".env.example").read_text(encoding="utf-8")
    for line in env_example.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, val = stripped.split("=", 1)
        assert key.isupper()
        assert val == "", f".env.example must contain blank placeholders only, found value on {key}"
