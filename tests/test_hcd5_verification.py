import json
from pathlib import Path

import pytest
from experiments.hcd.verification import normalize_dns, fresh, mail_assessment, independence, assess
from experiments.hcd.public_verification import PublicVerification, validate_destination, rdap_route
from experiments.hcd.retention import RetentionStore


def answer(name="example.com", kind=1, status=0, records=()):
    return {"Status": status, "Question": [{"name": name + ".", "type": kind}],
            "Answer": list(records)}


def test_nxdomain_is_not_timeout_and_no_invented_ttl():
    r = normalize_dns("example.com", "A", answer(status=3), 100)
    assert r["state"] == "NXDOMAIN"
    assert not fresh(r, 101)
    assert not fresh({"state": "TIMEOUT", "fresh_until": 200}, 101)


def test_dns_positive_ttl_and_question_validation():
    data = answer(records=[{"name": "example.com.", "type": 1, "TTL": 30, "data": "8.8.8.8"}])
    r = normalize_dns("example.com", "A", data, 100)
    assert fresh(r, 129) and not fresh(r, 130)
    assert normalize_dns("other.com", "A", data, 100)["state"] == "INVALID_RESPONSE"
    for code, state in ((2, "SERVFAIL"), (5, "REFUSED")):
        assert normalize_dns("example.com", "A", answer(status=code), 100)["state"] == state


def test_null_mx_and_org_dmarc_fallback():
    rows = {
        "sub.example.com|MX": {"state": "POSITIVE", "fresh_until": 200,
                              "records": [{"value": "0 ."}]},
        "sub.example.com|TXT": {"state": "NODATA", "fresh_until": 200, "records": []},
        "_dmarc.sub.example.com|TXT": {"state": "NODATA", "fresh_until": 200, "records": []},
        "_dmarc.example.com|TXT": {"state": "POSITIVE", "fresh_until": 200,
                                  "records": [{"value": "v=DMARC1; p=reject; sp=quarantine"}]},
    }
    m = mail_assessment("sub.example.com", "example.com", rows, 100)
    assert m["mx_state"] == "NULL_MX"
    assert m["dmarc_policy"] == "quarantine"
    assert m["dmarc_scope"] == "ORGANIZATIONAL_FALLBACK"
    assert m["spf_state"] == "ABSENT"
    rows["_dmarc.sub.example.com|TXT"]["state"] = "TIMEOUT"
    assert mail_assessment("sub.example.com", "example.com", rows, 100)["dmarc_state"] == "UNAVAILABLE"


def test_provider_count_does_not_create_independence():
    r = independence([{"provider": "A"}, {"provider": "B"}])
    assert r["provider_count"] == 2 and not r["independent_corroboration"]
    r = independence([{"provider": p, "original_source": "same", "independently_validated": True}
                      for p in ("A", "B")])
    assert not r["independent_corroboration"]


def test_readiness_requires_registration_and_resolving_infrastructure():
    c = {"identity": "example.com", "registrable_domain": "example.com", "resemblance": .9}
    q = {"example.com|A": {"type": "A", "state": "POSITIVE", "fresh_until": 200,
                          "records": [{"value": "8.8.8.8"}]}}
    assert not assess(c, q, now=100)["investigation_ready"]
    r = assess(c, q, {"state": "FOUND", "fresh_until": 200}, now=100)
    assert r["investigation_ready"] and r["maliciousness"] == "UNKNOWN"
    q["example.com|A"]["records"] = [{"value": "127.0.0.1"}]
    assert not assess(c, q, {"state": "FOUND", "fresh_until": 200}, now=100)["investigation_ready"]


def test_provider_whois_registration_shape_counts():
    import time as _t
    c = {"identity": "example.com", "registrable_domain": "example.com", "resemblance": .9}
    q = {"example.com|A": {"type": "A", "state": "POSITIVE", "fresh_until": 10**12,
                           "records": [{"value": "8.8.8.8"}]}}
    reg = {"domain": "example.com", "registration_supported": True,
           "acquired_at": "2026-12-03T00:00:00+00:00", "retention_days": 30}
    r = assess(c, q, reg, now=_t.time())
    assert r["registration_evidence"] and r["investigation_ready"]
    # Expired provider registration must not count.
    old = {**reg, "acquired_at": "2020-01-01T00:00:00+00:00"}
    assert not assess(c, q, old, now=_t.time())["registration_evidence"]


@pytest.mark.parametrize("url", ["http://dns.google/resolve", "https://127.0.0.1/",
    "https://dns.google.evil.test/resolve", "https://user@dns.google/resolve", "https://dns.google/scan",
    "https://rdap.verisign.com/com/v1/domain/../help"])
def test_destination_safety(url):
    with pytest.raises(ValueError):
        validate_destination(url)


def test_authoritative_routing_does_not_follow_arbitrary_bootstrap_urls():
    b = {"services": [[["com"], ["https://attacker.test/"]]]}
    assert rdap_route("example.com", b) is None
    b["services"][0][1] = ["https://rdap.verisign.com/com/v1/"]
    assert rdap_route("example.com", b).endswith("/com/v1/")


def test_durable_dedup_and_outside_cohort_block(tmp_path, monkeypatch):
    monkeypatch.setattr("experiments.hcd.public_verification.REPO", tmp_path)
    (tmp_path / "docs/peep/manifests").mkdir(parents=True)
    s = RetentionStore(tmp_path / "data")
    s.write("cohort.json", {"candidates": [{"identity": "example.com", "registrable_domain": "example.com"}],
                           "rdap_domains": ["example.com"]}, expires=10**12)
    calls = []
    def dns_transport(name, kind):
        calls.append((name, kind))
        return 200, {}, answer(status=3), 50, None
    a = PublicVerification(s.root, dns_transport=dns_transport)
    a.dns("example.com", "A")
    restored = PublicVerification(s.root, dns_transport=dns_transport)
    assert restored.dns("example.com", "A")["cache_reused"]
    assert len(calls) == 1
    with pytest.raises(ValueError):
        restored.dns("outside.com", "A")
    assert len(calls) == 1
