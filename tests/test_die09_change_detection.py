"""DIE-09: explainable temporal change detection.

Every comparison is a semantic observation-level comparison, never a raw JSON
diff. No test in this module activates a provider, touches the network, changes
a score or derives a maliciousness verdict.
"""
from __future__ import annotations

from dataclasses import fields

import pytest

from core.temporal import ChangeEngine, ChangeOutcome, ChangeResult, NO_THREAT_VERDICT
from core.temporal.change import wrap_value

ENGINE = ChangeEngine()


def obs(values, **overrides):
    observation = {
        "entity_key": "example.com",
        "observation_id": "obs-1",
        "observed_at": "2026-11-29T00:00:00Z",
        "sources": ["DNS:system"],
        "status": "OBSERVED",
        "method": "controlled-lookup",
        "version": "1",
        "values": dict(values),
    }
    observation.update(overrides)
    return observation


def by_field(results):
    return {result.field: result for result in results}


def test_dns_answer_order_and_case_are_not_changes():
    previous = obs({
        "A": ["192.0.2.2", "192.0.2.1"],
        "AAAA": ["2001:db8::2", "2001:db8::1"],
        "MX": [{"preference": 10, "exchange": "Mail.Example.COM."},
               {"preference": 20, "exchange": "backup.example.com."}],
        "NS": ["NS2.EXAMPLE.COM.", "ns1.example.com."],
        "TXT": ["v=spf1 include:_spf.example.com ~all", "second record"],
    })
    current = obs({
        "A": ["192.0.2.1", "192.0.2.2"],
        "AAAA": ["2001:DB8:0:0::1", "2001:db8::2"],
        "MX": ["20 backup.example.com", "10 mail.example.com"],
        "NS": ["ns1.example.com", "NS2.example.com"],
        "TXT": ["second record", "v=spf1 include:_spf.example.com ~all"],
    }, observation_id="obs-2", observed_at="2026-11-29T01:00:00Z")
    results = by_field(ENGINE.compare(previous, current, kind="dns"))
    assert set(results) == {"A", "AAAA", "MX", "NS", "TXT"}
    assert all(result.outcome is ChangeOutcome.UNCHANGED for result in results.values())
    assert "order-insensitive" in results["A"].reason
    assert "case-insensitive" in results["NS"].reason


def test_dns_added_ip_is_adDED_not_a_generic_change():
    previous = obs({"A": ["192.0.2.1"]})
    current = obs({"A": ["192.0.2.1", "192.0.2.9"]}, observation_id="obs-2")
    result = by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
    assert result.outcome is ChangeOutcome.ADDED
    assert result.previous_value == ["192.0.2.1"]
    assert result.current_value == ["192.0.2.1", "192.0.2.9"]
    assert "192.0.2.9" in result.reason
    assert result.current_observation_id == "obs-2"


def test_dns_authoritative_nxdomain_is_a_bounded_removal():
    previous = obs({"A": ["192.0.2.1"]})
    current = obs({"A": []}, status="NXDOMAIN", authoritative=True,
                  observation_id="obs-2", sources=["DNS:authoritative"])
    result = by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
    assert result.outcome is ChangeOutcome.REMOVED_AUTHORITATIVE
    assert "authoritative NXDOMAIN" in result.reason


def test_dns_timeout_after_success_is_unavailable_not_removed():
    previous = obs({"A": ["192.0.2.1"]})
    for status in ("TIMEOUT", "UNAVAILABLE", "POLICY_DENIED", "OUTAGE"):
        current = obs({}, status=status, observation_id="obs-2")
        result = by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
        assert result.outcome is ChangeOutcome.UNAVAILABLE
        assert result.outcome is not ChangeOutcome.REMOVED_AUTHORITATIVE
    reversed_result = by_field(ENGINE.compare(
        obs({}, status="TIMEOUT"), obs({"A": ["192.0.2.1"]}, observation_id="obs-2"),
        kind="dns",
    ))["A"]
    assert reversed_result.outcome is ChangeOutcome.UNAVAILABLE


def test_spf_and_dmarc_are_compared_semantically():
    previous = obs({
        "SPF": ["v=spf1 include:_spf.example.com -all"],
        "DMARC": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"],
    })
    current = obs({
        "SPF": ["V=SPF1   INCLUDE:_spf.example.com   -ALL"],
        "DMARC": ["v=DMARC1;pct=100;p=reject;rua=mailto:dmarc@example.com"],
    }, observation_id="obs-2")
    results = by_field(ENGINE.compare(previous, current, kind="dns"))
    assert results["SPF"].outcome is ChangeOutcome.UNCHANGED
    assert results["DMARC"].outcome is ChangeOutcome.UNCHANGED
    assert "normalized" in results["DMARC"].reason


def test_rdap_redaction_is_not_a_registrant_change():
    previous = obs({"registrant": "REDACTED FOR PRIVACY"})
    current = obs({"registrant": "Redacted via privacy service"}, observation_id="obs-2")
    result = by_field(ENGINE.compare(previous, current, kind="rdap"))["registrant"]
    assert result.outcome is ChangeOutcome.UNCHANGED
    assert "redaction" in result.reason.lower()
    one_sided = by_field(ENGINE.compare(
        previous, obs({"registrant": "Example Registrant LLC"}, observation_id="obs-2"),
        kind="rdap",
    ))["registrant"]
    assert one_sided.outcome is ChangeOutcome.UNAVAILABLE
    assert "registrant change" in one_sided.reason


def test_rdap_registrar_change_is_explained_with_lineage():
    previous = obs({"registrar": "Registrar One"},
                   sources=["RDAP:registry"], method="rdap-lookup", version="2",
                   uncertainty=("registry mirror lag",))
    current = obs({"registrar": "registrar two"}, observation_id="obs-2",
                  sources=["RDAP:registry"], method="rdap-lookup", version="2",
                  uncertainty=("registry mirror lag",))
    result = by_field(ENGINE.compare(previous, current, kind="rdap"))["registrar"]
    assert result.outcome is ChangeOutcome.CHANGED
    assert result.sources == ("RDAP:registry",)
    assert result.method == "rdap-lookup" and result.version == "2"
    assert "case-insensitive" in result.reason
    assert result.uncertainty == ("registry mirror lag",)


def test_rdap_status_expiry_nameservers_and_dnssec():
    previous = obs({
        "status": ["clientTransferProhibited", "ok"],
        "expiry": "2027-03-01T00:00:00Z",
        "nameservers": ["NS1.Example.com.", "ns2.example.com"],
        "dnssec": "unsigned",
    })
    current = obs({
        "status": ["OK", "clienttransferprohibited"],
        "expiry": "2027-03-01",
        "nameservers": ["ns2.example.com.", "NS1.EXAMPLE.COM"],
        "dnssec": "signedDelegation",
    }, observation_id="obs-2")
    results = by_field(ENGINE.compare(previous, current, kind="rdap"))
    assert results["status"].outcome is ChangeOutcome.UNCHANGED
    assert results["expiry"].outcome is ChangeOutcome.UNCHANGED
    assert results["nameservers"].outcome is ChangeOutcome.UNCHANGED
    assert results["dnssec"].outcome is ChangeOutcome.CHANGED
    assert "no verdict" in results["dnssec"].reason


def test_tls_renewal_is_not_a_suspicion_signal():
    previous = obs({
        "fingerprint": "SHA256:AA:BB:CC",
        "issuer": "C=US, O=Example CA, CN=Example CA Root",
        "validity": {"not_before": "2025-01-01T00:00:00Z",
                     "not_after": "2026-01-01T00:00:00Z"},
        "san": ["www.example.com", "example.com"],
    }, sources=["TLS:live"], method="live-handshake", version="1")
    current = obs({
        "fingerprint": "aabbdd",
        "issuer": "cn=Example CA Root, o=Example CA, c=US",
        "validity": {"not_before": "2026-01-01T00:00:00Z",
                     "not_after": "2027-01-01T00:00:00Z"},
        "san": ["EXAMPLE.COM", "www.example.com."],
    }, observation_id="obs-2", sources=["TLS:live"], method="live-handshake", version="1")
    results = by_field(ENGINE.compare(previous, current, kind="tls"))
    assert results["fingerprint"].outcome is ChangeOutcome.CHANGED
    assert results["validity"].outcome is ChangeOutcome.CHANGED
    assert results["issuer"].outcome is ChangeOutcome.UNCHANGED
    assert results["san"].outcome is ChangeOutcome.UNCHANGED
    assert "renewal" in results["fingerprint"].reason
    assert "renewal" in results["validity"].reason
    blob = " ".join(result.reason for result in results.values()).lower()
    assert "malicious" not in blob and "risk point" not in blob and "score" not in blob


def test_tls_san_change_is_explained_as_a_set_change():
    previous = obs({"san": ["example.com"]}, sources=["TLS:live"])
    current = obs({"san": ["example.com", "login.example.net"]},
                  observation_id="obs-2", sources=["TLS:live"])
    result = by_field(ENGINE.compare(previous, current, kind="tls"))["san"]
    assert result.outcome is ChangeOutcome.ADDED
    assert "login.example.net" in result.reason
    assert "order-insensitive" in result.reason


def test_tls_ct_and_live_are_not_interchangeable():
    previous = obs({"fingerprint": "aabbcc"}, sources=["CT:transparency-log"])
    current = obs({"fingerprint": "aabbcc"}, observation_id="obs-2", sources=["TLS:live"])
    results = by_field(ENGINE.compare(previous, current, kind="tls"))
    assert results["fingerprint"].outcome is ChangeOutcome.INCOMPARABLE
    assert "not interchangeable" in results["fingerprint"].reason


def _visual_meta(**overrides):
    meta = {
        "reference": {"reference_id": "ref/example.com", "version": "controlled-1",
                      "algorithm": "screenshot-sha256", "capture_version": "capture-1",
                      "preprocessing_version": "prep-1"},
        "artifact": {"sha256": "artifact-1", "permission": "read",
                     "expires_at": "2099-01-01T00:00:00Z"},
        "method": "visual-analyzer",
        "version": "die08-visual-1",
        "sources": ["visual:caller-supplied"],
    }
    meta.update(overrides)
    return meta


def test_visual_identical_and_modified_screenshots():
    previous = obs({"screenshot": "sha256:aaaa"}, **_visual_meta())
    current = obs({"screenshot": "SHA256:AAAA"}, observation_id="obs-2",
                  **_visual_meta())
    result = by_field(ENGINE.compare(previous, current, kind="visual"))["screenshot"]
    assert result.outcome is ChangeOutcome.UNCHANGED
    modified = obs({"screenshot": "sha256:bbbb"}, observation_id="obs-3",
                   **_visual_meta())
    changed = by_field(ENGINE.compare(previous, modified, kind="visual"))["screenshot"]
    assert changed.outcome is ChangeOutcome.CHANGED
    assert "no threat verdict" in changed.reason.lower()


def test_visual_favicon_dom_and_form_destination_changes():
    previous = obs({
        "favicon": "sha256:1111",
        "dom_signature": "dom-sig-1:aaaa",
        "form_destination": ["https://login.example.com/auth"],
    }, **_visual_meta())
    current = obs({
        "favicon": "sha256:2222",
        "dom_signature": "dom-sig-1:bbbb",
        "form_destination": ["https://login.example.com/auth",
                             "https://odd.example.net/collect"],
    }, observation_id="obs-2", **_visual_meta())
    results = by_field(ENGINE.compare(previous, current, kind="visual"))
    assert results["favicon"].outcome is ChangeOutcome.CHANGED
    assert results["dom_signature"].outcome is ChangeOutcome.CHANGED
    assert results["form_destination"].outcome is ChangeOutcome.ADDED
    assert "odd.example.net" in results["form_destination"].reason


def test_visual_reference_version_incompatibility_is_incomparable():
    previous = obs({"screenshot": "sha256:aaaa"}, **_visual_meta())
    current_meta = _visual_meta()
    current_meta["reference"]["version"] = "controlled-2"
    current = obs({"screenshot": "sha256:aaaa"}, observation_id="obs-2", **current_meta)
    result = by_field(ENGINE.compare(previous, current, kind="visual"))["screenshot"]
    assert result.outcome is ChangeOutcome.INCOMPARABLE
    assert "reference" in result.reason.lower() and "version" in result.reason.lower()


def test_visual_missing_and_expired_artifacts():
    previous = obs({"screenshot": "sha256:aaaa"}, **_visual_meta())
    missing = obs({"screenshot": "sha256:aaaa"}, observation_id="obs-2",
                  **_visual_meta(artifact=None))
    result = by_field(ENGINE.compare(previous, missing, kind="visual"))["screenshot"]
    assert result.outcome is ChangeOutcome.UNAVAILABLE
    assert "artifact" in result.reason.lower()
    expired_meta = _visual_meta()
    expired_meta["artifact"]["expires_at"] = "2020-01-01T00:00:00Z"
    expired = obs({"screenshot": "sha256:aaaa"}, observation_id="obs-2", **expired_meta)
    result = by_field(ENGINE.compare(previous, expired, kind="visual"))["screenshot"]
    assert result.outcome is ChangeOutcome.STALE


def test_visual_permission_change_is_unavailable():
    previous = obs({"screenshot": "sha256:aaaa"}, **_visual_meta())
    current_meta = _visual_meta()
    current_meta["artifact"]["permission"] = "denied"
    current = obs({"screenshot": "sha256:aaaa"}, observation_id="obs-2", **current_meta)
    result = by_field(ENGINE.compare(previous, current, kind="visual"))["screenshot"]
    assert result.outcome is ChangeOutcome.UNAVAILABLE
    assert "permission" in result.reason.lower()


def test_provider_outage_is_unavailable_not_removed():
    previous = obs({"A": ["192.0.2.1"]})
    current = obs({}, status="UNAVAILABLE",
                  provider_observations=[
                      {"provider": "DNS-A", "status": "TIMEOUT", "values": {}},
                      {"provider": "DNS-B", "status": "OUTAGE", "values": {}},
                  ])
    result = by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
    assert result.outcome is ChangeOutcome.UNAVAILABLE
    assert "provider" not in [r.field for r in ENGINE.compare(previous, current, kind="dns")]


def test_provider_disagreement_is_conflicted():
    previous = obs({"asn": "AS64496", "country": "us"}, sources=["infrastructure:baseline"])
    current = obs({"asn": "AS64496", "country": "US"}, observation_id="obs-2",
                  sources=["infrastructure:aggregate"],
                  provider_observations=[
                      {"provider": "IPinfo", "status": "OBSERVED", "values": {"asn": "AS64496"}},
                      {"provider": "RDAP-network", "status": "OBSERVED", "values": {"asn": "AS64500"}},
                  ])
    results = by_field(ENGINE.compare(previous, current, kind="infrastructure"))
    assert results["asn"].outcome is ChangeOutcome.CONFLICTED
    assert "IPinfo" in results["asn"].reason and "RDAP-network" in results["asn"].reason
    assert results["country"].outcome is ChangeOutcome.UNCHANGED


def test_behavioral_form_categories_and_destinations():
    previous = obs({"form_categories": ["login"],
                    "external_destinations": ["odd.example.net"],
                    "redirect_count": 0}, sources=["inspection:fixture"])
    current = obs({"form_categories": ["login", "otp"],
                   "external_destinations": ["odd.example.net."],
                   "redirect_count": 1}, observation_id="obs-2",
                  sources=["inspection:fixture"])
    results = by_field(ENGINE.compare(previous, current, kind="behavioral"))
    assert results["form_categories"].outcome is ChangeOutcome.ADDED
    assert results["external_destinations"].outcome is ChangeOutcome.UNCHANGED
    assert results["redirect_count"].outcome is ChangeOutcome.CHANGED
    assert "static signals" in results["redirect_count"].reason.lower()


def test_infrastructure_normalizes_asn_country_and_network():
    previous = obs({"asn": 64496, "asn_org": "Example  Network",
                    "country": "us", "network": "192.0.2.0/24",
                    "ips": ["192.0.2.2", "192.0.2.1"]})
    current = obs({"asn": "AS64496", "asn_org": "example network",
                   "country": "US", "network": "192.0.2.0/24",
                   "ips": ["192.0.2.1", "192.0.2.2"]}, observation_id="obs-2")
    results = by_field(ENGINE.compare(previous, current, kind="infrastructure"))
    assert all(result.outcome is ChangeOutcome.UNCHANGED for result in results.values())
    assert "normalized" in results["asn"].reason


def test_comparison_is_idempotent_and_does_not_mutate_inputs():
    previous = obs({"A": ["192.0.2.1"], "extra_json_key": {"nested": [1, 2]}})
    current = obs({"A": ["192.0.2.2"]}, observation_id="obs-2")
    first = ENGINE.compare(previous, current, kind="dns")
    second = ENGINE.compare(previous, current, kind="dns")
    assert first == second
    assert previous["values"]["A"] == ["192.0.2.1"]
    assert current["values"]["A"] == ["192.0.2.2"]
    assert [result.field for result in first] == ["A"]
    assert all(isinstance(result, ChangeResult) for result in first)


def test_uncertainty_is_carried_and_there_is_no_verdict_or_score_field():
    previous = obs({"A": ["192.0.2.1"]}, uncertainty=("partial zone",))
    current = obs({"A": ["192.0.2.2"]}, observation_id="obs-2",
                  uncertainty=("resolver disagree",))
    result = ENGINE.compare(previous, current, kind="dns")[0]
    assert result.uncertainty == ("partial zone", "resolver disagree")
    assert not {"score", "risk", "points", "verdict"} & {f.name for f in fields(result)}
    assert NO_THREAT_VERDICT == "NO_THREAT_VERDICT"


def test_unknown_kind_is_rejected():
    with pytest.raises(ValueError):
        ENGINE.compare(obs({}), obs({}), kind="astrology")


def test_field_wrappers_keep_lineage_and_authoritative_flags():
    previous = obs({"A": wrap_value(["192.0.2.1"], sources=["resolver:a"],
                                    observed_at="2026-11-28T00:00:00Z")})
    current = obs({"A": wrap_value([], status="AUTHORITATIVE_ABSENT", authoritative=True,
                                   sources=["resolver:b"])}, observation_id="obs-2")
    result = by_field(ENGINE.compare(previous, current, kind="dns"))["A"]
    assert result.outcome is ChangeOutcome.REMOVED_AUTHORITATIVE
    assert result.sources == ("resolver:a", "resolver:b")
    assert result.previous_at == "2026-11-28T00:00:00Z"
    assert result.current_at == "2026-11-29T00:00:00Z"
