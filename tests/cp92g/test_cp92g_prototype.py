"""CP9.2G Phase A prototype tests (offline, no production changes)."""
from __future__ import annotations

import json
import socket
import uuid
from pathlib import Path

import pytest

from core.normalize import is_valid_domain

from . import api, benchmark, challenge, ct, domain, fake_dns, frontend, models, registry
from .benchmark import ACTOR, NOW, ORG_A, ORG_B, SERVER_KEY

RESULT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"


def _setup(raw: str = "acmecorp.com", org: uuid.UUID = ORG_A):
    reg = registry.OwnershipRegistry()
    record = reg.add_domain(org, raw, created_by=ACTOR, now=NOW)
    return reg, record


def _verified():
    reg, record = _setup()
    issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                 now=NOW, actor=ACTOR)
    resolver = fake_dns.FakeDnsResolver((
        models.DnsTxtRecord(issued.challenge.dns_record_name, (issued.txt_value,)),
    ))
    result = reg.verify(ORG_A, record.id, issued.txt_value, server_key=SERVER_KEY,
                        resolver=resolver, actor=ACTOR, now=NOW)
    return reg, record, issued, result


def test_valid_txt_challenge() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["valid_txt"]
    assert result["verified"] is True
    assert result["state"] == models.VERIFIED_OWNED
    assert result["token_persisted"] is False


def test_incorrect_token_and_retry() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["incorrect_and_retry"]
    assert result["wrong"]["reason"] == "TOKEN_MISMATCH"
    assert result["retry"]["verified"] is True


def test_expired_token() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["expired"]
    assert result["verified"] is False
    assert result["reason"] == "CHALLENGE_EXPIRED"
    assert result["status"] == models.EXPIRED


def test_replayed_token() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["replay"]
    assert result["first"]["verified"] is True
    assert result["replay"]["reason"] == "NO_PENDING_CHALLENGE"


def test_rotated_token() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["rotation"]
    assert result["old_status"] == models.CANCELLED
    assert result["new_active"] == models.PENDING
    assert result["old_result"]["verified"] is False


def test_cancelled_challenge() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["results"]["cancelled"]["status"] == models.CANCELLED


def test_multiple_and_multi_string_txt_records() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["results"]["multi_string_txt"]["verified"] is True


def test_nxdomain_servfail_timeout_and_cname() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    failures = payload["results"]["resolver_failures"]
    assert failures["NXDOMAIN"]["reason"] == "DNS_NXDOMAIN"
    assert failures["SERVFAIL"]["reason"] == "DNS_INCONCLUSIVE"
    assert failures["TIMEOUT"]["reason"] == "DNS_INCONCLUSIVE"
    assert failures["CNAME"]["reason"] == "DNS_CNAME"


def test_dns_propagation_delay() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["results"]["propagation_delay"]["reason"] == "DNS_PROPAGATION_PENDING"


def test_malformed_domain_rejection() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    validation = payload["results"]["domain_validation"]
    assert validation["192.0.2.1"]["reason"] == "IP_ADDRESS"
    assert validation["localhost"]["reason"] == "LOCALHOST"
    assert validation["com"]["reason"] == "PUBLIC_SUFFIX_ONLY"
    assert validation["example.com"]["reason"] == "RESERVED_NAME"
    assert validation["*.acmecorp.com"]["reason"] == "WILDCARD"
    assert validation["a" * 64 + ".com"]["reason"] == "LABEL_TOO_LONG"


def test_idna_normalization_and_trailing_dot() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["results"]["idna_valid"]["domain"] == "xn--bcher-kva.example"
    validation = payload["results"]["domain_validation"]
    assert validation["acmecorp.com."]["domain"] == "acmecorp.com"
    assert validation["ACMECORP.COM"]["domain"] == "acmecorp.com"
    assert is_valid_domain(payload["results"]["idna_valid"]["domain"])


def test_public_suffix_and_reserved_rejection() -> None:
    assert domain.check("com").rejected
    assert domain.check("co.uk").rejected
    assert domain.check("example.org").rejected
    assert domain.check("host.example.test").rejected


def test_subdomain_and_parent_scope() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    scope = payload["results"]["scope"]
    assert scope["apex_covers_subdomain"] is True
    assert scope["subdomain_covers_apex"] is False
    assert scope["subdomain"]["scope"] == "subdomain"


def test_cross_tenant_isolation() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    tenancy = payload["results"]["tenancy_and_conflict"]
    assert tenancy["cross_tenant_domain"] is True
    assert tenancy["cross_tenant_challenge"] is True


def test_ownership_conflict() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    tenancy = payload["results"]["tenancy_and_conflict"]
    assert tenancy["state_a"] == models.CONFLICTED
    assert tenancy["state_b"] == models.CONFLICTED


def test_concurrent_verification() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["concurrency"]
    assert result["verified_count"] == 1
    assert result["state"] == models.VERIFIED_OWNED
    assert len(result["outcomes"]) == 6


def test_challenge_rate_limits() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert "rate limit" in payload["results"]["rate_limit"]["outcome"]


def test_token_secrecy() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["results"]["valid_txt"]["token_persisted"] is False
    reg, record, issued, _ = _verified()
    stored = reg.challenge_by_id(ORG_A, issued.challenge.id)
    assert issued.txt_value not in repr(stored)
    assert stored.token_digest != issued.txt_value
    assert challenge.digest(issued.txt_value, SERVER_KEY) == stored.token_digest


def test_verification_revocation() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["revocation_expiration"]
    assert result["before"] == models.VERIFIED_OWNED
    assert result["after_revoke"] == models.UNKNOWN


def test_evidence_expiration() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["results"]["revocation_expiration"]["after_expiry"] == models.UNKNOWN


def test_cp92f_ownership_compatibility() -> None:
    reg, record, _, result = _verified()
    assert result["verified"] is True
    assert reg.state(ORG_A, record.id, now=NOW) in models.OWNERSHIP_STATES
    reg.authorize(ORG_A, record.id, actor=ACTOR, now=NOW)
    assert reg.state(ORG_A, record.id, now=NOW) == models.VERIFIED_AUTHORIZED


def test_no_automatic_risk_escalation() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["results"]["no_risk_escalation"]["ct_threat_points"] == 0
    assert payload["results"]["no_risk_escalation"]["ownership_association_points"] == 0
    assert payload["results"]["ct_readiness"]["live_provider_called"] is False


def test_ct_enrichment_readiness() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    result = payload["results"]["ct_readiness"]
    assert result["provider"] == "sslmate-ct-search"
    assert result["calls_for_investigation"] == 0


def test_api_design_contract() -> None:
    contract = api.contract()
    assert contract["status"].startswith("DESIGN ONLY")
    assert len(contract["endpoints"]) == 7
    assert contract["rbac"]["verify_domain"] == ("owner", "admin")
    assert "X-Organization-Id" in contract["tenant_context"]


def test_frontend_design_specification() -> None:
    spec = frontend.specification()
    assert spec["status"].startswith("DESIGN ONLY")
    assert "ownership_status" in spec["components"]["DomainList"]
    assert "propagation_pending" in spec["states"]
    assert any("backend confirmation" in rule for rule in spec["ux_rules"])


def test_offline_network_prohibition(monkeypatch) -> None:
    monkeypatch.setattr(benchmark.ct, "enrich", lambda *a, **k: socket.create_connection(
        ("example.com", 80), timeout=1
    ))
    with pytest.raises(benchmark.OfflineViolation):
        benchmark.run_offline()
    assert callable(socket.socket.connect)


def test_no_production_changes() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    claims = payload["claims"]
    assert claims["production_code_changed"] is False
    assert claims["migration_created"] is False
    assert claims["live_dns_query"] is False
    assert claims["provider_account_created"] is False
