"""CP9.2G Phase A offline prototype benchmark (no live DNS, no production change)."""
from __future__ import annotations

import argparse
import json
import socket
import threading
import uuid
from pathlib import Path
from typing import Any

from tests.cp92e import models as e_models
from tests.cp92f import association

from . import challenge, ct, domain, fake_dns, models, registry

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
SCHEMA_VERSION = "cp92g-prototype-1"
SERVER_KEY = b"phase-a-test-key-only-not-a-production-secret"
ORG_A = uuid.UUID("11111111-1111-4111-8111-111111111111")
ORG_B = uuid.UUID("22222222-2222-4222-8222-222222222222")
ACTOR = uuid.UUID("33333333-3333-4333-8333-333333333333")
NOW = "2026-11-27T00:00:00+00:00"


class OfflineViolation(RuntimeError):
    pass


def _blocked_connect(*args: Any, **kwargs: Any) -> None:
    raise OfflineViolation("CP9.2G prototype must not open network connections")


def _setup(reg: registry.OwnershipRegistry, raw: str = "acmecorp.com",
           org: uuid.UUID = ORG_A) -> models.OrganizationDomain:
    return reg.add_domain(org, raw, created_by=ACTOR, now=NOW)


def run_offline() -> dict:
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked_connect  # type: ignore[assignment]
    socket.create_connection = _blocked_connect  # type: ignore[assignment]
    results: dict[str, dict] = {}
    try:
        # Valid TXT verification.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued.challenge.dns_record_name,
                                (issued.txt_value,)),
        ))
        verified = reg.verify(ORG_A, record.id, issued.txt_value,
                              server_key=SERVER_KEY, resolver=resolver,
                              actor=ACTOR, now=NOW)
        results["valid_txt"] = {
            **verified,
            "state": reg.state(ORG_A, record.id, now=NOW),
            "token_persisted": issued.txt_value in repr(
                reg.challenge_by_id(ORG_A, issued.challenge.id)
            ),
        }

        # Incorrect token / replay / rotated / cancelled.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        bad_resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued.challenge.dns_record_name,
                                ("proteus-verification=wrong",)),
        ))
        wrong = reg.verify(ORG_A, record.id, "proteus-verification=wrong",
                           server_key=SERVER_KEY, resolver=bad_resolver,
                           now=NOW)
        good_resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued.challenge.dns_record_name,
                                (issued.txt_value,)),
        ))
        replay_after_wrong = reg.verify(
            ORG_A, record.id, issued.txt_value, server_key=SERVER_KEY,
            resolver=good_resolver, now=NOW
        )
        results["incorrect_and_retry"] = {
            "wrong": wrong, "retry": replay_after_wrong,
            "state": reg.state(ORG_A, record.id, now=NOW),
        }

        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        good_resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued.challenge.dns_record_name,
                                (issued.txt_value,)),
        ))
        first = reg.verify(ORG_A, record.id, issued.txt_value,
                           server_key=SERVER_KEY, resolver=good_resolver, now=NOW)
        replay = reg.verify(ORG_A, record.id, issued.txt_value,
                            server_key=SERVER_KEY, resolver=good_resolver, now=NOW)
        results["replay"] = {"first": first, "replay": replay}

        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        first = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                    now=NOW, actor=ACTOR)
        rotated = reg.rotate_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                       now=NOW, actor=ACTOR)
        old_resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(first.challenge.dns_record_name,
                                (first.txt_value,)),
        ))
        old = reg.verify(ORG_A, record.id, first.txt_value,
                         server_key=SERVER_KEY, resolver=old_resolver, now=NOW)
        results["rotation"] = {
            "old_status": reg.challenge_by_id(
                ORG_A, first.challenge.id).status,
            "new_active": rotated.challenge.status,
            "old_result": old,
        }

        # Expired challenge.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        later = "2026-11-28T00:00:00+00:00"
        resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued.challenge.dns_record_name,
                                (issued.txt_value,)),
        ))
        expired = reg.verify(ORG_A, record.id, issued.txt_value,
                             server_key=SERVER_KEY, resolver=resolver, now=later)
        results["expired"] = {
            **expired,
            "status": reg.challenge_by_id(ORG_A, issued.challenge.id).status,
        }

        # Cancelled challenge and attempt limits.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        reg.revoke(ORG_A, record.id, actor=ACTOR, now=NOW)
        cancelled = reg.challenge_by_id(ORG_A, issued.challenge.id).status
        results["cancelled"] = {"status": cancelled}

        # Multiple TXT records and multi-string records.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        name = issued.challenge.dns_record_name
        token = issued.txt_value[len("proteus-verification="):]
        resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(name, ("unrelated=value",)),
            models.DnsTxtRecord(name, ("proteus-verification=", token)),
        ))
        multi = reg.verify(ORG_A, record.id, issued.txt_value,
                           server_key=SERVER_KEY, resolver=resolver, now=NOW)
        results["multi_string_txt"] = multi

        # Resolver failure classes.
        failure_results = {}
        for status in ("NXDOMAIN", "SERVFAIL", "TIMEOUT", "CNAME"):
            reg = registry.OwnershipRegistry()
            record = _setup(reg)
            issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                         now=NOW, actor=ACTOR)
            failure_resolver = fake_dns.FakeDnsResolver(
                failures={issued.challenge.dns_record_name: status}
            )
            outcome = reg.verify(ORG_A, record.id, issued.txt_value,
                                 server_key=SERVER_KEY,
                                 resolver=failure_resolver, now=NOW)
            failure_results[status] = outcome
        results["resolver_failures"] = failure_results

        # Propagation delay (empty TXT response, not negative evidence).
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        pending_resolver = fake_dns.FakeDnsResolver(
            propagation_pending=frozenset({issued.challenge.dns_record_name})
        )
        pending = reg.verify(ORG_A, record.id, issued.txt_value,
                             server_key=SERVER_KEY, resolver=pending_resolver,
                             now=NOW)
        results["propagation_delay"] = pending

        # Domain validation.
        bad_inputs = ("192.0.2.1", "localhost", "com", "example.com",
                      "*.acmecorp.com", "acmecorp.com.", "ACMECORP.COM",
                      "bad..domain", "a" * 64 + ".com")
        results["domain_validation"] = {
            value: domain.check(value).__dict__ for value in bad_inputs
        }
        results["idna_valid"] = domain.check("b\u00fccher.example").__dict__

        # Scope rules.
        results["scope"] = {
            "apex": domain.check("acmecorp.com").__dict__,
            "subdomain": domain.check("login.acmecorp.com").__dict__,
            "apex_covers_subdomain": domain.covers("acmecorp.com",
                                                   "login.acmecorp.com"),
            "subdomain_covers_apex": domain.covers("login.acmecorp.com",
                                                   "acmecorp.com"),
        }

        # Cross-tenant isolation and conflict.
        reg = registry.OwnershipRegistry()
        record_a = _setup(reg)
        record_b = _setup(reg, org=ORG_B)
        issued_a = reg.issue_challenge(ORG_A, record_a.id, server_key=SERVER_KEY,
                                       now=NOW, actor=ACTOR)
        resolver_a = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued_a.challenge.dns_record_name,
                                (issued_a.txt_value,)),
        ))
        reg.verify(ORG_A, record_a.id, issued_a.txt_value, server_key=SERVER_KEY,
                   resolver=resolver_a, now=NOW)
        cross_tenant = reg.get_domain(ORG_B, record_a.id)
        other_challenge = reg.challenge_by_id(ORG_B, issued_a.challenge.id)
        issued_b = reg.issue_challenge(ORG_B, record_b.id, server_key=SERVER_KEY,
                                       now=NOW, actor=ACTOR)
        resolver_b = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued_b.challenge.dns_record_name,
                                (issued_b.txt_value,)),
        ))
        reg.verify(ORG_B, record_b.id, issued_b.txt_value, server_key=SERVER_KEY,
                   resolver=resolver_b, now=NOW)
        results["tenancy_and_conflict"] = {
            "cross_tenant_domain": cross_tenant is None,
            "cross_tenant_challenge": other_challenge is None,
            "state_a": reg.state(ORG_A, record_a.id, now=NOW),
            "state_b": reg.state(ORG_B, record_b.id, now=NOW),
            "audit_a": [item.to_dict() for item in reg.audit(ORG_A)],
        }

        # Concurrent verification attempts (single winner).
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        resolution = []
        lock = threading.Lock()

        def attempt() -> None:
            resolver = fake_dns.FakeDnsResolver((
                models.DnsTxtRecord(issued.challenge.dns_record_name,
                                    (issued.txt_value,)),
            ))
            result = reg.verify(ORG_A, record.id, issued.txt_value,
                                server_key=SERVER_KEY, resolver=resolver, now=NOW)
            with lock:
                resolution.append(result["reason"])

        threads = [threading.Thread(target=attempt) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        results["concurrency"] = {
            "outcomes": sorted(resolution),
            "verified_count": resolution.count("VERIFIED"),
            "state": reg.state(ORG_A, record.id, now=NOW),
        }

        # Rate limits.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = []
        for _ in range(challenge.MAX_CHALLENGES_PER_DOMAIN_PER_HOUR):
            item = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                       now=NOW, actor=ACTOR)
            issued.append(item)
            reg.revoke(ORG_A, record.id, actor=ACTOR, now=NOW)
        try:
            reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                now=NOW, actor=ACTOR)
            rate_result = "NOT_LIMITED"
        except ValueError as exc:
            rate_result = str(exc)
        results["rate_limit"] = {"outcome": rate_result}

        # Revocation and evidence expiration.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued.challenge.dns_record_name,
                                (issued.txt_value,)),
        ))
        reg.verify(ORG_A, record.id, issued.txt_value, server_key=SERVER_KEY,
                   resolver=resolver, now=NOW)
        before = reg.state(ORG_A, record.id, now=NOW)
        after_expiry = reg.state(ORG_A, record.id, now="2027-03-01T00:00:00+00:00")
        reg.revoke(ORG_A, record.id, actor=ACTOR, now=NOW)
        results["revocation_expiration"] = {
            "before": before, "after_expiry": after_expiry,
            "after_revoke": reg.state(ORG_A, record.id, now=NOW),
        }

        # CT enrichment readiness with CP9.2F ownership gate.
        reg = registry.OwnershipRegistry()
        record = _setup(reg)
        issued = reg.issue_challenge(ORG_A, record.id, server_key=SERVER_KEY,
                                     now=NOW, actor=ACTOR)
        resolver = fake_dns.FakeDnsResolver((
            models.DnsTxtRecord(issued.challenge.dns_record_name,
                                (issued.txt_value,)),
        ))
        reg.verify(ORG_A, record.id, issued.txt_value, server_key=SERVER_KEY,
                   resolver=resolver, now=NOW)
        observations = (
            e_models.CandidateObservation(
                domain="acmecorp-login.example", protected_domain="acmecorp.com",
                discovery_source="sslmate-ct-search",
                discovery_method="certificate_transparency",
                provider_id="sslmate", upstream_id="api.certspotter.com",
                observed_at="2026-11-20T00:00:00Z", collected_at=NOW,
                source_record_id="ct-1",
                discovery_reason="CT issuance observation",
                source_confidence="MEDIUM", source_independence="UNKNOWN",
                freshness="HISTORICAL", safe_metadata_ref="ct:issuance-id",
                provenance={"source": "fixture"},
            ),
        )
        results["ct_readiness"] = ct.enrich(
            ORG_A, "acmecorp.com", observations, registry=reg, now=NOW
        )

        results["no_risk_escalation"] = {
            "ct_threat_points": results["ct_readiness"]["automatic_threat_points"],
            "ownership_association_points": association.assess(
                observations[0], "acmecorp.com",
                ownership_result={"state": models.UNKNOWN, "reserved_name": False},
            ).threat_points,
        }
    finally:
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]
    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.2G",
        "phase": "A-offline-prototype",
        "token_bits": 256,
        "challenge_ttl_hours": 24,
        "reverification_days_proposed": registry.REVERIFICATION_DAYS,
        "verification_request_cap": challenge.MAX_ATTEMPTS,
        "results": results,
        "claims": {
            "production_code_changed": False,
            "migration_created": False,
            "live_dns_query": False,
            "provider_account_created": False,
            "synthetic_results_only": True,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run_offline()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "valid_txt": payload["results"]["valid_txt"],
        "expired": payload["results"]["expired"],
        "replay": payload["results"]["replay"],
        "concurrency": payload["results"]["concurrency"],
        "tenancy": {
            key: value for key, value in
            payload["results"]["tenancy_and_conflict"].items()
            if key != "audit_a"
        },
        "rate_limit": payload["results"]["rate_limit"],
        "revocation": payload["results"]["revocation_expiration"],
        "ct": {
            key: value for key, value in payload["results"]["ct_readiness"].items()
            if key != "results"
        },
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
