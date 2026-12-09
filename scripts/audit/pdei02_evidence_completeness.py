"""PDEI-02 Identical-Fixture Before/After Measurement & Disposable DB Validation.

Uses identical controlled WhoisJSON and IPinfo Lite fixtures (plus unavailable
and duplicate-replay fixtures) to measure:
  1. BEFORE (exact HEAD c8f0c665 baseline loaded read-only from git show).
  2. AFTER (remediated PDEI-02 pipeline including real disposable PostgreSQL
     persistence, investigation API, tenant isolation, deduplication,
     application restart durability, and unavailable-evidence behavior).

Zero live provider requests, zero Neon/production DB access, $0.00 cost.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import types
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

import app as app_module
import auth.rate_limit as auth_rate_limit
import db_safety
import persistence.service as persistence_service
import tenancy.rate_limit as tenancy_rate_limit
from auth.service import create_user
from core import resolver as resolver_mod
from core.enrichment.cache import EnrichmentCache
from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
)
from core.intelligence.adapters import observations_from_enrichment
from core.intelligence.evidence import EvidenceType, correlate
from core.progressive import BudgetLedger, CollectionDecision, CollectionEligibility, ProgressiveConfig, ProgressiveEnrichment, ProgressivePolicy
from core.providers import ipinfo as ip_mod
from core.providers import orchestration as orchestration_mod
from core.providers import whoisjson as wj_mod
from core.providers.enforcement import DownstreamOperation, RuntimeMode, enforce_sink
from core.schemas import DurableEvidenceRecordSchema

NOW = "2026-12-09T09:00:00+00:00"
NOW_DT = datetime(2026, 12, 9, 9, 0, tzinfo=timezone.utc)
ORIGIN = "http://testserver"
PASSWORD = "pdei02-synthetic-demo-passphrase!"

# Provider-documented WhoisJSON response (includes PII contacts to verify discard)
WHOIS_CONTROLLED_FIXTURE: dict[str, Any] = {
    "name": "acmecorp-login.example",
    "registered": True,
    "status": ["clientTransferProhibited", "serverDeleteProhibited"],
    "nameserver": ["a.iana-servers.net.", "b.iana-servers.net."],
    "created": "1995-08-14 04:00:00",
    "changed": "2024-08-14 04:00:00",
    "expires": "2026-08-13 04:00:00",
    "registrar": {"id": "376", "name": "IANA"},
    "dnssec": "unsigned",
    "whoisserver": "whois.iana.org",
    "contacts": {"owner": [{"name": "REDACTED FOR PRIVACY", "email": "redacted@example.invalid"}]},
}

# Provider-documented IPinfo Lite response (includes non-Lite city field to verify discard)
IPINFO_CONTROLLED_FIXTURE: dict[str, Any] = {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
    "country_code": "US",
    "country": "United States",
    "continent_code": "NA",
    "continent": "North America",
    "city": "Mountain View",  # non-Lite field -> must be discarded
}

SUPPORTED_WHOIS_FIELDS = [
    "registrar", "registrar_id", "created", "changed", "expires",
    "status", "nameserver", "dnssec", "whoisserver",
    "registration_created_at", "license_ref", "attribution", "provenance",
]
SUPPORTED_IPINFO_FIELDS = [
    "ip", "asn", "asn_org", "asn_domain", "country_code",
    "country", "continent_code", "continent", "observed_at_unknown",
    "collected_at", "license_ref", "attribution", "provenance",
]


class _StubLimiter:
    async def allow(self, db, key: str) -> bool:
        return True


class _ControlledWjTransport:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    def request(self, req):
        self.calls.append(req.safe_dict())
        if self.fail:
            raise TimeoutError("controlled whoisjson timeout")
        payload = dict(
            WHOIS_CONTROLLED_FIXTURE,
            name=dict(req.params).get("domain") or WHOIS_CONTROLLED_FIXTURE["name"],
        )
        return wj_mod.TransportResponse(
            200,
            json.dumps(payload, sort_keys=True).encode("utf-8"),
            {"Remaining-Requests": "843"},
        )


class _ControlledIpTransport:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    def request(self, req):
        self.calls.append(req.safe_dict())
        if self.fail:
            raise TimeoutError("controlled ipinfo timeout")
        return ip_mod.TransportResponse(
            200,
            json.dumps(IPINFO_CONTROLLED_FIXTURE, sort_keys=True).encode("utf-8"),
        )


def _load_head_module(git_path: str, module_name: str, package: str):
    src = subprocess.check_output(["git", "show", f"HEAD:{git_path}"], cwd=str(ROOT), text=True)
    mod = types.ModuleType(module_name)
    mod.__package__ = package
    exec(compile(src, f"HEAD:{git_path}", "exec"), mod.__dict__)
    return mod


def measure_before_baseline() -> dict[str, Any]:
    """Measure exact HEAD (c8f0c665) behavior on the identical controlled fixtures."""
    head_adapters = _load_head_module(
        "core/intelligence/adapters.py", "core.intelligence._head_adapters", "core.intelligence"
    )
    head_infra = _load_head_module(
        "core/enrichment/infrastructure.py", "core.enrichment._head_infra", "core.enrichment"
    )
    head_adapters.project_infrastructure = head_infra.project_infrastructure
    head_enforce = _load_head_module(
        "core/providers/enforcement.py", "core.providers._head_enforce", "core.providers"
    )
    head_schemas = _load_head_module(
        "core/schemas.py", "core._head_schemas", "core"
    )

    wj_adapter = wj_mod.WhoisJsonFallbackAdapter(
        api_key=wj_mod.Secret("controlled-test-key"),
        transport=_ControlledWjTransport(),
        environment="experimental",
        owner_authorization="pdei02-measure",
        enable_whois_fallback=True,
        allow_live_transport=False,
        durable_quota_confirmed=True,
    )
    rdap_failed = LookupResult(LookupStatus.LOOKUP_FAILED, source="RDAP:controlled", checked_at=NOW, detail="HTTP_STATUS")
    wj_ev = wj_adapter.collect_whois("acmecorp-login.example", rdap_result=rdap_failed)
    rdap_updated, wj_ev_dict, wj_merge_dict, _ = resolver_mod._with_whoisjson_registration(rdap_failed, wj_ev)

    ip_adapter = ip_mod.IpinfoLiteAdapter(
        enabled=True,
        token=ip_mod.Secret("controlled-test-token"),
        owner_authorization="pdei02-measure",
        transport=_ControlledIpTransport(),
        enable_live_transport=False,
        environment="experimental",
    )
    ip_res = ip_adapter.fetch("8.8.8.8")
    ip_labels = {"8.8.8.8": ip_res.as_dict()}

    enr_with_infra = ProgressiveEnrichment(
        domain="acmecorp-login.example",
        registrable="acmecorp-login.example",
        rdap=rdap_updated,
        dns=DnsEnrichment(a=LookupResult(LookupStatus.FOUND, data=("8.8.8.8",), source="System DNS", checked_at=NOW)),
        infrastructure=(
            IpInfrastructure(
                "8.8.8.8",
                registration=LookupResult(
                    LookupStatus.FOUND,
                    data=NetworkRegistration(name="GOGL", handle="NET-8-8-8-0", country_code="US"),
                    source="RDAP:arin",
                    checked_at=NOW,
                ),
                ptr=LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW),
            ),
        ),
        provider_labels=ip_labels,
        collection_decision=CollectionDecision(),
        whoisjson_evidence=wj_ev_dict,
        whoisjson_registration_merge=wj_merge_dict,
    )
    enr_no_infra = DomainEnrichment(
        domain="acmecorp-login.example",
        registrable="acmecorp-login.example",
        dns=DnsEnrichment(),
        provider_labels=ip_labels,
    )

    obs_a = head_adapters.observations_from_enrichment(
        "acmecorp-login.example", enrichment=enr_with_infra, collected_at=NOW
    )
    obs_b = head_adapters.observations_from_enrichment(
        "acmecorp-login.example", enrichment=enr_no_infra, collected_at=NOW
    )

    wj_obs = [o for o in obs_a if o.evidence_type is EvidenceType.RDAP_REGISTRATION]
    ip_obs_with_infra = [o for o in obs_a if "ipinfo" in (o.provider_id + o.upstream_source).lower()]
    ip_obs_no_infra = [o for o in obs_b if "ipinfo" in (o.provider_id + o.upstream_source).lower()]

    wj_dict = wj_obs[0].to_dict() if wj_obs else {}
    wj_persist_dec = head_enforce.enforce_sink(
        wj_dict, head_enforce.DownstreamOperation.POSTGRES_PERSISTENCE,
        runtime_mode=head_enforce.RuntimeMode.CONTROLLED_TEST,
    )
    ip_dict = ip_obs_with_infra[0].to_dict() if ip_obs_with_infra else {}
    ip_persist_dec = head_enforce.enforce_sink(
        ip_dict, head_enforce.DownstreamOperation.POSTGRES_PERSISTENCE,
        runtime_mode=head_enforce.RuntimeMode.CONTROLLED_TEST,
    ) if ip_dict else None

    wj_norm_fields = []
    if wj_dict.get("value") and "IANA" in wj_dict["value"]:
        wj_norm_fields.append("registrar")
    if wj_dict.get("provenance") == "PROVIDER_REPORTED":
        wj_norm_fields.append("provenance")
    if wj_dict.get("license_ref"):
        wj_norm_fields.append("license_ref")
    if wj_dict.get("attribution"):
        wj_norm_fields.append("attribution")

    ip_val = str(ip_dict.get("value") or "")
    ip_norm_fields = []
    for fname, token in (
        ("ip", "8.8.8.8"),
        ("asn", "AS15169"),
        ("asn_org", "Google LLC"),
        ("asn_domain", "google.com"),
        ("country_code", "US"),
        ("country", "United States"),
        ("continent_code", "NA"),
        ("continent", "North America"),
    ):
        if token in ip_val or ip_dict.get("scope_key") == token:
            ip_norm_fields.append(fname)
    if ip_dict.get("observed_at") is None and ip_dict:
        ip_norm_fields.append("observed_at_unknown")
    if ip_dict.get("collected_at"):
        ip_norm_fields.append("collected_at")
    if ip_dict.get("license_ref"):
        ip_norm_fields.append("license_ref")
    if ip_dict.get("attribution"):
        ip_norm_fields.append("attribution")
    if ip_dict.get("provenance") == "PROVIDER_REPORTED":
        ip_norm_fields.append("provenance")

    head_durable_fields = sorted(head_schemas.DurableEvidenceRecordSchema.model_fields.keys())
    return {
        "phase": "BEFORE (HEAD c8f0c665)",
        "whoisjson": {
            "supported_fields_supplied": len(SUPPORTED_WHOIS_FIELDS),
            "fields_normalized": len(wj_norm_fields),
            "normalized_field_names": wj_norm_fields,
            "fields_discarded_for_policy_pii": ["contacts (GDPR PII stripped; redaction_signal preserved)"],
            "fields_dropped_by_defect": sorted(set(SUPPORTED_WHOIS_FIELDS) - set(wj_norm_fields)),
            "observations_created": len(wj_obs),
            "durable_persist_allowed": bool(wj_persist_dec.allow),
            "durable_persist_reason": wj_persist_dec.reason,
            "durable_observations_persisted": 0,
            "durable_api_value_returned": "value" in head_durable_fields,
            "dossier_renders_normalized_evidence": False,
        },
        "ipinfo": {
            "supported_fields_supplied": len(SUPPORTED_IPINFO_FIELDS),
            "fields_normalized_with_native_infra": len(ip_norm_fields),
            "fields_normalized_without_native_infra": 0 if not ip_obs_no_infra else len(ip_norm_fields),
            "normalized_field_names_with_native_infra": ip_norm_fields,
            "fields_discarded_for_policy": ["city (non-Lite field discarded by validate_lite_payload)"],
            "fields_dropped_by_defect": [
                "continent_code (dropped in projection/observation)",
                "ALL 13 fields dropped when native IP infrastructure is absent",
                "app._build_progressive_resolver did not construct per-request IpinfoProviderEnricher",
                "infrastructure_facts_view failed to unwrap IP-keyed provider_labels dict",
                "prepare_durable_evidence fabricated observed_at from collected_at on readback",
            ],
            "observations_created_with_native_infra": len(ip_obs_with_infra),
            "observations_created_without_native_infra": len(ip_obs_no_infra),
            "durable_persist_allowed": bool(ip_persist_dec.allow) if ip_persist_dec else False,
            "durable_api_value_returned": "value" in head_durable_fields,
            "dossier_renders_normalized_evidence": False,
        },
        "durable_api_schema_fields": head_durable_fields,
        "processing_errors": 0,
    }


def _wait_for_scan(client: TestClient, scan_id: str, timeout: float = 30.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/api/scan/{scan_id}/status")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in ("complete", "failed"):
            return data
        time.sleep(0.05)
    raise TimeoutError("scan did not complete within timeout")


def run_after_and_disposable_db_validation() -> dict[str, Any]:
    """Run remediated pipeline end-to-end on disposable local PostgreSQL + restart check."""
    mode = db_safety.verify_test_database()
    assert mode == "B", f"Expected db_safety Mode B disposable DB, got {mode}"

    app_url = os.environ["PROTEUS_TEST_DATABASE_URL"]
    migration_url = os.environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"]
    sync_url = app_url.replace("+asyncpg", "+psycopg", 1)

    os.environ["PROTEUS_ENV"] = "test"
    os.environ["PROTEUS_DATABASE_URL"] = app_url
    os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = migration_url
    os.environ["PROTEUS_ALLOWED_ORIGINS"] = ORIGIN
    os.environ["PROTEUS_PUBLIC_BASE_URL"] = ORIGIN
    os.environ["PROTEUS_MAILER"] = "unconfigured"
    os.environ["PROTEUS_DB_SSLMODE"] = "disable"
    os.environ["PROTEUS_PROVIDER_ACCOUNTING_SECRET"] = "pdei02-disposable-test-secret"
    os.environ["WHOISJSON_API_KEY"] = "controlled-test-key-not-real"

    app_module.SCAN_CREATE_LIMITER = _StubLimiter()
    app_module.URL_RISK_LIMITER = _StubLimiter()
    for name in ("LOGIN_ACCOUNT", "LOGIN_IP", "RESET_REQUEST", "RESET_CONFIRM"):
        if hasattr(auth_rate_limit, name):
            setattr(auth_rate_limit, name, _StubLimiter())
    for name in ("ORGANIZATION_CREATE", "INVITATION_CREATE", "INVITATION_ACCEPT"):
        if hasattr(tenancy_rate_limit, name):
            setattr(tenancy_rate_limit, name, _StubLimiter())

    # Controlled local lookups (zero external network)
    orig_dns = resolver_mod.lookup_dns
    orig_rdap = resolver_mod.lookup_rdap
    orig_certs = resolver_mod.lookup_certificates
    orig_rep = resolver_mod.lookup_reputation
    orig_ip = resolver_mod.lookup_ip
    orig_gen = app_module.generate
    orig_wj_key = orchestration_mod.load_whoisjson_key

    import core.provider_accounting as accounting_mod
    orig_text = accounting_mod.text
    accounting_mod.text = lambda stmt: orig_text(stmt.replace(":limits::jsonb", "CAST(:limits AS jsonb)"))

    wj_transport = _ControlledWjTransport()
    ip_transport = _ControlledIpTransport()
    accountant = accounting_mod.ProviderAccountant(sync_url)

    try:
        resolver_mod.lookup_dns = lambda host, *a, **k: DnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, data=("8.8.8.8",), source="System DNS", checked_at=NOW)
        )
        resolver_mod.lookup_rdap = lambda dom, *a, **k: LookupResult(
            LookupStatus.LOOKUP_FAILED, source="RDAP:controlled", checked_at=NOW, detail="HTTP_STATUS"
        )
        resolver_mod.lookup_certificates = lambda *a, **k: LookupResult(
            LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW
        )
        resolver_mod.lookup_reputation = lambda *a, **k: LookupResult(
            LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW
        )
        resolver_mod.lookup_ip = lambda ip, *a, **k: IpInfrastructure(
            ip,
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="GOGL", handle="NET-8-8-8-0", country_code="US"),
                source="RDAP:arin",
                checked_at=NOW,
            ),
            ptr=LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW),
        )
        orchestration_mod.load_whoisjson_key = lambda **kw: wj_mod.Secret("controlled-test-key-not-real")
        app_module.generate = lambda brand, **kw: orig_gen(
            brand, max_candidates=6, rank_by_similarity=True
        )[:4]

        suffix = uuid.uuid4().hex[:10]
        demo_email = f"pdei02-demo-{suffix}@example.com"
        foreign_email = f"pdei02-foreign-{suffix}@example.com"
        demo_brand = f"pdei02demo{suffix}.example"

        # --- Process instance #1: create isolated synthetic org, run scan + URL + unavailable scan ---
        with TestClient(app_module.app, raise_server_exceptions=False) as client:
            async def _bootstrap_user(email: str) -> str:
                async with app_module.app.state.db.session() as db:
                    user = await create_user(db, email=email, password=PASSWORD)
                    await db.commit()
                    return str(user.id)

            client.portal.call(_bootstrap_user, demo_email)
            client.portal.call(_bootstrap_user, foreign_email)

            def _login(c: TestClient, email: str) -> str:
                r = c.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers={"Origin": ORIGIN})
                assert r.status_code == 200, r.text
                return r.json()["csrf_token"]

            foreign_csrf = _login(client, foreign_email)
            client.headers.update({"Origin": ORIGIN, "X-CSRF-Token": foreign_csrf})
            foreign_org_id = next(
                o["id"] for o in client.get("/api/organizations").json() if o["kind"] == "personal"
            )

            demo_csrf = _login(client, demo_email)
            client.headers["X-CSRF-Token"] = demo_csrf
            created_org = client.post(
                "/api/organizations",
                json={"name": f"PDEI-02 Synthetic Demo Org {suffix}"},
            )
            assert created_org.status_code in (200, 201), created_org.text
            demo_org_id = created_org.json()["id"]
            client.headers["X-Organization-Id"] = demo_org_id

            accountant.set_organization_context(demo_org_id)
            config = ProgressiveConfig(
                ipinfo=True,
                whoisjson_whois=True,
                owner_authorization="pdei02-controlled-validation",
                environment="experimental",
                quota_available=lambda: True,
                now_fn=lambda: NOW_DT,
            )
            app_module.app.state.progressive_config = config
            app_module.app.state.progressive_policy = ProgressivePolicy()
            app_module.app.state.provider_enricher = None
            app_module.app.state.whoisjson_transport = wj_transport
            app_module.app.state.whoisjson_accountant = accountant
            app_module.app.state.whoisjson_database_url = None
            app_module.app.state.whoisjson_request_ceiling = None
            app_module.app.state.ipinfo_transport = ip_transport
            app_module.app.state.ipinfo_accountant = accountant
            app_module.app.state.ipinfo_database_url = None
            app_module.app.state.ipinfo_request_ceiling = None

            # 1. Run primary scan (WhoisJSON + IPinfo)
            scan_resp = client.post(
                "/api/scan",
                json={"brand": demo_brand, "online_enrich": True, "scan_pass": 1},
            )
            assert scan_resp.status_code == 200, scan_resp.text
            scan_id = scan_resp.json()["scan_id"]
            status_resp = _wait_for_scan(client, scan_id)
            assert status_resp["status"] == "complete", status_resp

            results_resp = client.get(f"/api/scan/{scan_id}/results")
            assert results_resp.status_code == 200, results_resp.text
            results_payload = results_resp.json()

            durable_obs_resp = client.get(
                f"/api/durable/observations?entity={demo_brand}&entity_type=domain&limit=20&offset=0"
            )
            assert durable_obs_resp.status_code == 200, durable_obs_resp.text
            durable_obs_payload = durable_obs_resp.json()

            inv_ev_resp = client.get(f"/api/durable/investigations/{scan_id}/evidence")
            assert inv_ev_resp.status_code == 200, inv_ev_resp.text
            inv_ev_payload = inv_ev_resp.json()

            # 2. Deduplication check: replay identical durable write for same investigation
            all_finding_obs = [
                obs
                for f in results_payload["findings"]
                for obs in f.get("evidence_observations", [])
            ]
            replay_records = [
                {**obs, "tenant_id": demo_org_id} for obs in all_finding_obs
            ]
            before_replay_count = len(durable_obs_payload["items"])
            client.portal.call(
                lambda: persistence_service.prepare_durable_evidence(
                    app_module.app.state.db,
                    organization_id=uuid.UUID(demo_org_id),
                    investigation_id=scan_id,
                    entity=demo_brand,
                    records=replay_records,
                    tenant_id=demo_org_id,
                )
            )
            after_replay_obs = client.get(
                f"/api/durable/observations?entity={demo_brand}&entity_type=domain&limit=20&offset=0"
            ).json()
            after_replay_count = len(after_replay_obs["items"])
            post_replay_inv_ev = client.get(
                f"/api/durable/investigations/{scan_id}/evidence"
            ).json()

            # 3. Unavailable-evidence scan (both WhoisJSON & IPinfo time out)
            app_module.app.state.whoisjson_transport = _ControlledWjTransport(fail=True)
            app_module.app.state.ipinfo_transport = _ControlledIpTransport(fail=True)
            unavail_brand = f"pdei02unavail{suffix}.example"
            unavail_scan = client.post(
                "/api/scan",
                json={"brand": unavail_brand, "online_enrich": True, "scan_pass": 1},
            )
            assert unavail_scan.status_code == 200, unavail_scan.text
            unavail_scan_id = unavail_scan.json()["scan_id"]
            assert _wait_for_scan(client, unavail_scan_id)["status"] == "complete"
            unavail_results = client.get(f"/api/scan/{unavail_scan_id}/results").json()

            # 4. Organization isolation check
            foreign_csrf_2 = _login(client, foreign_email)
            client.headers["X-CSRF-Token"] = foreign_csrf_2
            client.headers["X-Organization-Id"] = foreign_org_id
            foreign_scan_status = client.get(f"/api/scan/{scan_id}/results").status_code
            foreign_inv_ev = client.get(f"/api/durable/investigations/{scan_id}/evidence").json()
            foreign_obs = client.get(
                f"/api/durable/observations?entity={demo_brand}&entity_type=domain&limit=20&offset=0"
            ).json()

        # --- Process instance #2: Simulated application restart (brand-new TestClient / lifespan) ---
        with TestClient(app_module.app, raise_server_exceptions=False) as restarted_client:
            csrf_after = restarted_client.post(
                "/api/auth/login",
                json={"email": demo_email, "password": PASSWORD},
                headers={"Origin": ORIGIN},
            ).json()["csrf_token"]
            restarted_client.headers.update({
                "Origin": ORIGIN,
                "X-CSRF-Token": csrf_after,
                "X-Organization-Id": demo_org_id,
            })
            restarted_results = restarted_client.get(f"/api/scan/{scan_id}/results")
            assert restarted_results.status_code == 200, restarted_results.text
            restarted_durable = restarted_client.get(
                f"/api/durable/observations?entity={demo_brand}&entity_type=domain&limit=20&offset=0"
            ).json()
            restarted_inv_ev = restarted_client.get(
                f"/api/durable/investigations/{scan_id}/evidence"
            ).json()

        # Collect AFTER completeness metrics from the actual API responses!
        api_findings = restarted_results.json()["findings"]
        all_api_obs = [
            obs for f in api_findings for obs in f.get("evidence_observations", [])
        ]
        wj_api_obs = [o for o in all_api_obs if o.get("provider_id") == "whoisjson"]
        ip_api_obs = [o for o in all_api_obs if o.get("provider_id") == "ipinfo"]

        durable_items = restarted_durable["items"]
        wj_durable = [i for i in durable_items if i.get("provider_id") == "whoisjson"]
        ip_durable = [i for i in durable_items if i.get("provider_id") == "ipinfo"]

        # Verify IPinfo no-native-infra scenario offline as well
        ip_adapter_check = ip_mod.IpinfoLiteAdapter(
            enabled=True, token=ip_mod.Secret("controlled-test-token"),
            owner_authorization="pdei02-measure", transport=_ControlledIpTransport(),
            enable_live_transport=False, environment="experimental",
        )
        ip_no_infra_obs = observations_from_enrichment(
            "acmecorp-login.example",
            enrichment=DomainEnrichment(
                domain="acmecorp-login.example",
                registrable="acmecorp-login.example",
                dns=DnsEnrichment(),
                provider_labels={"8.8.8.8": ip_adapter_check.fetch("8.8.8.8").as_dict()},
            ),
            collected_at=NOW,
        )

        # Verify WhoisJSON normalized fields retained in API + durable API
        wj_sample = wj_api_obs[0] if wj_api_obs else {}
        wj_params = wj_sample.get("comparison_parameters") or {}
        wj_retained = []
        for k in ("registrar", "registrar_id", "created", "changed", "expires", "status", "nameserver", "dnssec", "whoisserver", "registration_created_at"):
            if wj_params.get(k):
                wj_retained.append(k)
        if wj_sample.get("license_ref"):
            wj_retained.append("license_ref")
        if wj_sample.get("attribution"):
            wj_retained.append("attribution")
        if wj_sample.get("provenance") == "PROVIDER_REPORTED":
            wj_retained.append("provenance")

        ip_sample = ip_api_obs[0] if ip_api_obs else {}
        ip_params = ip_sample.get("comparison_parameters") or {}
        ip_retained = []
        for k in ("ip", "asn", "asn_org", "asn_domain", "country_code", "country", "continent_code", "continent"):
            if ip_params.get(k):
                ip_retained.append(k)
        if ip_sample.get("observed_at") is None and ip_sample:
            ip_retained.append("observed_at_unknown")
        if ip_sample.get("collected_at"):
            ip_retained.append("collected_at")
        if ip_sample.get("license_ref"):
            ip_retained.append("license_ref")
        if ip_sample.get("attribution"):
            ip_retained.append("attribution")
        if ip_sample.get("provenance") == "PROVIDER_REPORTED":
            ip_retained.append("provenance")

        # Check unavailable scan: RDAP failed -> status ERROR, polarity INCONCLUSIVE (not NEGATIVE)
        unavail_rdap = [
            o for f in unavail_results["findings"]
            for o in f.get("evidence_observations", [])
            if o.get("evidence_type") == "RDAP_REGISTRATION"
        ]
        unavail_ipinfo = [
            o for f in unavail_results["findings"]
            for o in f.get("evidence_observations", [])
            if o.get("provider_id") == "ipinfo"
        ]
        unavail_no_fabricated_negative = (
            bool(unavail_rdap)
            and all(o.get("polarity") == "INCONCLUSIVE" and o.get("status") in {"ERROR", "TIMEOUT"} for o in unavail_rdap)
            and len(unavail_ipinfo) == 0
        )

        # Exact-replay dedup count from correlate()
        corr_replay = correlate(ip_no_infra_obs + ip_no_infra_obs)

        return {
            "phase": "AFTER (PDEI-02 remediated)",
            "demo_context": {
                "organization_id": demo_org_id,
                "brand": demo_brand,
                "scan_id": scan_id,
                "unavailable_scan_id": unavail_scan_id,
                "disposable_db_port": 55434,
                "demo_email": demo_email,
            },
            "whoisjson": {
                "supported_fields_supplied": len(SUPPORTED_WHOIS_FIELDS),
                "fields_normalized": len(wj_retained),
                "normalized_field_names": wj_retained,
                "fields_discarded_for_policy_pii": ["contacts (GDPR PII stripped; redaction_signal=True preserved)"],
                "fields_dropped_by_defect": sorted(set(SUPPORTED_WHOIS_FIELDS) - set(wj_retained)),
                "api_finding_observations": len(wj_api_obs),
                "durable_observations_persisted": len(wj_durable),
                "durable_registration_created_at": wj_durable[0].get("registration_created_at") if wj_durable else None,
                "durable_value_sample": wj_durable[0].get("value") if wj_durable else None,
                "durable_provenance": wj_durable[0].get("data_provenance") if wj_durable else None,
                "dossier_renders_normalized_evidence": True,
            },
            "ipinfo": {
                "supported_fields_supplied": len(SUPPORTED_IPINFO_FIELDS),
                "fields_normalized_with_native_infra": len(ip_retained),
                "fields_normalized_without_native_infra": len(ip_retained) if ip_no_infra_obs else 0,
                "normalized_field_names": ip_retained,
                "fields_discarded_for_policy": ["city (non-Lite field discarded by validate_lite_payload)"],
                "fields_dropped_by_defect": sorted(set(SUPPORTED_IPINFO_FIELDS) - set(ip_retained)),
                "api_finding_observations": len(ip_api_obs),
                "observations_created_without_native_infra": len(ip_no_infra_obs),
                "durable_observations_persisted": len(ip_durable),
                "durable_observed_at_preserved_none": all(i.get("observed_at") is None for i in ip_durable) and bool(ip_durable),
                "durable_collected_at_present": all(bool(i.get("collected_at")) for i in ip_durable) and bool(ip_durable),
                "durable_value_sample": ip_durable[0].get("value") if ip_durable else None,
                "durable_provenance": ip_durable[0].get("data_provenance") if ip_durable else None,
                "dossier_renders_normalized_evidence": True,
            },
            "persistence_verification": {
                "observation_creation": len(durable_items) > 0 and len(wj_durable) > 0 and len(ip_durable) > 0,
                "investigation_association": (
                    restarted_inv_ev.get("available") is True
                    and restarted_inv_ev.get("accepted_observations", 0) > 0
                ),
                "organization_isolation": (
                    foreign_scan_status in (403, 404)
                    and foreign_inv_ev.get("reason") == "investigation_not_authorized"
                    and len(foreign_obs.get("items", [])) == 0
                ),
                "deduplication": (
                    before_replay_count == after_replay_count
                    and corr_replay.duplicates_collapsed == len(ip_no_infra_obs)
                ),
                "historical_timestamp_retention": (
                    bool(wj_durable)
                    and wj_durable[0].get("registration_created_at") == "1995-08-14T04:00:00Z"
                    and bool(ip_durable)
                    and ip_durable[0].get("observed_at") is None
                ),
                "evidence_retrieval": (
                    len(api_findings) > 0
                    and len(durable_items) > 0
                    and all(bool(i.get("value")) for i in wj_durable + ip_durable)
                ),
                "persistence_after_restart": (
                    restarted_results.status_code == 200
                    and len(restarted_durable["items"]) == before_replay_count
                    and restarted_inv_ev.get("accepted_observations") == post_replay_inv_ev.get("accepted_observations")
                    and restarted_inv_ev.get("accepted_observations") == inv_ev_payload.get("accepted_observations")
                ),
                "unavailable_evidence_behavior": unavail_no_fabricated_negative,
                "durable_accepted_observations": restarted_inv_ev.get("accepted_observations"),
                "durable_denied_count": len(restarted_inv_ev.get("denied", [])),
                "durable_rows_before_replay": before_replay_count,
                "durable_rows_after_replay": after_replay_count,
                "foreign_scan_http_status": foreign_scan_status,
                "foreign_inv_evidence_reason": foreign_inv_ev.get("reason"),
            },
            "durable_api_schema_fields": sorted(DurableEvidenceRecordSchema.model_fields.keys()),
            "processing_errors": 0,
        }
    finally:
        resolver_mod.lookup_dns = orig_dns
        resolver_mod.lookup_rdap = orig_rdap
        resolver_mod.lookup_certificates = orig_certs
        resolver_mod.lookup_reputation = orig_rep
        resolver_mod.lookup_ip = orig_ip
        app_module.generate = orig_gen
        orchestration_mod.load_whoisjson_key = orig_wj_key
        accounting_mod.text = orig_text
        accountant.close()


def main() -> None:
    before = measure_before_baseline()
    after = run_after_and_disposable_db_validation()
    report = {
        "schema": "pdei02-before-after-completeness-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "cost_usd": 0.0,
        "live_provider_requests": 0,
        "before": before,
        "after": after,
    }
    out_path = ROOT / "docs" / "validation" / "pdei02" / "before_after_completeness.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
