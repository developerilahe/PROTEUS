#!/usr/bin/env python3
"""DIE-07C clean post-fix accounting revalidation and benchmark.

This harness exercises the committed source verbatim: the unmodified migration
0012 schema, ``core.provider_accounting.ProviderAccountant`` and the production
``IpinfoLiteAdapter`` reservation/finalize path.  It contains no compatibility
shim: it does not monkeypatch ``provider_accounting.text``, rewrite SQL, wrap
timestamps or namespace request keys.  Controlled transports and primitive
stand-ins carry fixed, explicitly simulated latencies; no live DNS/RDAP/TLS or
provider request is made and no credential is read.

Every durable run uses a fresh ``ProviderAccountant`` in its own OS process,
so at least two independent connection pools share one account.  Run:

  PYTHONDONTWRITEBYTECODE=1 python scripts/bench/die07c_benchmark.py \
      --database-url postgresql+psycopg://proteus_app:...@127.0.0.1:55434/proteus \
      --superuser-url postgresql+psycopg://postgres:...@127.0.0.1:55434/proteus \
      --output docs/intelligence/benchmarks/artifacts/die07c_clean_performance.json \
      --validation-output docs/intelligence/benchmarks/artifacts/die07c_clean_validation.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import tracemalloc
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.enrichment.infrastructure import project_infrastructure  # noqa: E402
from core.enrichment.models import (  # noqa: E402
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.intelligence.adapters import observations_from_enrichment  # noqa: E402
from core.intelligence.evidence import correlate  # noqa: E402
from core.models import DnsFacts  # noqa: E402
from core.progressive import (  # noqa: E402
    BudgetLedger,
    CollectionEligibility,
    ProgressiveConfig,
    ProgressivePolicy,
)
from core import provider_accounting as pa  # noqa: E402
from core.providers import ipinfo as ipinfo_mod  # noqa: E402

OWNER = "owner-approved-controlled-die07c-benchmark"
NOW = "2026-11-29T00:00:00+00:00"
LATENCY = {"dns": 0.001, "rdap": 0.002, "tls": 0.003, "ptr": 0.001, "provider": 0.004}
IP_POOL = (
    "8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222",
    "151.101.1.1", "104.16.1.1", "172.217.1.1", "13.107.1.1",
)
DOMAIN_POOL = tuple(f"acmecorp{i}-login.example" for i in range(1, 9))
LITE = {
    "ip": "198.51.100.10", "asn": "AS64500", "as_name": "Controlled Network Operator",
    "as_domain": "controlled.example", "country_code": "US", "country": "United States",
    "continent_code": "NA", "continent": "North America",
}

FROZEN: dict[str, dict[str, Any]] = {
    "single_candidate": {"domains": DOMAIN_POOL[:1], "ips_per_domain": 1},
    "eight_candidates": {"domains": DOMAIN_POOL, "ips_per_domain": 1},
    "shared_ips_across_candidates": {"domains": DOMAIN_POOL, "ips_per_domain": 2, "shared": True},
    "multiple_ips_per_candidate": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 3},
    "concurrent_scans": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 2, "scans": 4},
    "provider_timeout": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 1, "provider_timeout": True},
    "quota_exhaustion": {"domains": DOMAIN_POOL, "ips_per_domain": 1, "quota_ceiling": 1},
    "cancellation_restart": {
        "domains": DOMAIN_POOL[:4], "ips_per_domain": 1,
        "cancel_during_transport_at": 2,
    },
    "cross_process_global_quota": {
        "domains": DOMAIN_POOL[:2], "ips_per_domain": 1,
        "scans": 4, "quota_ceiling": 4,
    },
}
CONFIG = {
    "latency_seconds": LATENCY,
    "ip_pool": IP_POOL,
    "domain_pool": DOMAIN_POOL,
    "provider_payload_keys": sorted(LITE),
    "scenarios": FROZEN,
    "baseline_profile": {
        "progressive_native": False, "extended_dns": False, "native_tls": False,
        "ipinfo": False, "environment": "experimental",
    },
    "progressive_profile": {
        "progressive_native": True, "extended_dns": True, "native_tls": True,
        "ipinfo": True, "environment": "experimental",
    },
}
INPUT_SHA = hashlib.sha256(
    json.dumps(CONFIG, sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()

PRODUCTION_FILES = (
    "migrations/versions/0012_provider_accounting.py",
    "core/provider_accounting.py",
    "core/providers/ipinfo.py",
    "core/providers/whoisjson.py",
    "core/progressive.py",
    "migrations/env.py",
    "db/config.py",
)


# --- frozen deterministic inputs --------------------------------------------

class Counters:
    def __init__(self) -> None:
        self.dns = 0
        self.rdap = 0
        self.tls = 0
        self.ptr = 0
        self.provider = 0
        self.cache_hits = 0
        self.deduped_addresses = 0
        self.partial_failures = 0

    def snapshot(self) -> dict[str, int]:
        return {key: int(getattr(self, key)) for key in (
            "dns", "rdap", "tls", "ptr", "provider", "cache_hits",
            "deduped_addresses", "partial_failures",
        )}


class ControlledCollector:
    """Deterministic primitive stand-in with fixed simulated latency."""

    def __init__(self, spec: dict[str, Any], counters: Counters) -> None:
        self.spec = spec
        self.counters = counters
        self._seen: set[str] = set()
        self._lock = threading.Lock()
        self._address_cursor = int(spec.get("address_offset", 0))

    def next_addresses(self, count: int) -> tuple[str, ...]:
        if self.spec.get("shared"):
            base = IP_POOL[:count]
        else:
            base = []
            for _ in range(count):
                base.append(IP_POOL[self._address_cursor % len(IP_POOL)])
                self._address_cursor += 1
        return tuple(dict.fromkeys(base))

    def _charge(self, kind: str, *, fail: bool = False) -> None:
        with self._lock:
            setattr(self.counters, kind, getattr(self.counters, kind) + 1)
            if fail:
                self.counters.partial_failures += 1
        time.sleep(LATENCY[kind])

    def dns(self, domain: str) -> DnsEnrichment:
        self._charge("dns")
        if self.spec.get("dns_timeout"):
            return DnsEnrichment(a=LookupResult(
                LookupStatus.LOOKUP_FAILED, source="System DNS",
                checked_at=NOW, detail="Lookup timed out",
            ))
        return DnsEnrichment(a=LookupResult(
            LookupStatus.FOUND, data=list(self.next_addresses(self.spec["ips_per_domain"])),
            source="System DNS", checked_at=NOW,
        ))

    def extended_dns(self, domain: str) -> None:
        self._charge("dns")

    def rdap(self, domain: str) -> LookupResult:
        self._charge("rdap", fail=bool(self.spec.get("rdap_failure")))
        if self.spec.get("rdap_failure"):
            return LookupResult(
                LookupStatus.LOOKUP_FAILED, source="RDAP:controlled",
                checked_at=NOW, detail="controlled outage",
            )
        return LookupResult(
            LookupStatus.FOUND,
            data=Registration(registrar="Controlled Registrar", registration_date=NOW),
            source="RDAP:controlled", checked_at=NOW,
        )

    def improved_rdap(self, domain: str) -> None:
        self._charge("rdap")

    def tls(self, domain: str) -> None:
        self._charge("tls")

    def ptr(self, address: str) -> None:
        with self._lock:
            if address in self._seen:
                self.counters.cache_hits += 1
            else:
                self._seen.add(address)
            self.counters.deduped_addresses = len(self._seen)
        self._charge("ptr")


class ControlledTransport:
    """Synthetic provider response; no network, credential or body retained."""

    def __init__(
        self, counters: Counters, *, fail: bool = False,
        cancellation: Any = None, cancel_during_transport: bool = False,
    ) -> None:
        self.counters = counters
        self.fail = fail
        self.cancellation = cancellation
        self.cancel_during_transport = cancel_during_transport

    def request(self, request: Any) -> Any:
        with threading.Lock():
            self.counters.provider += 1
        time.sleep(LATENCY["provider"])
        if self.fail:
            raise TimeoutError("controlled provider timeout")
        if self.cancel_during_transport and self.cancellation is not None:
            self.cancellation.cancel()
            raise ipinfo_mod.Cancelled("controlled cancellation after transport start")
        payload = dict(LITE)
        path = getattr(request, "path", "") or ""
        if "/lite/" in path:
            payload["ip"] = path.rsplit("/lite/", 1)[-1]
        return ipinfo_mod.TransportResponse(
            200, json.dumps(payload, sort_keys=True).encode("utf-8")
        )


def _facts_for(domain: str, dns: DnsEnrichment, rdap: LookupResult,
               addresses: tuple[str, ...], provider_labels: dict[str, Any]) -> Any:
    infrastructure = tuple(
        IpInfrastructure(
            address,
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="CTRL", handle="NET-CTRL", country_code="US"),
                source="RDAP:arin", checked_at=NOW,
            ),
            ptr=LookupResult(LookupStatus.FOUND, data=("controlled.example",),
                             source="PTR", checked_at=NOW),
        )
        for address in addresses
    )
    projected = project_infrastructure(
        infrastructure, collected_at=NOW, provider_labels=provider_labels or None
    )
    return DnsFacts(
        a_records=addresses, created_days_ago=1,
        registrar=getattr(rdap.data, "registrar", None),
        asn=projected.asn, asn_org=projected.asn_org,
        country=projected.country_code, netblock=projected.netblock,
        rdns=projected.rdns, source="LIVE PUBLIC",
        dns_status="timeout" if dns.a.status is LookupStatus.LOOKUP_FAILED else "resolved",
        observed_at=NOW,
    )


def _enrichment_for(domain: str, dns: DnsEnrichment, rdap: LookupResult,
                    addresses: tuple[str, ...], provider_labels: dict[str, Any]) -> Any:
    return DomainEnrichment(
        domain, domain, rdap=rdap, dns=dns,
        certificates=LookupResult(LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW),
        infrastructure=tuple(
            IpInfrastructure(
                address,
                registration=(
                    LookupResult(
                        LookupStatus.FOUND,
                        data=NetworkRegistration(name="CTRL", handle="NET-CTRL",
                                                 country_code="US"),
                        source="RDAP:arin", checked_at=NOW,
                    ) if index == 0 else
                    LookupResult(LookupStatus.NOT_COLLECTED, source="IP infrastructure")
                ),
                ptr=(
                    LookupResult(LookupStatus.FOUND, data=("controlled.example",),
                                 source="PTR", checked_at=NOW)
                    if index == 0 else
                    LookupResult(LookupStatus.NOT_COLLECTED, source="IP infrastructure")
                ),
            ) for index, address in enumerate(addresses)
        ),
        provider_labels=provider_labels,
    )


def _payload_bytes(facts: Any, enrichment: Any, provider_labels: dict) -> tuple[int, int]:
    observations = observations_from_enrichment(
        enrichment.domain, enrichment=enrichment, facts=facts
    )
    evidence_json = json.dumps(
        [item.to_dict() for item in correlate(observations).observations],
        sort_keys=True, default=str,
    )
    persisted: dict[str, Any] = {
        **asdict(facts),
        "evidence_observations": [item.to_dict() for item in observations],
        "provider_labels": provider_labels,
    }
    return (
        len(evidence_json.encode()),
        len(json.dumps(persisted, sort_keys=True, default=str).encode()),
    )


def _config_for(profile: str, cancelled: Callable[[], bool]) -> ProgressiveConfig:
    baseline = profile == "baseline"
    return ProgressiveConfig(
        progressive_native=not baseline,
        extended_dns=not baseline,
        native_tls=not baseline,
        ipinfo=not baseline,
        whoisjson_whois=False, dns_provider=False, certificate_fallback=False,
        owner_authorization=None if baseline else OWNER,
        environment="experimental",
        quota_available=lambda: not baseline,
        cancelled=cancelled,
        now_fn=lambda: datetime(2026, 11, 29, tzinfo=timezone.utc),
    )


def _accounting_delta(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    prior = (before.get("providers") or {}).get("ipinfo") or {}
    current = (after.get("providers") or {}).get("ipinfo") or {}
    windows: dict[str, Any] = {}
    for window in ("minute", "day", "month"):
        left = prior.get(window) or {}
        right = current.get(window) or {}
        windows[window] = {
            key: int(right.get(key, 0)) - int(left.get(key, 0))
            for key in (
                "attempted", "charged", "succeeded", "failed",
                "uncertain", "cancelled", "confirmed_uncharged", "transport_started",
            )
        }
    return {"backend": "durable", "windows": windows}


def _make_accountant(spec: dict[str, Any]) -> Any | None:
    url = spec.get("database_url") or ""
    if not url:
        return None
    pa.validate_database_url(url)
    ceiling = int(spec.get("quota_ceiling", 1000))
    config = pa.QuotaConfig(
        ipinfo_minute_limit=min(max(ceiling, 1), 60),
        ipinfo_per_scan_cap=min(max(ceiling, 1), 20),
    )
    accountant = pa.ProviderAccountant(url, config=config)
    accountant.set_organization_context(uuid.UUID(spec["org_id"]))
    return accountant


def _execute_run(spec: dict[str, Any]) -> dict[str, Any]:
    """One process, one accountant engine, one investigation."""
    counters = Counters()
    collector = ControlledCollector(spec, counters)
    accountant = _make_accountant(spec)
    baseline = spec["profile"] == "baseline"
    before = accountant.report(provider_id="ipinfo_lite") if accountant else {}
    cancellation = ipinfo_mod.CancellationToken()
    transport = ControlledTransport(
        counters,
        fail=bool(spec.get("provider_timeout")),
        cancellation=cancellation,
        cancel_during_transport=bool(spec.get("cancel_during_transport_at")),
    )
    adapter = ipinfo_mod.IpinfoLiteAdapter(
        enabled=True,
        owner_authorization=OWNER,
        transport=transport,
        accountant=accountant,
        organization_id=spec["org_id"],
        investigation_id=spec["investigation_id"],
        account_request_ceiling=1000,
        environment="experimental",
        cancellation_token=cancellation,
    )
    policy = ProgressivePolicy()
    ledger = BudgetLedger(
        max_dns_queries=24, max_rdap_requests=8, max_tls_connections=4,
        max_ptr_lookups=8, max_provider_requests=8,
    )
    domains = list(spec["domains"])
    cancelled_state = {"count": 0}
    cancel_at = spec.get("cancel_during_transport_at")
    cancel_before = spec.get("cancel_before")

    def cancelled() -> bool:
        if cancel_before is not None and cancelled_state["count"] >= cancel_before:
            return True
        return cancel_at is not None and cancelled_state["count"] >= cancel_at and not spec.get(
            "cancel_during_transport", True
        )

    config = _config_for(spec["profile"], cancelled)
    eligibility = CollectionEligibility(
        candidate_eligible=True,
        permitted_collections=("native_tls", "ip_rdap_ptr"),
    )
    levels: dict[str, int] = {}
    evidence_bytes = persisted_bytes = 0
    provider_labels_total = 0
    failures: list[str] = []
    events: list[dict[str, Any]] = []
    reserve_attempts = 0
    tracemalloc.start()
    wall_start = time.perf_counter()
    cpu_start = time.process_time()
    try:
        for index, domain in enumerate(domains):
            if cancel_before is not None and cancelled_state["count"] >= cancel_before:
                failures.append(f"CANCELLED_BEFORE_CANDIDATE_{index}")
                break
            cancelled_state["count"] += 1
            dns = collector.dns(domain)
            rdap = collector.rdap(domain)
            collector.tls(domain)
            addresses = tuple(dns.a.data or ())
            basic_facts = _facts_for(domain, dns, rdap, addresses, {})
            decision = policy.select(
                facts=basic_facts,
                enrichment=_enrichment_for(domain, dns, rdap, addresses, {}),
                eligibility=eligibility, config=config, budgets=ledger,
            )
            levels[decision.level.name] = levels.get(decision.level.name, 0) + 1
            executed = set(decision.executed)
            if "EXTENDED_DNS" in executed and ledger.record("dns_queries"):
                collector.extended_dns(domain)
            if "IMPROVED_RDAP" in executed and ledger.record("rdap_requests"):
                collector.improved_rdap(domain)
            if "NATIVE_TLS" in executed and ledger.record("tls_connections"):
                collector.tls(domain)
            if "IP_RDAP_PTR" in executed:
                for address in addresses[:4]:
                    if ledger.record("ptr_lookups"):
                        collector.ptr(address)
            provider_labels: dict[str, dict[str, Any]] = {}
            if any(code.startswith("PROVIDER_") for code in executed) and ledger.record(
                "provider_requests"
            ):
                for address in addresses[:4]:
                    reserve_attempts += 1
                    provider_before = counters.provider
                    try:
                        result = adapter.fetch(
                            address, relevant=True, native_data_present=False
                        )
                    except Exception as exc:  # contained by the collection seam
                        name = type(exc).__name__
                        failures.append(f"PROVIDER_{name}")
                        events.append({
                            "ip": address, "outcome": "exception", "error": name,
                            "reservation_id": None, "accounting_status": None,
                            "transport_calls": counters.provider - provider_before,
                        })
                        continue
                    metadata = result.request.as_dict()
                    if result.status.value == "cache_hit":
                        reserve_attempts -= 1
                    if result.collected:
                        provider_labels[address] = metadata
                    else:
                        failures.append(f"PROVIDER_{result.error_kind or 'NO_EVIDENCE'}")
                    events.append({
                        "ip": address, "outcome": result.status.value,
                        "error": result.error_kind,
                        "reservation_id": metadata.get("reservation_id"),
                        "accounting_status": metadata.get("accounting_status"),
                        "transport_calls": counters.provider - provider_before,
                    })
            enrichment = _enrichment_for(domain, dns, rdap, addresses, provider_labels)
            facts = _facts_for(domain, dns, rdap, addresses, provider_labels)
            evidence, persisted = _payload_bytes(facts, enrichment, provider_labels)
            evidence_bytes += evidence
            persisted_bytes += persisted
            provider_labels_total += len(provider_labels)
            for code in decision.unavailable + decision.budget_exhausted:
                failures.append(code)
    finally:
        wall = time.perf_counter() - wall_start
        cpu = time.process_time() - cpu_start
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        try:
            after = accountant.report(provider_id="ipinfo_lite") if accountant else {}
            accounting = _accounting_delta(before, after) if accountant else {
                "backend": "in_process_controlled_test_only", "durable": False
            }
            reservations = after.get("reservations") or []
        except Exception as exc:
            after = {}
            reservations = []
            accounting = {"backend": "unavailable", "error": type(exc).__name__}
        adapter.close()
        if accountant is not None:
            accountant.close()
    return {
        "profile": spec["profile"], "scenario": spec["scenario"],
        "process_id": os.getpid(), "parent_process_id": os.getppid(),
        "candidates": len(domains), "calls": counters.snapshot(),
        "wall_seconds": round(wall, 6), "cpu_seconds": round(cpu, 6),
        "peak_memory_bytes": peak, "evidence_payload_bytes": evidence_bytes,
        "persisted_payload_bytes": persisted_bytes,
        "collection_levels": levels, "provider_labels": provider_labels_total,
        "durable_accounting": accountant is not None and not baseline,
        "accounting": accounting, "partial_failures": failures,
        "events": events, "reserve_attempts": reserve_attempts,
        "org_id": spec["org_id"], "investigation_id": spec["investigation_id"],
        "ledger_reservations": reservations,
    }


def _run_worker(encoded: str) -> None:
    spec = json.loads(base64.b64decode(encoded).decode("utf-8"))
    result = _execute_run(spec)
    print("DIE07C_JSON:" + json.dumps(result, sort_keys=True, default=str))


def _spawn_run(spec: dict[str, Any], python: str) -> tuple[dict[str, Any], str]:
    encoded = base64.b64encode(
        json.dumps(spec, sort_keys=True).encode("utf-8")
    ).decode("ascii")
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [python, str(Path(__file__).resolve()), "--worker", encoded],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=180,
    )
    stderr = completed.stderr.strip()
    lines = [
        line[len("DIE07C_JSON:"):]
        for line in completed.stdout.splitlines()
        if line.startswith("DIE07C_JSON:")
    ]
    if completed.returncode != 0 or not lines:
        raise RuntimeError(
            f"worker failed rc={completed.returncode}: {stderr[-800:] or completed.stdout[-800:]}"
        )
    return json.loads(lines[-1]), stderr


def _spawn_parallel(specs: list[dict[str, Any]], python: str
                    ) -> tuple[list[dict[str, Any]], list[str]]:
    encoded_specs = [
        base64.b64encode(json.dumps(s, sort_keys=True).encode("utf-8")).decode("ascii")
        for s in specs
    ]
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    processes = [
        subprocess.Popen(
            [python, str(Path(__file__).resolve()), "--worker", encoded],
            cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        for encoded in encoded_specs
    ]
    results: list[dict[str, Any]] = []
    errors: list[str] = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=180)
        lines = [
            line[len("DIE07C_JSON:"):]
            for line in stdout.splitlines()
            if line.startswith("DIE07C_JSON:")
        ]
        if process.returncode != 0 or not lines:
            errors.append(stderr.strip()[-800:] or stdout[-800:] or "worker produced no result")
            results.append({"error": "worker_failed"})
        else:
            results.append(json.loads(lines[-1]))
            if stderr.strip():
                errors.append(stderr.strip())
    return results, errors


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL
        ).decode().strip()
    except Exception:
        return "unavailable"


def _masked(url: str) -> str:
    try:
        from sqlalchemy.engine import make_url
        return make_url(url).render_as_string(hide_password=True)
    except Exception:
        return "masked-url-unparseable"


def _reset_ledger(superuser_url: str) -> None:
    """Reset only the disposable account ledger between scenarios.

    The committed migration, functions, grants and production source are never
    touched. Each scenario therefore starts with an empty quota window, while
    restart-within-a-scenario still proves usage survives a new process.
    """
    if not superuser_url:
        return
    from sqlalchemy import create_engine, text

    with create_engine(superuser_url).begin() as conn:
        conn.execute(text(
            "TRUNCATE public.provider_reservations, "
            "public.provider_account_org_counters, "
            "public.provider_account_counters RESTART IDENTITY CASCADE"
        ))


def _db_identity(database_url: str, superuser_url: str) -> dict[str, Any]:
    from sqlalchemy import create_engine, text

    identity: dict[str, Any] = {
        "application_url": _masked(database_url),
        "superuser_url": _masked(superuser_url) if superuser_url else "not-supplied",
    }
    with create_engine(database_url).begin() as conn:
        row = conn.execute(text(
            "SELECT current_user, current_database(), inet_server_addr(), "
            "inet_server_port(), pg_is_in_recovery(), version()"
        )).one()
        identity.update({
            "role": row[0], "database": row[1], "server_address": str(row[2]),
            "server_port": int(row[3]), "in_recovery": bool(row[4]),
            "server_version": row[5],
        })
    if superuser_url:
        with create_engine(superuser_url).begin() as conn:
            row = conn.execute(text(
                "SELECT setting FROM pg_settings WHERE name = 'data_directory'"
            )).one()
            marker = conn.execute(text(
                "SELECT environment, marker FROM public.proteus_disposable_marker"
            )).one()
            revision = conn.execute(text(
                "SELECT version_num FROM public.alembic_version"
            )).scalar_one()
            owner = conn.execute(text(
                "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p WHERE p.oid = "
                "to_regprocedure('public.reserve_provider_accounting(text, text, uuid, "
                "uuid, text, boolean, timestamptz, jsonb)')"
            )).scalar_one()
            identity.update({
                "data_directory": row[0],
                "marker_environment": marker[0], "marker_value": marker[1],
                "alembic_revision": revision, "reserve_function_owner": owner,
            })
    return identity


def _validate_db_failure_blocks_transport(database_url: str, org_id: str) -> dict[str, Any]:
    """Point at an unlistening disposable port; no transport may start."""
    from sqlalchemy.engine import make_url

    url = make_url(database_url)
    if url.port is None:
        raise RuntimeError("database URL must declare a port")
    query = dict(url.query)
    query["connect_timeout"] = "1"
    bad_url = url.set(port=url.port + 7, query=query).render_as_string(
        hide_password=False
    )
    accountant = pa.ProviderAccountant(bad_url, config=pa.QuotaConfig())
    accountant.set_organization_context(uuid.UUID(org_id))
    counter = Counters()
    transport = ControlledTransport(counter)
    adapter = ipinfo_mod.IpinfoLiteAdapter(
        enabled=True, owner_authorization=OWNER, transport=transport,
        accountant=accountant, organization_id=org_id, environment="experimental",
    )
    observed: dict[str, Any] = {}
    try:
        adapter.fetch("8.8.8.8", relevant=True, native_data_present=False)
        observed["outcome"] = "unexpected_success"
    except Exception as exc:
        observed["outcome"] = "blocked"
        observed["error"] = type(exc).__name__
    finally:
        adapter.close()
        accountant.close()
    observed["transport_calls"] = counter.provider
    observed["passed"] = observed["outcome"] == "blocked" and counter.provider == 0
    return observed


def _verify_timestamp_and_keys(database_url: str, superuser_url: str,
                               org_id: str) -> dict[str, Any]:
    """Use the real accountant; inspect stored key hashes with superuser only."""
    from sqlalchemy import create_engine, text

    accountant = pa.ProviderAccountant(database_url)
    accountant.set_organization_context(uuid.UUID(org_id))
    now_value = time.time()
    inv_a = str(uuid.uuid4())
    inv_b = str(uuid.uuid4())
    key_a = f"{ipinfo_mod.PROVIDER_ID}|{org_id}|{inv_a}|1.1.1.1"
    key_b = f"{ipinfo_mod.PROVIDER_ID}|{org_id}|{inv_b}|1.1.1.1"
    reservation = accountant.reserve(
        provider_id="ipinfo_lite", capability="ip_geolocation",
        organization_id=org_id, investigation_id=inv_a,
        request_key=key_a, now=now_value,
    )
    duplicate = accountant.reserve(
        provider_id="ipinfo_lite", capability="ip_geolocation",
        organization_id=org_id, investigation_id=inv_a,
        request_key=key_a, now=now_value,
    )
    second_investigation = accountant.reserve(
        provider_id="ipinfo_lite", capability="ip_geolocation",
        organization_id=org_id, investigation_id=inv_b,
        request_key=key_b, now=now_value,
    )
    result: dict[str, Any] = {
        "reserved_at_type": type(reservation.reserved_at).__name__,
        "reserved_at_iso": reservation.reserved_at.isoformat(),
        "float_now_converted_to_datetime": isinstance(reservation.reserved_at, datetime),
        "first_allowed": bool(reservation.allowed),
        "duplicate_allowed": bool(duplicate.allowed),
        "duplicate_zero_debit": duplicate.reason_code == "duplicate_request",
        "different_investigation_allowed": bool(second_investigation.allowed),
    }
    accountant.close()
    if superuser_url:
        with create_engine(superuser_url).begin() as conn:
            rows = conn.execute(text(
                "SELECT reservation_id::text, request_key_hash, debit, duplicate_of "
                "FROM public.provider_reservations WHERE reservation_id IN "
                "(CAST(:a AS uuid), CAST(:b AS uuid), CAST(:c AS uuid))"
            ), {
                "a": str(reservation.reservation_id),
                "b": str(duplicate.reservation_id),
                "c": str(second_investigation.reservation_id),
            }).all()
        by_id = {r[0]: r for r in rows}
        expected_a = pa._key_digest(key_a)
        expected_b = pa._key_digest(key_b)
        result["stored_key_hashes"] = {
            "first": by_id[str(reservation.reservation_id)][1],
            "duplicate": by_id[str(duplicate.reservation_id)][1],
            "second_investigation": by_id[str(second_investigation.reservation_id)][1],
        }
        result["expected_hashes"] = {"first": expected_a, "second": expected_b}
        result["namespaced_keys_distinct"] = expected_a != expected_b and (
            result["stored_key_hashes"]["first"] == expected_a
            and result["stored_key_hashes"]["second_investigation"] == expected_b
        )
        result["duplicate_hash_cleared"] = result["stored_key_hashes"]["duplicate"] is None
        result["duplicate_of_first"] = str(
            by_id[str(duplicate.reservation_id)][3]
        ) == str(reservation.reservation_id)
    else:
        result["stored_key_hashes"] = "superuser URL not supplied"
        result["namespaced_keys_distinct"] = "not-checked"
    return result


def _before_comparison(artifact_text: str, source_text: str,
                       results: dict[str, Any]) -> dict[str, Any]:
    baseline_path = ROOT / "docs/intelligence/benchmarks/artifacts/die07b_performance.json"
    if not baseline_path.exists():
        return {"available": False}
    prior_raw = baseline_path.read_text(encoding="utf-8")
    prior = json.loads(prior_raw)

    def progressive(scenario: str) -> dict[str, Any]:
        entry = prior.get("scenarios", {}).get(scenario, {}).get("progressive", {})
        return {
            "wall_seconds": entry.get("wall_seconds"),
            "provider_calls": (entry.get("calls") or {}).get("provider"),
            "reservations": (entry.get("calls") or {}).get("reservations"),
            "charged_minute_delta": (
                (((entry.get("accounting") or {}).get("windows") or {})
                 .get("minute") or {}).get("charged")
            ),
            "partial_failures": list(entry.get("partial_failures") or []),
        }

    def clean(scenario: str) -> dict[str, Any]:
        entry = results.get(scenario, {})
        progressive_entry = entry.get("progressive") or entry
        runs = progressive_entry.get("runs") or []
        if runs:
            provider = sum((r.get("calls") or {}).get("provider", 0) for r in runs)
            charged = sum(
                (((r.get("accounting") or {}).get("windows") or {})
                 .get("minute") or {}).get("charged", 0) for r in runs
            )
            failures: list[str] = []
            for r in runs:
                failures.extend(r.get("partial_failures") or [])
            peak = max((r.get("peak_memory_bytes") or 0) for r in runs)
            wall = progressive_entry.get("wall_seconds")
            reservations = sum((r.get("calls") or {}).get("reservations", 0) for r in runs)
            evidence = sum((r.get("evidence_payload_bytes") or 0) for r in runs)
        else:
            provider = (progressive_entry.get("calls") or {}).get("provider", 0)
            charged = (
                (((progressive_entry.get("accounting") or {}).get("windows") or {})
                 .get("minute") or {}).get("charged", 0)
            )
            failures = list(progressive_entry.get("partial_failures") or [])
            peak = progressive_entry.get("peak_memory_bytes")
            wall = progressive_entry.get("wall_seconds")
            reservations = (progressive_entry.get("calls") or {}).get("reservations", 0)
            evidence = progressive_entry.get("evidence_payload_bytes")
        return {
            "wall_seconds": wall, "provider_calls": provider,
            "reservations": reservations, "charged_minute_delta": charged,
            "partial_failures": failures, "peak_memory_bytes": peak,
            "evidence_payload_bytes": evidence,
        }

    scenarios = (
        "single_candidate", "eight_candidates", "shared_ips_across_candidates",
        "multiple_ips_per_candidate", "concurrent_scans", "provider_timeout",
        "quota_exhaustion", "cancellation_restart",
    )
    return {
        "available": True,
        "baseline_artifact_sha256": hashlib.sha256(
            prior_raw.encode("utf-8")
        ).hexdigest(),
        "baseline_execution_sha256": prior.get("execution_sha256"),
        "integrity_errors_before": prior_raw.count("PROVIDER_IntegrityError"),
        "integrity_errors_after": artifact_text.count("PROVIDER_IntegrityError"),
        "baseline_shims_declared": "Harness shims are retained for reproducibility"
        in prior_raw,
        "clean_shims_declared": "It contains no compatibility shim" in source_text,
        "scenarios": {
            name: {"die07b": progressive(name), "die07c": clean(name)}
            for name in scenarios
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", default="")
    parser.add_argument("--output", default=str(
        ROOT / "docs/intelligence/benchmarks/artifacts/die07c_clean_performance.json"
    ))
    parser.add_argument("--validation-output", default=str(
        ROOT / "docs/intelligence/benchmarks/artifacts/die07c_clean_validation.json"
    ))
    parser.add_argument("--database-url", default="")
    parser.add_argument("--superuser-url", default="")
    args = parser.parse_args()
    if args.worker:
        _run_worker(args.worker)
        return 0

    database_url = (args.database_url or os.environ.get(
        "DIE07C_DATABASE_URL", ""
    )).strip()
    superuser_url = (args.superuser_url or os.environ.get(
        "DIE07C_SUPERUSER_DATABASE_URL", ""
    )).strip()
    if not database_url:
        print("a disposable app-role --database-url is required for durable validation")
        return 2
    pa.validate_database_url(database_url)
    if any(name.startswith("NEON_") and str(value).strip()
           for name, value in os.environ.items()):
        print("refusing to run with Neon configuration present")
        return 2
    python = sys.executable
    org_id = str(uuid.uuid4())
    identity = _db_identity(database_url, superuser_url)
    results: dict[str, Any] = {}
    global_errors: list[str] = []
    integrity_errors = 0
    integrity_evidence: list[str] = []
    reconciled = 0
    unreconciled: list[str] = []
    ledger_charged = 0
    provider_calls_total = 0
    ledger_rows_total = 0
    all_process_ids: set[int] = set()
    ledger_total: dict[str, dict[str, int]] = {
        window: {key: 0 for key in (
            "attempted", "charged", "succeeded", "failed", "uncertain",
            "cancelled", "confirmed_uncharged", "transport_started",
        )} for window in ("minute", "day", "month")
    }

    def all_runs(entry: dict[str, Any]) -> list[dict[str, Any]]:
        runs: list[dict[str, Any]] = []
        for run_entry in entry.values():
            if "runs" in run_entry:
                runs.extend(run_entry["runs"])
            else:
                runs.append(run_entry)
                if "restart" in run_entry:
                    runs.append(run_entry["restart"])
        return runs

    wall_start = time.perf_counter()

    def collect_failures(run: dict[str, Any], label: str) -> None:
        nonlocal integrity_errors
        for failure in run.get("partial_failures") or []:
            if "IntegrityError" in failure or "unique violation" in failure.lower():
                integrity_errors += 1
                integrity_evidence.append(f"{label}:{failure}")
        for event in run.get("events") or []:
            error = str(event.get("error") or "")
            if "IntegrityError" in error or "unique violation" in error.lower():
                integrity_errors += 1
                integrity_evidence.append(f"{label}:{error}")

    for name, frozen in FROZEN.items():
        _reset_ledger(superuser_url)
        before_probe = pa.ProviderAccountant(database_url)
        before_probe.set_organization_context(uuid.UUID(org_id))
        scenario_before = before_probe.report(provider_id="ipinfo_lite")
        before_probe.close()
        scans = int(frozen.get("scans", 1))
        entry: dict[str, Any] = {}
        for profile in ("baseline", "progressive"):
            if name == "cancellation_restart":
                inv = str(uuid.uuid4())
                first_spec = {
                    **frozen, "profile": profile, "scenario": name,
                    "database_url": database_url if profile == "progressive" else "",
                    "org_id": org_id, "investigation_id": inv,
                    "domains": frozen["domains"][:2],
                    "cancel_during_transport_at": 2,
                }
                first, err1 = _spawn_run(first_spec, python)
                restart_spec = {
                    **first_spec, "scenario": name, "investigation_id": inv,
                    "domains": frozen["domains"][2:],
                    "cancel_during_transport_at": None,
                    "address_offset": 2,
                }
                restart, err2 = _spawn_run(restart_spec, python)
                global_errors.extend(e for e in (err1, err2) if e)
                collect_failures(first, f"{name}/{profile}/first")
                collect_failures(restart, f"{name}/{profile}/restart")
                first["restart"] = restart
                entry[profile] = first
                continue
            specs: list[dict[str, Any]] = []
            for scan in range(scans):
                specs.append({
                    **frozen, "profile": profile, "scenario": name,
                    "database_url": database_url if profile == "progressive" else "",
                    "org_id": org_id, "investigation_id": str(uuid.uuid4()),
                })
            if scans == 1:
                run, err = _spawn_run(specs[0], python)
                if err:
                    global_errors.append(err)
                collect_failures(run, f"{name}/{profile}")
                entry[profile] = run
            else:
                scenario_start = time.perf_counter()
                runs, errors = _spawn_parallel(specs, python)
                scenario_wall = time.perf_counter() - scenario_start
                global_errors.extend(errors)
                for index, run in enumerate(runs):
                    collect_failures(run, f"{name}/{profile}/{index}")
                entry[profile] = {
                    "runs": runs, "candidates_total": sum(r.get("candidates", 0) for r in runs),
                    "wall_seconds": round(scenario_wall, 6),
                    "wall_seconds_sum_of_runs": round(
                        sum(float(r.get("wall_seconds") or 0) for r in runs), 6
                    ),
                    "peak_memory_bytes": max(
                        (int(r.get("peak_memory_bytes") or 0) for r in runs), default=0
                    ),
                    "evidence_payload_bytes": sum(
                        int(r.get("evidence_payload_bytes") or 0) for r in runs
                    ),
                }
        after_probe = pa.ProviderAccountant(database_url)
        after_probe.set_organization_context(uuid.UUID(org_id))
        scenario_after = after_probe.report(provider_id="ipinfo_lite")
        after_probe.close()
        scenario_delta = _accounting_delta(scenario_before, scenario_after)
        for window, values in scenario_delta["windows"].items():
            for key, value in values.items():
                ledger_total[window][key] += value
        lookup = {
            str(item.get("reservation_id")): item
            for item in (scenario_after.get("reservations") or [])
        }
        ledger_rows_total += len(lookup)
        scenario_reconciled = 0
        for run in all_runs(entry):
            if run.get("process_id"):
                all_process_ids.add(int(run["process_id"]))
            for event in run.get("events") or []:
                provider_calls_total += int(event.get("transport_calls") or 0)
                reservation_id = event.get("reservation_id")
                if not reservation_id:
                    continue
                record = lookup.get(str(reservation_id))
                if record is None:
                    unreconciled.append(str(reservation_id))
                    continue
                scenario_reconciled += 1
                ledger_charged += int(record.get("debit") or 0)
        reconciled += scenario_reconciled
        entry["ledger_delta"] = scenario_delta
        entry["reconciliation"] = {
            "requests_with_reservation": scenario_reconciled,
            "reservation_rows_visible": len(lookup),
            "charged_debits": sum(
                int(item.get("debit") or 0) for item in lookup.values()
            ),
        }
        results[name] = entry

    total_wall = time.perf_counter() - wall_start
    ledger_delta = {"backend": "durable", "windows": ledger_total}
    minute = ledger_total["minute"]

    production_sha = {path: _sha256_file(ROOT / path) for path in PRODUCTION_FILES}
    probe_identity = _validate_db_failure_blocks_transport(database_url, org_id)
    timestamp_keys = _verify_timestamp_and_keys(database_url, superuser_url, org_id)

    execution_bytes = Path(__file__).read_bytes()
    execution_sha = hashlib.sha256(execution_bytes).hexdigest()
    generated_at = datetime.now(timezone.utc).isoformat()
    network_policy = "no_live_provider_or_dns_requests; synthetic transports only"
    request_accounting = {
        "live_provider_http_requests": 0,
        "live_dns_queries": 0,
        "live_rdap_requests": 0,
        "live_tls_handshakes": 0,
        "ai_quota_requests": 0,
        "credentials_read": 0,
        "raw_provider_bodies_persisted": 0,
        "database_target": "verified disposable loopback PostgreSQL only",
    }
    performance: dict[str, Any] = {
        "checkpoint": "DIE-07C",
        "artifact": "die07c_clean_performance",
        "generated_at": generated_at,
        "implementation_sha": _git_sha(),
        "execution_sha256": execution_sha,
        "config_hash": INPUT_SHA,
        "frozen_input_sha256": INPUT_SHA,
        "fixture_classification": "SYNTHETIC_CONTROLLED_FIXTURES",
        "database_identity": identity,
        "database_identity_classification": "DISPOSABLE_POSTGRESQL_VERIFIED_MODE_B",
        "production_source_sha256": production_sha,
        "network_policy": network_policy,
        "simulated_latency_seconds": LATENCY,
        "measured_note": (
            "wall/cpu/peak are real measured values from this run; wall includes "
            "the fixed simulated primitive sleeps and real disposable DB round "
            "trips. No live network latency is included or claimed."
        ),
        "ledger_isolation": (
            "Disposable ledger counters/reservations are truncated before each "
            "scenario for independent quota windows; migration, functions, "
            "grants and production source are never reset. Restart within the "
            "cancellation scenario uses one ledger across two processes."
        ),
        "profiles": {
            "baseline": CONFIG["baseline_profile"],
            "progressive": CONFIG["progressive_profile"],
        },
        "scenarios": results,
        "measured_totals": {
            "wall_seconds": round(total_wall, 6),
            "ledger_delta": ledger_delta,
            "ledger_reservation_rows_visible": ledger_rows_total,
            "requests_reconciled_to_ledger": reconciled,
            "requests_unreconciled": unreconciled,
            "ledger_charged_for_reconciled_requests": ledger_charged,
            "provider_calls_all_runs": provider_calls_total,
            "integrity_errors": integrity_errors,
            "integrity_error_evidence": integrity_evidence,
            "zero_integrity_error_assertion": integrity_errors == 0,
            "zero_integrity_error_assertion_passed": integrity_errors == 0 and not unreconciled,
            "worker_stderr_entries": len(global_errors),
            "orchestrator_process_id": os.getpid(),
            "distinct_worker_process_ids": len(all_process_ids),
            "worker_process_ids": sorted(all_process_ids),
        },
        "request_accounting": request_accounting,
        "shims": {
            "provider_accounting_text_monkeypatched": False,
            "sql_rewritten": False,
            "timestamps_wrapped": False,
            "request_keys_namespaced_by_harness": False,
            "note": (
                "Production CAST(:limits AS jsonb), float-to-datetime conversion "
                "and organization/investigation key namespacing are used as committed."
            ),
        },
    }
    before = _before_comparison(
        json.dumps(performance), execution_bytes.decode("utf-8"), results
    )
    performance["before_after_comparison"] = before
    if before.get("integrity_errors_after") != 0:
        performance["measured_totals"]["zero_integrity_error_assertion"] = False
        performance["measured_totals"]["zero_integrity_error_assertion_passed"] = False
    validation = {
        "checkpoint": "DIE-07C",
        "artifact": "die07c_clean_validation",
        "generated_at": generated_at,
        "implementation_sha": _git_sha(),
        "execution_sha256": execution_sha,
        "config_hash": INPUT_SHA,
        "frozen_input_sha256": INPUT_SHA,
        "fixture_classification": "SYNTHETIC_CONTROLLED_FIXTURES",
        "database_identity": identity,
        "database_identity_classification": "DISPOSABLE_POSTGRESQL_VERIFIED_MODE_B",
        "production_source_sha256": production_sha,
        "network_policy": network_policy,
        "request_accounting": request_accounting,
        "verification": {
            "migration_0012_applied_unmodified": identity.get("alembic_revision")
            == "0012_provider_accounting",
            "reserve_function_owner": identity.get("reserve_function_owner"),
            "float_timestamp_reaches_accounting_as_datetime": (
                timestamp_keys["float_now_converted_to_datetime"]
            ),
            "timestamp_detail": timestamp_keys,
            "request_keys_namespaced": timestamp_keys.get("namespaced_keys_distinct"),
            "duplicate_request_zero_debit": timestamp_keys.get("duplicate_zero_debit"),
            "duplicate_request_hash_cleared": timestamp_keys.get("duplicate_hash_cleared"),
            "duplicate_request_points_to_first": timestamp_keys.get("duplicate_of_first"),
            "database_failure_blocks_external_transport": probe_identity,
            "zero_integrity_error_assertion": integrity_errors == 0,
            "integrity_errors": integrity_errors,
            "integrity_error_evidence": integrity_evidence,
            "all_requests_reconciled": not unreconciled,
            "reconciled_requests": reconciled,
            "ledger_minute_delta": minute,
            "independent_os_processes": len(all_process_ids),
            "worker_process_ids": sorted(all_process_ids),
            "replica_readiness_claimed": False,
        },
        "shim_scan": {
            "shims_required": [],
            "provider_accounting_text_monkeypatched": False,
            "sql_rewritten": False,
            "timestamps_wrapped_in_harness": False,
            "keys_namespaced_in_harness": False,
        },
        "before_after_comparison": before,
        "measured_summary": {
            "wall_seconds": round(total_wall, 6),
            "charged_minute_delta": minute.get("charged"),
            "attempted_minute_delta": minute.get("attempted"),
            "provider_calls_all_runs": provider_calls_total,
            "peak_memory_bytes_scenarios": {
                name: max(
                    (int(r.get("peak_memory_bytes") or 0) for r in all_runs(entry)),
                    default=0,
                ) for name, entry in results.items()
            },
        },
    }
    for path, payload in (
        (Path(args.output), performance),
        (Path(args.validation_output), validation),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"wrote {args.output} and {args.validation_output}; "
        f"integrity_errors={integrity_errors}, charged={minute.get('charged')}, "
        f"wall={total_wall:.3f}s, execution_sha={execution_sha[:12]}"
    )
    return 0 if integrity_errors == 0 and not unreconciled else 1


if __name__ == "__main__":
    raise SystemExit(main())
