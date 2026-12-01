#!/usr/bin/env python3
"""DIE-07B collection performance benchmark (controlled transports only).

No live DNS/RDAP/TLS/provider request is made, no credential is read, no AI
quota is consumed and no production database is touched. All primitives are
deterministic stand-ins with fixed latencies and frozen inputs. A disposable
PostgreSQL URL may be supplied explicitly to measure the durable reservation
path; otherwise an in-process, explicitly non-durable stand-in is used.

Run:
  PYTHONDONTWRITEBYTECODE=1 python scripts/bench/die07b_benchmark.py \
      --output docs/intelligence/benchmarks/artifacts/die07b_performance.json \
      [--database-url postgresql+psycopg://...]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.enrichment.models import (  # noqa: E402
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.enrichment.infrastructure import project_infrastructure  # noqa: E402
from core.models import DnsFacts  # noqa: E402
from core.intelligence.adapters import observations_from_enrichment  # noqa: E402
from core.intelligence.evidence import correlate  # noqa: E402
from core.progressive import (  # noqa: E402
    BudgetLedger,
    CollectionEligibility,
    CollectionLevel,
    ProgressiveConfig,
    ProgressivePolicy,
)
from core.providers import ipinfo as ipinfo_mod  # noqa: E402

OWNER = "owner-approved-controlled-die07b-benchmark"
NOW = "2026-11-29T00:00:00+00:00"
# Fixed simulated primitive latencies (seconds); no real waiting on a provider.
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


# --- frozen, deterministic inputs -------------------------------------------

def _frozen_scenarios() -> dict[str, dict[str, Any]]:
    return {
        "single_candidate": {"domains": DOMAIN_POOL[:1], "ips_per_domain": 1},
        "eight_candidates": {"domains": DOMAIN_POOL, "ips_per_domain": 1},
        "multiple_ips_per_candidate": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 3},
        "shared_ips_across_candidates": {"domains": DOMAIN_POOL, "ips_per_domain": 2, "shared": True},
        "concurrent_scans": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 2, "scans": 4},
        "rdap_failure": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 1, "rdap_failure": True},
        "dns_timeout": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 1, "dns_timeout": True},
        "provider_timeout": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 1, "provider_timeout": True},
        "quota_exhaustion": {"domains": DOMAIN_POOL, "ips_per_domain": 1, "quota_ceiling": 1},
        "cancellation_restart": {"domains": DOMAIN_POOL[:4], "ips_per_domain": 1, "cancel_after": 2},
    }


FROZEN = _frozen_scenarios()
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


@dataclass
class Counters:
    dns: int = 0
    rdap: int = 0
    tls: int = 0
    ptr: int = 0
    provider: int = 0
    cache_hits: int = 0
    deduped_addresses: int = 0
    partial_failures: int = 0
    reservations: int = 0
    finalized: int = 0

    def snapshot(self) -> dict[str, int]:
        return {key: int(getattr(self, key)) for key in (
            "dns", "rdap", "tls", "ptr", "provider", "cache_hits",
            "deduped_addresses", "partial_failures", "reservations", "finalized",
        )}


class ControlledCollector:
    """Thread-safe, deterministic primitive stand-in with call accounting."""

    def __init__(self, spec: dict[str, Any], counters: Counters | None = None) -> None:
        self.spec = spec
        self.counters = counters or Counters()
        self._seen: set[str] = set()
        self._lock = threading.Lock()
        self._address_cursor = 0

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
    def __init__(self, counters: Counters, *, fail: bool = False) -> None:
        self.counters = counters
        self.fail = fail
        self.calls = 0
        self._lock = threading.Lock()

    def request(self, request):
        with self._lock:
            self.calls += 1
            self.counters.provider += 1
        time.sleep(LATENCY["provider"])
        if self.fail:
            raise TimeoutError("controlled provider timeout")
        payload = dict(LITE)
        path = getattr(request, "path", "") or ""
        if "/lite/" in path:
            payload["ip"] = path.rsplit("/lite/", 1)[-1]
        return ipinfo_mod.TransportResponse(
            200, json.dumps(payload, sort_keys=True).encode("utf-8")
        )


class InProcessAccountant:
    """Non-durable, deterministic accounting stand-in."""

    def __init__(self, ceiling: int) -> None:
        self.ceiling = ceiling
        self.used = 0
        self.reservations: dict[str, dict[str, Any]] = {}
        self.statuses: dict[str, int] = {}
        self._lock = threading.Lock()

    def reserve(self, *, provider_id, capability, organization_id=None,
                investigation_id=None, request_key=None, now=None, **kwargs):
        with self._lock:
            key = request_key or f"{provider_id}|{capability}"
            previous = self.reservations.get(key)
            if previous is not None:
                return previous
            allowed = self.used < self.ceiling
            if allowed:
                self.used += 1
            record = SimpleNamespace(
                reservation_id=f"local-{len(self.reservations) + 1:06d}",
                provider_id=provider_id, capability=capability,
                organization_id=organization_id, investigation_id=investigation_id,
                status=ipinfo_mod.accounting_status("RESERVED" if allowed else "CANCELLED"),
                reserved_at=now, reason_code="RESERVED" if allowed else "QUOTA_EXHAUSTED",
                allowed=allowed,
            )
            self.reservations[key] = record
            return record

    def finalize(self, reservation_id, *, status, **kwargs):
        with self._lock:
            value = ipinfo_mod.status_value(status)
            self.statuses[value] = self.statuses.get(value, 0) + 1
            previous = self.reservations.get(str(reservation_id))
            return SimpleNamespace(**{**vars(previous), "status": status}) if previous else SimpleNamespace(status=status)

    def report(self, *, provider_id=None):
        return {
            "durable": False, "provider_id": provider_id or "ipinfo",
            "used": self.used, "ceiling": self.ceiling,
            "statuses": dict(sorted(self.statuses.items())),
            "reservations": len(self.reservations),
        }

    def close(self) -> None:
        return None


class DurableAccountant:
    """Real durable backend with the two disclosed harness shims."""

    def __init__(self, accountant: Any, namespace: str) -> None:
        self._accountant = accountant
        self._namespace = namespace

    def reserve(self, *, now=None, request_key=None, **kwargs):
        if isinstance(now, (int, float)):
            now = datetime.fromtimestamp(now, timezone.utc)
        if request_key is not None:
            request_key = f"{request_key}|{self._namespace}"
        return self._accountant.reserve(now=now, request_key=request_key, **kwargs)

    def finalize(self, reservation_id, *, status, **kwargs):
        return self._accountant.finalize(reservation_id, status=status, **kwargs)

    def report(self, *, provider_id=None):
        return self._accountant.report(provider_id=provider_id)

    def close(self) -> None:
        self._accountant.close()


def make_accountant(database_url: str | None, ceiling: int, namespace: str):
    if not database_url:
        backend = InProcessAccountant(ceiling)
        return backend, backend, False
    import core.provider_accounting as pa

    original_text = pa.text

    def text_shim(statement):
        return original_text(statement.replace(":limits::jsonb", "CAST(:limits AS jsonb)"))

    pa.text = text_shim
    real = pa.ProviderAccountant(
        database_url,
        config=pa.QuotaConfig(
            ipinfo_minute_limit=min(max(ceiling, 1), 60),
            ipinfo_per_scan_cap=min(max(ceiling, 1), 20),
        ),
    )
    return real, DurableAccountant(real, namespace), True


def _accounting_delta(before: dict[str, Any], after: dict[str, Any], durable: bool) -> dict[str, Any]:
    """Per-run accounting delta; the durable report itself is account-wide."""
    if durable and "providers" in after:
        prior = (before.get("providers") or {}).get("ipinfo") or {}
        current = (after.get("providers") or {}).get("ipinfo") or {}
        windows: dict[str, Any] = {}
        for window in ("minute", "day", "month"):
            left = prior.get(window) or {}
            right = current.get(window) or {}
            windows[window] = {
                key: int(right.get(key, 0)) - int(left.get(key, 0))
                for key in ("attempted", "charged", "succeeded", "failed",
                            "uncertain", "cancelled")
            }
        return {"backend": "durable", "windows": windows}
    used = int(after.get("used", 0)) - int(before.get("used", 0))
    return {
        "backend": "in_process_controlled_test_only",
        "durable": False,
        "attempted": used,
        "statuses": after.get("statuses", {}),
    }


def make_provider(backend: Any, counters: Counters, *, fail: bool = False):
    transport = ControlledTransport(counters, fail=fail)
    adapter = ipinfo_mod.IpinfoLiteAdapter(
        enabled=True, owner_authorization=OWNER, transport=transport,
        accountant=backend, account_request_ceiling=1000,
        environment="experimental",
    )
    return adapter, transport


def _facts_for(domain: str, dns: DnsEnrichment, rdap: LookupResult,
               addresses: tuple[str, ...], provider_labels: dict[str, dict]) -> Any:
    infrastructure = tuple(
        IpInfrastructure(
            address,
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="CTRL", handle="NET-CTRL", country_code="US"),
                source="RDAP:arin", checked_at=NOW,
            ),
            ptr=LookupResult(LookupStatus.FOUND, data=("controlled.example",), source="PTR", checked_at=NOW),
        )
        for address in addresses
    )
    projected = project_infrastructure(
        infrastructure, collected_at=NOW, provider_labels=provider_labels or None
    )
    return DnsFacts(
        a_records=addresses,
        created_days_ago=1,
        registrar=getattr(rdap.data, "registrar", None),
        asn=projected.asn, asn_org=projected.asn_org,
        country=projected.country_code, netblock=projected.netblock,
        rdns=projected.rdns, source="LIVE PUBLIC",
        dns_status="timeout" if dns.a.status is LookupStatus.LOOKUP_FAILED else "resolved",
        observed_at=NOW,
    )


def _enrichment_for(domain: str, dns: DnsEnrichment, rdap: LookupResult,
                    addresses: tuple[str, ...], provider_labels: dict[str, dict]) -> Any:
    return DomainEnrichment(
        domain, domain, rdap=rdap, dns=dns,
        certificates=LookupResult(LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW),
        infrastructure=tuple(
            IpInfrastructure(
                address,
                registration=(
                    LookupResult(LookupStatus.FOUND, data=NetworkRegistration(
                        name="CTRL", handle="NET-CTRL", country_code="US"),
                        source="RDAP:arin", checked_at=NOW)
                    if index == 0 else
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


def _payload_bytes(facts: DnsFacts, enrichment: Any, provider_labels: dict) -> tuple[int, int]:
    observations = observations_from_enrichment(
        enrichment.domain, enrichment=enrichment, facts=facts
    )
    evidence_json = json.dumps(
        [item.to_dict() for item in correlate(observations).observations],
        sort_keys=True, default=str,
    )
    persisted = asdict(facts)
    persisted["evidence_observations"] = [item.to_dict() for item in observations]
    persisted["provider_labels"] = provider_labels
    return len(evidence_json.encode()), len(json.dumps(persisted, sort_keys=True, default=str).encode())


@dataclass
class RunResult:
    profile: str
    scenario: str
    candidates: int
    counters: Counters
    wall_seconds: float
    cpu_seconds: float
    peak_bytes: int
    evidence_bytes: int
    persisted_bytes: int
    collection_levels: dict[str, int]
    provider_labels: int
    durable: bool
    accounting: dict[str, Any]
    partial_failures: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile, "scenario": self.scenario,
            "candidates": self.candidates, "calls": self.counters.snapshot(),
            "wall_seconds": round(self.wall_seconds, 6),
            "cpu_seconds": round(self.cpu_seconds, 6),
            "peak_memory_bytes": self.peak_bytes,
            "evidence_payload_bytes": self.evidence_bytes,
            "persisted_payload_bytes": self.persisted_bytes,
            "collection_levels": self.collection_levels,
            "provider_labels": self.provider_labels,
            "durable_accounting": self.durable,
            "accounting": self.accounting,
            "partial_failures": self.partial_failures,
        }


def _config_for(profile: str, spec: dict[str, Any], cancelled: Callable[[], bool]) -> ProgressiveConfig:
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


def run_one(profile: str, name: str, spec: dict[str, Any], database_url: str | None,
            *, cancel_after: int | None = None) -> RunResult:
    counters = Counters()
    collector = ControlledCollector(spec, counters)
    namespace = hashlib.sha256(f"{name}|{profile}|{os.getpid()}".encode()).hexdigest()[:16]
    ceiling = int(spec.get("quota_ceiling", 1000))
    real_accountant, backend, durable_backend = make_accountant(database_url, ceiling, namespace)
    accounting_before = backend.report(provider_id="ipinfo")
    adapter, transport = make_provider(backend, counters, fail=bool(spec.get("provider_timeout")))
    policy = ProgressivePolicy()
    ledger = BudgetLedger(
        max_dns_queries=24, max_rdap_requests=8, max_tls_connections=4,
        max_ptr_lookups=8, max_provider_requests=8,
    )
    domains = list(spec["domains"])
    cancelled_state = {"count": 0}

    def cancelled() -> bool:
        return cancel_after is not None and cancelled_state["count"] >= cancel_after

    config = _config_for(profile, spec, cancelled)
    eligibility = CollectionEligibility(
        candidate_eligible=True,
        permitted_collections=("native_tls", "ip_rdap_ptr"),
    )
    levels: dict[str, int] = {}
    evidence_bytes = persisted_bytes = 0
    provider_labels_total = 0
    failures: list[str] = []
    tracemalloc.start()
    wall_start = time.perf_counter()
    cpu_start = time.process_time()
    try:
        for index, domain in enumerate(domains):
            if cancel_after is not None and cancelled_state["count"] >= cancel_after:
                failures.append(f"CANCELLED_BEFORE_CANDIDATE_{index}")
                break
            cancelled_state["count"] += 1
            dns = collector.dns(domain)
            rdap = collector.rdap(domain)
            collector.tls(domain)  # bounded basic certificate observation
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
            if any(code.startswith("PROVIDER_") for code in executed) and ledger.record("provider_requests"):
                for address in addresses[:4]:
                    try:
                        result = adapter.fetch(
                            address,
                            relevant=True,
                            native_data_present=False,
                        )
                    except Exception as exc:  # contained by the collection seam
                        failures.append(f"PROVIDER_{type(exc).__name__}")
                        continue
                    if result.collected:
                        provider_labels[address] = result.as_dict()
                        if "reservation_id" in json.dumps(result.as_dict(), default=str):
                            counters.reservations += 1
                    else:
                        failures.append(f"PROVIDER_{result.error_kind or 'NO_EVIDENCE'}")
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
        durable = durable_backend and (counters.provider > 0 or counters.reservations > 0)
        try:
            accounting = _accounting_delta(accounting_before, backend.report(provider_id="ipinfo"), durable_backend)
        except Exception:
            accounting = {"backend": "unavailable", "durable": durable_backend}
    adapter.close()
    real_accountant.close()
    return RunResult(
        profile=profile, scenario=name, candidates=len(domains),
        counters=counters, wall_seconds=wall, cpu_seconds=cpu, peak_bytes=peak,
        evidence_bytes=evidence_bytes, persisted_bytes=persisted_bytes,
        collection_levels=levels, provider_labels=provider_labels_total,
        durable=durable, accounting=accounting, partial_failures=failures,
    )


def _git_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL
        ).decode().strip()
    except Exception:
        return "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(
        ROOT / "docs/intelligence/benchmarks/artifacts/die07b_performance.json"
    ))
    parser.add_argument("--database-url", default="")
    args = parser.parse_args()
    database_url = args.database_url.strip() or os.environ.get(
        "DIE07B_SYNC_DATABASE_URL", ""
    ).strip()
    if database_url:
        import core.provider_accounting as pa
        pa.validate_database_url(database_url)

    # Warm up module imports and lazy caches so the first measured scenario is
    # not charged with one-time interpreter work.
    run_one("progressive", "warmup", FROZEN["single_candidate"], database_url)

    results: dict[str, dict[str, Any]] = {}
    for name, spec in FROZEN.items():
        scenarios: dict[str, Any] = {}
        for profile in ("baseline", "progressive"):
            if name == "concurrent_scans":
                wall_start = time.perf_counter()
                with ThreadPoolExecutor(max_workers=int(spec.get("scans", 4))) as pool:
                    runs = list(pool.map(
                        lambda _: run_one(profile, name, spec, database_url),
                        range(int(spec.get("scans", 4))),
                    ))
                elapsed = time.perf_counter() - wall_start
                scenarios[profile] = {
                    "runs": [run.as_dict() for run in runs],
                    "candidates_total": sum(run.candidates for run in runs),
                    "wall_seconds": round(elapsed, 6),
                    "wall_seconds_sum_of_scans": round(sum(run.wall_seconds for run in runs), 6),
                    "cpu_seconds": round(sum(run.cpu_seconds for run in runs), 6),
                    "peak_memory_bytes": max(run.peak_bytes for run in runs),
                    "calls_total": {
                        key: sum(run.counters.snapshot()[key] for run in runs)
                        for key in runs[0].counters.snapshot()
                    },
                }
            else:
                cancel_after = spec.get("cancel_after") if name == "cancellation_restart" else None
                first = run_one(profile, name, spec, database_url, cancel_after=cancel_after)
                restart = run_one(profile, name, spec, database_url) if cancel_after else None
                scenarios[profile] = first.as_dict()
                if restart is not None:
                    scenarios[profile]["restart"] = restart.as_dict()
        results[name] = scenarios

    execution_bytes = Path(__file__).read_bytes()
    artifact = {
        "checkpoint": "DIE-07B",
        "artifact": "die07b_performance",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "implementation_sha": _git_sha(),
        "execution_sha256": hashlib.sha256(execution_bytes).hexdigest(),
        "config_hash": INPUT_SHA,
        "fixture_classification": "SYNTHETIC_CONTROLLED_FIXTURES",
        "database_identity_classification": (
            "DISPOSABLE_POSTGRESQL_VERIFIED_BY_CALLER" if database_url
            else "NO_DATABASE_IN_PROCESS_NON_DURABLE_ACCOUNTING"
        ),
        "network_policy": "no_live_provider_or_dns_requests; deterministic controlled transports",
        "simulated_latency_seconds": LATENCY,
        "frozen_input_sha256": INPUT_SHA,
        "profiles": {
            "baseline": CONFIG["baseline_profile"],
            "progressive": CONFIG["progressive_profile"],
        },
        "scenarios": results,
        "request_accounting": {
            "live_provider_requests": 0,
            "ai_quota_requests": 0,
            "credentials_read": 0,
            "provider_bodies_recorded": 0,
            "note": "provider responses are synthetic constants and are never persisted in artifacts",
        },
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {output} ({len(execution_bytes)} benchmark bytes, config {INPUT_SHA[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
