"""Offline fixtures and opt-in public domain enrichment."""
from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .enrichment.cache import EnrichmentCache
try:
    from .enrichment.certificates import collect_live_certificate, lookup_certificates
except ImportError:  # integrated tree may expose CT lookups only
    from .enrichment.certificates import lookup_certificates

    collect_live_certificate = None
try:
    from .enrichment.dns import LIMITS, collect_native_dns, lookup_dns
except ImportError:  # integrated tree may expose only the bounded DNS lookup
    from .enrichment.dns import lookup_dns

    LIMITS = None
    collect_native_dns = None

_MAX_CNAME_CHAIN = 8 if LIMITS is None else LIMITS.max_cname_chain
from .enrichment.infrastructure import lookup_ip, project_infrastructure
from .enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    Registration,
)
from .enrichment.names import ascii_hostname
try:
    from .enrichment.rdap import collect_domain_evidence, lookup_rdap
except ImportError:  # integrated tree may expose only the bounded RDAP lookup
    from .enrichment.rdap import lookup_rdap

    collect_domain_evidence = None
from .enrichment.reputation import lookup_reputation
from .models import DnsFacts, Resolver
from .normalize import from_ascii, registrable_domain, to_ascii
from .progressive import (
    BudgetLedger,
    CollectionEligibility,
    ProgressiveConfig,
    ProgressiveEnrichment,
    ProgressivePolicy,
)


# Whole-scan and per-domain live lookup budgets. Each lookup helper applies its
# own HTTP/socket timeout; these budgets ensure a stalled provider cannot hold
# an entire scan open indefinitely. The scan remains useful when a provider is
# slow: unfinished lookups are recorded as timed out and the scan continues with
# whatever evidence was collected.
LIVE_SCAN_BUDGET = 40.0
LIVE_DOMAIN_BUDGET = 3.0


def _timed_out_lookup(source: str) -> LookupResult:
    return LookupResult(
        LookupStatus.LOOKUP_FAILED,
        source=source,
        checked_at=datetime.now(timezone.utc).isoformat(),
        detail="Lookup timed out",
    )


def _with_extra_reason(decision, code: str):
    """Record a contained failure without dropping any collected evidence."""
    return replace(
        decision,
        reason_codes=tuple(dict.fromkeys(decision.reason_codes + (code,))),
        unavailable=tuple(dict.fromkeys(decision.unavailable + (code,))),
    )


def _with_reason(decision, code: str):
    """Record an explainable non-failure reason (e.g. a preserved conflict)."""
    return replace(
        decision,
        reason_codes=tuple(dict.fromkeys(decision.reason_codes + (code,))),
    )


def _with_whoisjson_registration(rdap, evidence):
    """Attach admissible WHOIS provider fields without overwriting native RDAP.

    Only the adapter's already-validated, normalized evidence is used: native
    values win, provider-only values fill gaps, and conflicts are labelled
    rather than silently replacing a collected answer.
    """
    from .providers.whoisjson import merge_registration

    merged = merge_registration(rdap.data, evidence)
    registration = Registration(**{**merged.native, **merged.provider_only})
    checked_at = evidence.collection_time or rdap.checked_at
    if checked_at is None:
        checked_at = datetime.now(timezone.utc).isoformat()
    updated = LookupResult(
        LookupStatus.FOUND,
        data=registration,
        source=f"whoisjson:whois+{rdap.source or 'RDAP'}",
        checked_at=checked_at,
        detail="native RDAP incomplete; provider-only registration fields attached",
    )
    return updated, evidence.as_dict(), merged.as_dict(), merged.conflicts


def _merge_native_dns(basic: DnsEnrichment, native: DnsEnrichment) -> DnsEnrichment:
    """Fill only uncollected basic fields; never overwrite an existing answer."""
    merged: dict[str, LookupResult] = {}
    for name in ("a", "aaaa", "mx", "ns", "txt", "spf", "dmarc"):
        existing = getattr(basic, name)
        candidate = getattr(native, name, existing)
        merged[name] = (
            candidate
            if existing.status is LookupStatus.NOT_COLLECTED
            and getattr(candidate, "status", LookupStatus.NOT_COLLECTED)
            is not LookupStatus.NOT_COLLECTED
            else existing
        )
    # Preserve NativeDnsEnrichment's extra bounded fields (CNAME chain etc.),
    # re-applying the native collector's own hard chain/IP ceilings here so a
    # custom collector cannot widen the scan's fan-out.
    base = native if type(native) is not DnsEnrichment else basic
    if hasattr(base, "cname_chain"):
        merged["cname_chain"] = tuple(base.cname_chain)[: _MAX_CNAME_CHAIN]
    if hasattr(base, "answer_addresses"):
        merged["answer_addresses"] = tuple(base.answer_addresses)[: DynamicResolver.IP_CAP]
    return replace(base, **merged)


COUNTRY_INFO: dict[str, tuple[str, float, float]] = {
    "US": ("United States", 39.8, -98.6),
    "NL": ("Netherlands", 52.1, 5.3),
    "RO": ("Romania", 45.9, 24.97),
    "RU": ("Russia", 61.5, 105.3),
    "CN": ("China", 35.9, 104.2),
    "DE": ("Germany", 51.2, 10.4),
    "GB": ("United Kingdom", 55.4, -3.4),
    "FR": ("France", 46.2, 2.2),
    "SG": ("Singapore", 1.35, 103.8),
    "BR": ("Brazil", -14.2, -51.9),
    "IN": ("India", 20.6, 78.9),
    "TR": ("Turkey", 38.96, 35.24),
    "UA": ("Ukraine", 48.4, 31.2),
    "PA": ("Panama", 8.5, -80.8),
    "SC": ("Seychelles", -4.7, 55.5),
    "HK": ("Hong Kong", 22.3, 114.2),
    "BG": ("Bulgaria", 42.7, 25.5),
    "LT": ("Lithuania", 55.2, 23.9),
    "SE": ("Sweden", 60.1, 18.6),
}

_ORG_POOL: tuple[str, ...] = (
    "HostSlick B.V.", "M247 Europe SRL", "Cloudflare, Inc.", "DigitalOcean, LLC",
    "OVH SAS", "Hetzner Online GmbH", "Amazon.com, Inc.", "Namecheap, Inc.",
    "Contabo GmbH", "Frantech Solutions", "Stark Industries Networks",
)

_ROLE_POOL: tuple[str, ...] = (
    "Shared Hosting", "Bulletproof/High-Risk Hosting", "CDN",
    "VPS Provider", "Cloud Hosting", "Parked/Proxy",
)

_COUNTRY_CODES: tuple[str, ...] = tuple(COUNTRY_INFO.keys())

_ISSUERS: tuple[str, ...] = (
    "Let's Encrypt", "DigiCert", "Sectigo", "ZeroSSL", "Google Trust Services",
)


# DIE-03: explicit provenance for the values synthesized by ``_enrich``.
# These fields are deterministic fixture artifacts, never collected telemetry,
# and must never satisfy a live evidence or risk/confidence requirement.
FIXTURE_SOURCE = "OFFLINE FIXTURE"
LIVE_SOURCE = "LIVE PUBLIC"
FIXTURE_SYNTHETIC_FIELDS: tuple[str, ...] = (
    "asn", "asn_org", "country", "region", "netblock", "infra_role", "rdns",
    "abuse_contact", "past_ips", "created_days_ago", "tls_issuer",
    "tls_not_before", "tls_not_after", "tls_fingerprint", "tls_sans",
)
FIXTURE_FIELD_PROVENANCE: dict[str, object] = {
    "source": FIXTURE_SOURCE,
    "collection_status": "NOT COLLECTED",
    "eligible_for_evidence": False,
    "synthetic_fields": FIXTURE_SYNTHETIC_FIELDS,
}


def fixture_field_provenance(field: str) -> dict:
    """Return an explicit, non-evidence provenance label for a fixture field."""
    return {
        "field": field,
        "synthetic": field in FIXTURE_SYNTHETIC_FIELDS,
        "collection_status": "NOT COLLECTED",
        "eligible_for_evidence": False,
        "provenance": FIXTURE_SOURCE,
    }


def is_synthetic_facts(facts: DnsFacts | None) -> bool:
    """True when facts came from a fixture instead of a live collection."""
    return facts is not None and (facts.source != LIVE_SOURCE or facts.dns_status == "fixture")


def _h(value: str, mod: int) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest(), 16) % mod


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _netblock(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.0.0/16"
    return "N/A"


def _fingerprint(seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32].upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


class FixtureResolver:
    def __init__(self, fixture_path: str | Path):
        self.path = Path(fixture_path)
        self._data: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict) and isinstance(raw.get("domains"), dict):
            raw = raw["domains"]
        self._data = {k.lower(): v for k, v in raw.items()}

    @staticmethod
    def _keys(registrable: str) -> list[str]:
        keys = [registrable.lower()]
        try:
            a = to_ascii(registrable).lower()
            if a not in keys:
                keys.append(a)
        except Exception:
            pass
        try:
            d = from_ascii(registrable).lower()
            if d not in keys:
                keys.append(d)
        except Exception:
            pass
        return keys

    def lookup(self, registrable: str) -> DnsFacts | None:
        for key in self._keys(registrable):
            if key in self._data:
                return _enrich(key, self._data[key])
        return None


class DynamicResolver:
    """Resolve a scan's selected candidates through public data sources."""

    LIVE_CAP = 8
    IP_CAP = 4

    def __init__(
        self,
        fixture_path: str | Path,
        online: bool = False,
        *,
        cache: EnrichmentCache | None = None,
        provider_enricher: Callable[[tuple[str, ...]], Mapping[str, Mapping[str, Any]]] | None = None,
        progressive_policy: ProgressivePolicy | None = None,
        progressive_config: ProgressiveConfig | None = None,
        budget_ledger: BudgetLedger | None = None,
        eligibility: CollectionEligibility | Mapping[str, Any] | None = None,
        native_dns_collector: Callable[..., Any] | None = None,
        native_rdap_collector: Callable[..., Any] | None = None,
        ip_collector: Callable[..., Any] | None = None,
        tls_collector: Callable[..., Any] | None = None,
        whoisjson_fallback: Callable[..., Any] | None = None,
    ):
        self.online = bool(online)
        self._fixture = None if self.online else FixtureResolver(fixture_path)
        self._cache = cache if cache is not None else EnrichmentCache()
        # DIE-07A: optional, policy-gated provider hook. None by default: no
        # external provider is activated by constructing a resolver, and a
        # configured credential alone never enables collection.
        self._provider_enricher = provider_enricher
        self._live_attempts = 0
        self._live_deadline: float | None = None
        # DIE-07B: progressive collection is opt-in and additive. With no
        # policy the resolver keeps its exact previous (bounded basic) path.
        self._progressive_policy = progressive_policy
        self._progressive_config = progressive_config or ProgressiveConfig()
        self._budget_ledger = budget_ledger or BudgetLedger()
        self._eligibility = eligibility or CollectionEligibility()
        self._native_dns_collector = native_dns_collector or collect_native_dns
        self._native_rdap_collector = native_rdap_collector or collect_domain_evidence
        self._ip_collector = ip_collector or lookup_ip
        self._tls_collector = tls_collector or collect_live_certificate
        # DIE-07C: optional, default-off WHOIS registration fallback. The
        # callable is the policy/quota-gated service seam supplied by the app;
        # the resolver never constructs a provider or reads a credential.
        self._whoisjson_fallback = whoisjson_fallback
        # Scan-scoped IP provider label reuse: prevents identical IPs shared
        # across candidates in one scan from burning duplicate provider budget
        # and starving later-enriched (higher-ranked) findings of labels.
        self._provider_label_cache: dict[str, dict[str, Any]] = {}

    def lookup(self, registrable: str) -> DnsFacts | None:
        facts, _ = self.resolve(registrable, registrable)
        return facts

    def resolve(self, domain: str, registrable: str) -> tuple[DnsFacts | None, DomainEnrichment]:
        enrichment = self.lookup_enrichment(domain, registrable)
        if self._fixture is not None:
            return self._fixture.lookup(registrable), enrichment
        facts = _live_facts(enrichment)
        # DIE-03 containment: a synthetic/fixture fallback can never be
        # returned by a live resolver. Missing live data stays missing.
        if is_synthetic_facts(facts):
            return None, enrichment
        return facts, enrichment

    def lookup_enrichment(self, domain: str, registrable: str | None = None) -> DomainEnrichment:
        registrable = registrable or registrable_domain(domain)
        if not self.online:
            return DomainEnrichment(
                to_ascii(domain), to_ascii(registrable), collection_note="Live enrichment disabled"
            )
        try:
            hostname = ascii_hostname(domain)
            base = ascii_hostname(registrable)
        except ValueError:
            return DomainEnrichment(
                to_ascii(domain), to_ascii(registrable), collection_note="Invalid hostname"
            )
        if self._live_deadline is None:
            self._live_deadline = time.monotonic() + LIVE_SCAN_BUDGET
        remaining = self._live_deadline - time.monotonic()
        if remaining <= 0 or self._live_attempts >= self.LIVE_CAP:
            return DomainEnrichment(hostname, base, collection_note="Scan lookup budget reached")

        self._live_attempts += 1
        budget = max(0.1, min(LIVE_DOMAIN_BUDGET, remaining))
        deadline = time.monotonic() + budget
        pool = ThreadPoolExecutor(max_workers=4)
        ip_pool = None
        try:
            futures = {
                "dns": pool.submit(lookup_dns, hostname, timeout=2, cache=self._cache),
                "rdap": pool.submit(lookup_rdap, base, cache=self._cache),
                "reputation": pool.submit(lookup_reputation, hostname, cache=self._cache),
                "certificates": pool.submit(lookup_certificates, hostname, cache=self._cache),
            }
            done, pending = wait(futures.values(), timeout=budget)
            for future in pending:
                future.cancel()

            def settled(name: str, source: str, fallback):
                future = futures[name]
                if future not in done:
                    return fallback
                try:
                    return future.result()
                except Exception as exc:  # noqa: BLE001 - one provider must not kill a scan
                    return LookupResult(
                        LookupStatus.LOOKUP_FAILED,
                        source=source,
                        checked_at=datetime.now(timezone.utc).isoformat(),
                        detail=type(exc).__name__,
                    )

            def settled_dns() -> DnsEnrichment:
                future = futures["dns"]
                if future not in done:
                    return DnsEnrichment(a=_timed_out_lookup("System DNS"))
                try:
                    return future.result()
                except Exception as exc:  # noqa: BLE001 - keep the scan alive
                    return DnsEnrichment(
                        a=LookupResult(
                            status=LookupStatus.LOOKUP_FAILED,
                            source="System DNS",
                            checked_at=datetime.now(timezone.utc).isoformat(),
                            detail=type(exc).__name__,
                        )
                    )

            dns = settled_dns()
            addresses = list(
                dict.fromkeys((*(dns.a.data or ()), *(dns.aaaa.data or ())))
            )
            skipped = LookupResult(
                LookupStatus.NOT_COLLECTED, detail="IP lookup budget reached"
            )
            infrastructure: list[IpInfrastructure] = []
            if addresses:
                ip_budget = deadline - time.monotonic()
                if ip_budget > 0:
                    ip_pool = ThreadPoolExecutor(
                        max_workers=min(self.IP_CAP, len(addresses))
                    )
                    ip_futures = {
                        ip: ip_pool.submit(
                            lookup_ip, ip, timeout=2, cache=self._cache
                        )
                        for ip in addresses[: self.IP_CAP]
                    }
                    ip_done, ip_pending = wait(
                        ip_futures.values(), timeout=ip_budget
                    )
                    for future in ip_pending:
                        future.cancel()
                    for ip in addresses:
                        future = ip_futures.get(ip)
                        if future is not None and future in ip_done:
                            try:
                                infrastructure.append(future.result())
                                continue
                            except Exception as exc:  # noqa: BLE001 - keep the scan alive
                                failed = LookupResult(
                                    status=LookupStatus.LOOKUP_FAILED,
                                    source="IP infrastructure",
                                    checked_at=datetime.now(timezone.utc).isoformat(),
                                    detail=type(exc).__name__,
                                )
                                infrastructure.append(
                                    IpInfrastructure(
                                        ip,
                                        registration=failed,
                                        ptr=failed,
                                    )
                                )
                                continue

                        if future is not None and not future.cancelled():
                            timed_out = _timed_out_lookup("IP infrastructure")
                            infrastructure.append(
                                IpInfrastructure(
                                    ip,
                                    registration=timed_out,
                                    ptr=timed_out,
                                )
                            )
                        else:
                            infrastructure.append(
                                IpInfrastructure(
                                    ip,
                                    registration=skipped,
                                    ptr=skipped,
                                )
                            )

                else:
                    infrastructure = [
                        IpInfrastructure(ip, registration=skipped, ptr=skipped)
                        for ip in addresses
                    ]

            # DIE-07A: provider enrichment is an injected, default-off seam.
            # The enricher is responsible for its own policy, quota and cache
            # decisions; a provider failure must never fail the scan or create
            # a synthetic fallback.
            provider_labels: dict[str, dict[str, Any]] = {}
            # DIE-07B: when progressive policy is active, provider enrichment is
            # decided by that policy (flags + owner authorization + quota) and
            # performed below. Without policy, keep the DIE-07A seam unchanged.
            if (
                self._provider_enricher is not None
                and addresses
                and self._progressive_policy is None
            ):
                provider_labels = self._provider_labels(addresses)

            basic = DomainEnrichment(
                hostname,
                base,
                rdap=settled("rdap", "RDAP", _timed_out_lookup("RDAP")),
                dns=dns,
                reputation=settled(
                    "reputation", "Reputation", _timed_out_lookup("Reputation")
                ),
                certificates=settled(
                    "certificates",
                    "Certificates",
                    _timed_out_lookup("Certificates"),
                ),
                infrastructure=tuple(infrastructure),
                provider_labels=provider_labels,
            )
            if self._progressive_policy is None:
                return basic
            return self._apply_progressive(
                basic, hostname, base, tuple(dict.fromkeys(addresses))
            )
        finally:
            # Do not wait for a provider that ignored its own timeout. Hung
            # worker threads are left to finish, but they cannot block the scan.
            pool.shutdown(wait=False, cancel_futures=True)
            if ip_pool is not None:
                ip_pool.shutdown(wait=False, cancel_futures=True)

    def _provider_labels(
        self, addresses: tuple[str, ...]
    ) -> dict[str, dict[str, Any]]:
        """Contained provider call; failure yields no labels and no fallback."""
        if self._provider_enricher is None or not addresses:
            return {}
        try:
            supplied = self._provider_enricher(addresses)
        except Exception:  # noqa: BLE001 - optional provider never kills a scan
            return {}
        if not isinstance(supplied, Mapping):
            return {}
        return {
            str(ip): dict(labels)
            for ip, labels in supplied.items()
            if isinstance(ip, str) and isinstance(labels, Mapping)
        }

    def _apply_progressive(
        self,
        basic: DomainEnrichment,
        hostname: str,
        base: str,
        addresses: tuple[str, ...],
    ) -> ProgressiveEnrichment:
        """Escalate a basic result through the policy-selected levels.

        Every step is contained: a failure, denial or exhausted budget leaves
        previously collected evidence intact and records an explicit reason.
        Nothing here creates verification candidates or synthetic facts.
        """
        ledger = self._budget_ledger
        config = self._progressive_config
        policy = self._progressive_policy
        basic_facts = _live_facts(basic)
        decision = policy.select(
            facts=basic_facts,
            enrichment=basic,
            eligibility=self._eligibility,
            config=config,
            budgets=ledger,
        )
        executed = set(decision.executed)
        tls_outcome: str | None = None
        rdap_outcome: str | None = None
        dns = basic.dns
        rdap = basic.rdap
        certificates = basic.certificates
        infrastructure = list(basic.infrastructure)
        provider_labels = dict(basic.provider_labels or {})

        if "EXTENDED_DNS" in executed and ledger.record("dns_queries"):
            if self._native_dns_collector is None:
                decision = _with_extra_reason(decision, "EXTENDED_DNS_UNAVAILABLE")
            else:
                try:
                    native = self._native_dns_collector(
                        hostname, timeout=2, cache=self._cache
                    )
                    dns = _merge_native_dns(dns, native)
                    # Account for the collector's real bounded query count, not just
                    # the one reservation made above; a custom collector cannot
                    # exceed the ledger's ceiling.
                    actual = getattr(native, "queries_used", 0)
                    extra = max(0, int(actual) - 1)
                    room = ledger.limit("dns_queries") - ledger.used("dns_queries")
                    if extra and room > 0:
                        ledger.record("dns_queries", min(extra, room))
                except Exception:  # noqa: BLE001 - contained collector failure
                    decision = _with_extra_reason(decision, "EXTENDED_DNS_FAILED")

        if "IMPROVED_RDAP" in executed and ledger.record("rdap_requests"):
            if self._native_rdap_collector is None:
                decision = _with_extra_reason(decision, "IMPROVED_RDAP_UNAVAILABLE")
            else:
                try:
                    attempt = self._native_rdap_collector(base, timeout=2)
                    improved = attempt.as_lookup_result()
                    if improved.data is not None or rdap.status != LookupStatus.FOUND:
                        rdap = improved
                    rdap_outcome = getattr(attempt, "outcome", None)
                    rdap_outcome = getattr(rdap_outcome, "value", rdap_outcome)
                except Exception:  # noqa: BLE001 - contained collector failure
                    decision = _with_extra_reason(decision, "IMPROVED_RDAP_FAILED")

        if "IP_RDAP_PTR" in executed and addresses:
            # Improve infrastructure rows the bounded basic pass could not
            # collect (e.g. address outside its budget), never add new rows:
            # the IP cap stays 4 and duplicate addresses are never expanded.
            by_address = {item.address: index for index, item in enumerate(infrastructure)}
            for address in addresses[: DynamicResolver.IP_CAP]:
                if config.cancelled():
                    decision = _with_extra_reason(decision, "COLLECTION_CANCELLED")
                    break
                index = by_address.get(address)
                if index is None:
                    continue
                existing = infrastructure[index]
                if (
                    existing.registration.status is not LookupStatus.NOT_COLLECTED
                    and existing.ptr.status is not LookupStatus.NOT_COLLECTED
                ):
                    continue
                if not ledger.can("ptr_lookups") or not ledger.can("rdap_requests"):
                    decision = _with_extra_reason(decision, "IP_BUDGET_REACHED")
                    break
                ledger.record("ptr_lookups")
                ledger.record("rdap_requests")
                try:
                    item = self._ip_collector(address, timeout=2, cache=self._cache)
                    infrastructure[index] = item
                except Exception:  # noqa: BLE001 - contained collector failure
                    decision = _with_extra_reason(decision, "IP_RDAP_PTR_FAILED")

        if "NATIVE_TLS" in executed and ledger.record("tls_connections"):
            if self._tls_collector is None:
                decision = _with_extra_reason(decision, "NATIVE_TLS_UNAVAILABLE")
            elif config.cancelled():
                decision = _with_extra_reason(decision, "COLLECTION_CANCELLED")
            else:
                try:
                    attempt = self._tls_collector(
                        hostname, timeout=2, server_hostname=hostname,
                        allow_private_target=False,
                    )
                    result = attempt.as_lookup_result()
                    tls_outcome = getattr(attempt.status, "value", str(attempt.status))
                    # Only real certificate data is promoted; a failed/blocked
                    # handshake stays a failed lookup, never a benign verdict.
                    if result.data is not None:
                        certificates = LookupResult(
                            result.status,
                            data=(result.data,),
                            source=result.source,
                            checked_at=result.checked_at,
                            detail=result.detail,
                        )
                except Exception:  # noqa: BLE001 - contained collector failure
                    decision = _with_extra_reason(decision, "NATIVE_TLS_FAILED")

        provider_codes = {code for code in executed if code.startswith("PROVIDER_")}
        whoisjson_evidence: Mapping[str, Any] | None = None
        whoisjson_merge: Mapping[str, Any] | None = None
        if provider_codes:
            if config.cancelled():
                decision = _with_extra_reason(decision, "COLLECTION_CANCELLED")
            else:
                # IP-scoped providers keep the existing bounded label path,
                # reusing labels already collected for the same IP in this scan
                # so shared infrastructure never exhausts provider_requests on
                # duplicate IPs and starves later candidates.
                ip_provider_codes = provider_codes - {"PROVIDER_WHOISJSON_WHOIS"}
                if ip_provider_codes:
                    target_addresses = addresses[: DynamicResolver.IP_CAP]
                    for ip in target_addresses:
                        cached_label = self._provider_label_cache.get(ip)
                        if cached_label is not None:
                            provider_labels[ip] = dict(cached_label)
                    uncached = tuple(
                        ip for ip in target_addresses if ip not in self._provider_label_cache
                    )
                    if uncached and ledger.record("provider_requests"):
                        fetched = self._provider_labels(uncached)
                        for ip, label in fetched.items():
                            self._provider_label_cache[ip] = dict(label)
                            provider_labels[ip] = dict(label)
                    if not provider_labels:
                        decision = _with_extra_reason(decision, "PROVIDER_NO_EVIDENCE")
                # Registration fallback is scoped to the registrable domain and
                # is only invoked after the policy/quota/budget gates above.
                if "PROVIDER_WHOISJSON_WHOIS" in provider_codes and ledger.record(
                    "provider_requests"
                ):
                    if self._whoisjson_fallback is None:
                        decision = _with_extra_reason(
                            decision, "WHOISJSON_FALLBACK_UNAVAILABLE"
                        )
                    else:
                        try:
                            collect = getattr(
                                self._whoisjson_fallback,
                                "registration_fallback",
                                None,
                            )
                            evidence = (
                                collect(base, rdap_result=rdap)
                                if callable(collect)
                                else self._whoisjson_fallback(base, rdap_result=rdap)
                            )
                        except Exception:  # noqa: BLE001 - contained provider failure
                            decision = _with_extra_reason(
                                decision, "WHOISJSON_FALLBACK_FAILED"
                            )
                        else:
                            outcome = getattr(
                                getattr(evidence, "collection_outcome", None),
                                "value",
                                getattr(evidence, "collection_outcome", None),
                            )
                            if (
                                evidence is not None
                                and getattr(evidence, "is_admissible", False)
                                and outcome == "success"
                            ):
                                (
                                    rdap, whoisjson_evidence, whoisjson_merge, conflicts
                                ) = _with_whoisjson_registration(rdap, evidence)
                                for conflict in conflicts:
                                    decision = _with_reason(
                                        decision,
                                        f"WHOISJSON_CONFLICT_{conflict.field.upper()}",
                                    )
                            else:
                                decision = _with_extra_reason(
                                    decision,
                                    f"WHOISJSON_FALLBACK_{str(outcome).upper()}",
                                )

        return ProgressiveEnrichment.from_enrichment(
            basic,
            decision=decision,
            budgets=ledger.snapshot(),
            dns=dns,
            rdap=rdap,
            certificates=certificates,
            infrastructure=tuple(infrastructure),
            provider_labels=provider_labels,
            native_tls_outcome=tls_outcome,
            native_rdap_outcome=rdap_outcome,
            whoisjson_evidence=whoisjson_evidence,
            whoisjson_registration_merge=whoisjson_merge,
        )


class NoopResolver:
    def lookup(self, registrable: str) -> DnsFacts | None:
        return None


def _dns_status(dns: DnsEnrichment) -> tuple[str, str | None]:
    """Classify the DNS collection outcome without collapsing failures into NXDOMAIN."""
    lookups = (dns.a, dns.aaaa, dns.mx, dns.ns, dns.spf, dns.dmarc)
    if any(result.status == LookupStatus.FOUND and result.data for result in lookups):
        observed = next((r.checked_at for r in lookups if r.checked_at), None)
        return "resolved", observed

    primary = dns.a
    observed = primary.checked_at or next(
        (r.checked_at for r in lookups if r.checked_at), None
    )
    detail = (primary.detail or "").lower()
    if primary.status == LookupStatus.NO_RECORDS:
        return ("nxdomain" if "nxdomain" in detail else "nodata"), observed
    if primary.status == LookupStatus.LOOKUP_FAILED:
        if "timeout" in detail or "timed out" in detail:
            return "timeout", observed

        for marker in ("servfail", "refused"):
            if marker in detail:
                return marker, observed
        return "lookup_failed", observed
    if primary.status == LookupStatus.SOURCE_UNAVAILABLE:
        return "source_unavailable", observed
    if primary.status == LookupStatus.NOT_COLLECTED:
        return "not_collected", observed
    return "unknown", observed


def _live_facts(enrichment: DomainEnrichment) -> DnsFacts | None:
    dns = enrichment.dns
    registration = enrichment.rdap.data
    age = None
    if registration and registration.registration_date:
        try:
            registered = datetime.fromisoformat(registration.registration_date.replace("Z", "+00:00"))
            if registered.tzinfo is not None:
                age = (_now() - registered).days
                if age < 0:
                    age = None
        except ValueError:
            pass
    # A null MX is a published DNS answer indicating that the host accepts no mail.
    mx = tuple(record for record in (dns.mx.data or ()) if record.split() != ["0", "."])
    dns_status, observed_at = _dns_status(dns)
    certificates = enrichment.certificates
    tls_observed_at = (
        certificates.checked_at
        if certificates.status == LookupStatus.FOUND and certificates.data
        else None
    )
    # Certificate validity dates are metadata. The collection time is the
    # provider's checked_at; not_before is never used as an observation time.
    tls_issuer = tls_not_before = tls_not_after = None
    tls_sans: tuple[str, ...] = ()
    if certificates.status == LookupStatus.FOUND and certificates.data:
        newest = max(
            certificates.data,
            key=lambda c: (c.not_before or "", c.logged_at or ""),
        )
        tls_issuer = newest.issuer
        tls_not_before = newest.not_before
        tls_not_after = newest.not_after
        tls_sans = newest.names
    # CT observations stay CT observations. not_before/not_after are certificate
    # validity metadata, never a collection time, and no TLS fingerprint is
    # available from a CT log.
    infrastructure = project_infrastructure(
        enrichment.infrastructure,
        collected_at=_now().isoformat(),
        provider_labels=enrichment.provider_labels or None,
    )
    facts = DnsFacts(
        a_records=dns.a.data or (),
        aaaa_records=dns.aaaa.data or (),
        mx_records=mx,
        ns_records=dns.ns.data or (),
        spf=next(iter(dns.spf.data or ()), None),
        dmarc=next(iter(dns.dmarc.data or ()), None),
        created_days_ago=age,
        registrar=registration.registrar if registration else None,
        # Collected-only infrastructure promotion. Unsupported fields (ASN,
        # hosting role, abuse contact, history, TLS fingerprint) stay unset.
        asn=infrastructure.asn,
        asn_org=infrastructure.asn_org,
        country=infrastructure.country_code,
        netblock=infrastructure.netblock,
        rdns=infrastructure.rdns,
        tls_issuer=tls_issuer,
        tls_sans=tls_sans,
        tls_not_before=tls_not_before,
        tls_not_after=tls_not_after,
        source="LIVE PUBLIC",
        dns_status=dns_status,
        observed_at=observed_at,
        tls_observed_at=tls_observed_at,
        provider_labels=dict(enrichment.provider_labels or {}),
    )
    if (
        dns_status in ("not_collected", "unknown")
        and enrichment.rdap.status == LookupStatus.NOT_COLLECTED
        and not (registration or facts.is_live or facts.ns_records or facts.spf or facts.dmarc)
    ):
        return None
    return facts


def _enrich(registrable: str, data: dict) -> DnsFacts:
    """Build OFFLINE FIXTURE facts only.

    Every field not present in the fixture file is synthesized from a hash
    (ASN/org/country/rDNS/TLS/past_ips included). FIXTURE_FIELD_PROVENANCE
    labels them as not collected; they are never live evidence.
    """
    now = _now()
    seed = registrable.lower()
    h = _h(seed, 1_000_003)

    a_records = list(data.get("a_records") or [])
    aaaa_records = list(data.get("aaaa_records") or [])
    mx_records = list(data.get("mx_records") or [])
    ns_records = list(data.get("ns_records") or [])

    ip = a_records[0] if a_records else None
    if ip is None and (mx_records or aaaa_records):
        ip = f"185.{h % 250}.{(h // 250) % 250}.{(h // 62_500) % 250}"
        a_records = [ip]

    created = data.get("created_days_ago")
    if created is None and (ip or mx_records):
        created = 30 + (h % 900)

    asn = data.get("asn") or f"AS{1000 + (h % 39000)}"
    org = data.get("asn_org") or _ORG_POOL[h % len(_ORG_POOL)]
    country = data.get("country")
    if country not in COUNTRY_INFO:
        country = _COUNTRY_CODES[h % len(_COUNTRY_CODES)]
    role = data.get("infra_role") or _ROLE_POOL[h % len(_ROLE_POOL)]
    rdns = data.get("rdns")
    if not rdns and ip:
        slug = "".join(ch for ch in org.lower() if ch.isalnum())[:14]
        rdns = f"host-{h % 9999}.{slug}.net"
    abuse = data.get("abuse_contact")
    if not abuse:
        slug = "".join(ch for ch in org.lower() if ch.isalnum())[:14]
        abuse = f"abuse@{slug}.example"

    not_before = None
    not_after = None
    cert_age_days = None
    if ip or mx_records:
        age = min(created or 90, 90)
        nb = now - timedelta(days=age)
        na = nb + timedelta(days=90)
        not_before = nb.isoformat()
        not_after = na.isoformat()
        cert_age_days = age

    past_ips: list[tuple[str, str]] = list(data.get("past_ips") or [])
    if not past_ips and created and h % 3 == 0:
        for i in range(1 + (h % 2)):
            old_ip = f"45.{h % 200}.{(h // 3 + i) % 250}.{(h // 7 + i) % 250}"
            seen = (now - timedelta(days=(created * (i + 1)) // 4)).isoformat()
            past_ips.append((old_ip, seen))

    return DnsFacts(
        a_records=tuple(a_records),
        aaaa_records=tuple(aaaa_records),
        mx_records=tuple(mx_records),
        ns_records=tuple(ns_records),
        spf=data.get("spf"),
        dmarc=data.get("dmarc"),
        created_days_ago=created,
        registrar=data.get("registrar") or "N/A",
        asn=asn,
        asn_org=org,
        country=country,
        region=data.get("region") or country,
        netblock=data.get("netblock") or (_netblock(ip) if ip else "N/A"),
        infra_role=role,
        rdns=rdns or "N/A",
        abuse_contact=abuse,
        past_ips=tuple(past_ips),
        tls_issuer=data.get("tls_issuer") or _ISSUERS[h % len(_ISSUERS)],
        tls_subject=data.get("tls_subject") or registrable,
        tls_sans=tuple(data.get("tls_sans") or (registrable, f"www.{registrable}")),
        tls_not_before=not_before or "N/A",
        tls_not_after=not_after or "N/A",
        tls_fingerprint=data.get("tls_fingerprint") or _fingerprint(seed),
        source="OFFLINE FIXTURE",
        dns_status="fixture",
        observed_at=None,
    )


def assert_offline_safe(resolver: Resolver) -> None:
    if isinstance(resolver, (FixtureResolver, NoopResolver)):
        return
    if isinstance(resolver, DynamicResolver) and not resolver.online:
        return
    raise RuntimeError(
        f"Resolver {type(resolver).__name__} is not offline-safe. "
        "Live resolvers must be explicitly opted in and locally cached."
    )
