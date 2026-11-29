"""Offline fixtures and opt-in public domain enrichment."""
from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .enrichment.cache import EnrichmentCache
from .enrichment.certificates import lookup_certificates
from .enrichment.dns import lookup_dns
from .enrichment.infrastructure import lookup_ip, project_infrastructure
from .enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
)
from .enrichment.names import ascii_hostname
from .enrichment.rdap import lookup_rdap
from .enrichment.reputation import lookup_reputation
from .models import DnsFacts, Resolver
from .normalize import from_ascii, registrable_domain, to_ascii


# Whole-scan and per-domain live lookup budgets. Each lookup helper applies its
# own HTTP/socket timeout; these budgets ensure a stalled provider cannot hold
# an entire scan open indefinitely. The scan remains useful when a provider is
# slow: unfinished lookups are recorded as timed out and the scan continues with
# whatever evidence was collected.
LIVE_SCAN_BUDGET = 12.0
LIVE_DOMAIN_BUDGET = 3.0


def _timed_out_lookup(source: str) -> LookupResult:
    return LookupResult(
        LookupStatus.LOOKUP_FAILED,
        source=source,
        checked_at=datetime.now(timezone.utc).isoformat(),
        detail="Lookup timed out",
    )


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
            if self._provider_enricher is not None and addresses:
                try:
                    supplied = self._provider_enricher(tuple(dict.fromkeys(addresses)))
                    if isinstance(supplied, Mapping):
                        provider_labels = {
                            str(ip): dict(labels)
                            for ip, labels in supplied.items()
                            if isinstance(ip, str) and isinstance(labels, Mapping)
                        }
                except Exception:  # noqa: BLE001 - optional provider never kills a scan
                    provider_labels = {}

            return DomainEnrichment(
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
        finally:
            # Do not wait for a provider that ignored its own timeout. Hung
            # worker threads are left to finish, but they cannot block the scan.
            pool.shutdown(wait=False, cancel_futures=True)
            if ip_pool is not None:
                ip_pool.shutdown(wait=False, cancel_futures=True)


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
