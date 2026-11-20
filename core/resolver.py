"""Offline fixture resolver with deterministic enrichment and a guarded,
opt-in, capped, read-only live DNS hook (short timeout + automatic fallback)."""
from __future__ import annotations

import hashlib
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import DnsFacts, Resolver
from .normalize import from_ascii, to_ascii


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
    """Fixture-first resolver. Optionally refreshes A records for a small,
    capped number of known domains via read-only DNS with a short timeout.
    All live attempts degrade silently to the offline fixture."""

    LIVE_CAP = 8
    LIVE_TIMEOUT = 1.4

    def __init__(self, fixture_path: str | Path, online: bool = False):
        self.online = bool(online)
        self._fixture = FixtureResolver(fixture_path)
        self._live_attempts = 0

    def lookup(self, registrable: str) -> DnsFacts | None:
        facts = self._fixture.lookup(registrable)
        if facts is None:
            return None
        if self.online and self._live_attempts < self.LIVE_CAP:
            self._live_attempts += 1
            live_ips = self._live_a(registrable)
            if live_ips:
                facts = _replace(facts, a_records=tuple(live_ips), source="LIVE PUBLIC")
        return facts

    def _live_a(self, registrable: str) -> list[str] | None:
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(
                    socket.getaddrinfo, registrable, None, socket.AF_INET
                )
                infos = future.result(timeout=self.LIVE_TIMEOUT)
            ips = sorted({info[4][0] for info in infos})
            return ips or None
        except Exception:
            return None


class NoopResolver:
    def lookup(self, registrable: str) -> DnsFacts | None:
        return None


def _replace(facts: DnsFacts, **updates) -> DnsFacts:
    data = {f: getattr(facts, f) for f in facts.__dataclass_fields__}
    data.update(updates)
    return DnsFacts(**data)


def _enrich(registrable: str, data: dict) -> DnsFacts:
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
    )


def assert_offline_safe(resolver: Resolver) -> None:
    if isinstance(resolver, (FixtureResolver, DynamicResolver, NoopResolver)):
        return
    raise RuntimeError(
        f"Resolver {type(resolver).__name__} is not offline-safe. "
        "Live resolvers must be explicitly opted in and locally cached."
    )