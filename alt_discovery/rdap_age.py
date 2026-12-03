"""Optional RDAP registration-age enrichment.

Certificate age and domain registration age are deliberately separate. This
module resolves an authoritative RDAP base through IANA's bootstrap and reads the
``registration`` event. Missing/unsupported RDAP leaves the state UNKNOWN; it is
never treated as evidence that a domain is unregistered.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from core.normalize import registrable_domain, to_ascii

from .http import fetch
from .models import age_days, utc_now

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_HOST = "data.iana.org"


@dataclass(frozen=True)
class RdapRegistration:
    domain: str
    registered: bool | None
    registration_date: str | None
    age_days: int | None
    registrar: str | None
    source: str
    error: str | None = None

    def as_dict(self) -> dict:
        return {
            "domain": self.domain,
            "registered": self.registered,
            "registration_date": self.registration_date,
            "age_days": self.age_days,
            "registrar": self.registrar,
            "source": self.source,
            "error": self.error,
        }


def _valid_base(base: str) -> str | None:
    parts = urlsplit(base)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        return None
    if parts.port not in (None, 443):
        return None
    host = parts.hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    return base.rstrip("/")


def _rdap_base(bootstrap: dict, tld: str) -> str | None:
    services = bootstrap.get("services")
    if not isinstance(services, list):
        return None
    for service in services:
        if not isinstance(service, list) or len(service) != 2:
            continue
        names, bases = service
        if not isinstance(names, list) or not isinstance(bases, list):
            continue
        if tld not in [str(name).lower().lstrip(".") for name in names]:
            continue
        for base in bases:
            if isinstance(base, str) and _valid_base(base):
                return _valid_base(base)
    return None


def _registrar(payload: dict) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict) or "registrar" not in entity.get("roles", []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for field in vcard[1]:
                if isinstance(field, list) and len(field) >= 4 and field[0] == "fn" and isinstance(field[3], str):
                    return field[3][:160]
        if isinstance(entity.get("handle"), str):
            return entity["handle"][:160]
    return None


def _registration_date(payload: dict) -> str | None:
    events = payload.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").lower()
        date = event.get("eventDate")
        if action == "registration" and isinstance(date, str):
            return date
    return None


class RegistrationResolver:
    """Cached IANA-bootstrap RDAP lookup; bounded and best-effort."""

    def __init__(self, *, timeout: float = 8.0, now: str | None = None) -> None:
        self.timeout = timeout
        self.now = now or utc_now()
        self._bootstrap: dict | None = None
        self._cache: dict[str, RdapRegistration] = {}

    def _load_bootstrap(self) -> dict | None:
        if self._bootstrap is not None:
            return self._bootstrap
        try:
            response = fetch(
                BOOTSTRAP_URL,
                allowed_hosts=(BOOTSTRAP_HOST,),
                timeout=self.timeout,
                max_bytes=2_000_000,
                retries=1,
            )
        except Exception:
            return None
        if response.status != 200:
            return None
        try:
            import json

            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeError, ValueError):
            return None
        if isinstance(payload, dict):
            self._bootstrap = payload
            return payload
        return None

    def lookup(self, domain: str) -> RdapRegistration:
        ascii_domain = to_ascii(domain).lower()
        reg = registrable_domain(ascii_domain)
        if reg in self._cache:
            return self._cache[reg]
        result = self._lookup_uncached(reg)
        self._cache[reg] = result
        return result

    def _lookup_uncached(self, reg: str) -> RdapRegistration:
        unknown = RdapRegistration(
            domain=reg, registered=None, registration_date=None, age_days=None,
            registrar=None, source="AUTHORITATIVE RDAP", error="unknown",
        )
        parts = reg.split(".")
        if len(parts) < 2 or any(not part for part in parts):
            return unknown
        bootstrap = self._load_bootstrap()
        if bootstrap is None:
            return RdapRegistration(
                domain=reg, registered=None, registration_date=None, age_days=None,
                registrar=None, source="IANA RDAP BOOTSTRAP", error="bootstrap unavailable",
            )
        base = _rdap_base(bootstrap, parts[-1])
        if base is None:
            return RdapRegistration(
                domain=reg, registered=None, registration_date=None, age_days=None,
                registrar=None, source="IANA RDAP BOOTSTRAP", error="unsupported TLD",
            )
        host = urlsplit(base).hostname or ""
        url = f"{base}/domain/{quote(reg, safe='')}"
        try:
            response = fetch(
                url,
                allowed_hosts=(host,),
                timeout=self.timeout,
                max_bytes=2_000_000,
                retries=0,
            )
        except Exception as exc:
            return RdapRegistration(
                domain=reg, registered=None, registration_date=None, age_days=None,
                registrar=None, source="AUTHORITATIVE RDAP", error=type(exc).__name__,
            )
        if response.status == 404:
            return RdapRegistration(
                domain=reg, registered=False, registration_date=None, age_days=None,
                registrar=None, source="AUTHORITATIVE RDAP", error="not found",
            )
        if response.status != 200:
            return RdapRegistration(
                domain=reg, registered=None, registration_date=None, age_days=None,
                registrar=None, source="AUTHORITATIVE RDAP", error=f"HTTP {response.status}",
            )
        try:
            import json

            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeError, ValueError):
            return RdapRegistration(
                domain=reg, registered=None, registration_date=None, age_days=None,
                registrar=None, source="AUTHORITATIVE RDAP", error="invalid JSON",
            )
        if not isinstance(payload, dict) or payload.get("objectClassName") != "domain":
            return RdapRegistration(
                domain=reg, registered=None, registration_date=None, age_days=None,
                registrar=None, source="AUTHORITATIVE RDAP", error="invalid domain object",
            )
        ldh = payload.get("ldhName")
        if not isinstance(ldh, str) or to_ascii(ldh).lower().rstrip(".") != reg:
            return RdapRegistration(
                domain=reg, registered=None, registration_date=None, age_days=None,
                registrar=None, source="AUTHORITATIVE RDAP", error="name mismatch",
            )
        registration_date = _registration_date(payload)
        return RdapRegistration(
            domain=reg,
            registered=True,
            registration_date=registration_date,
            age_days=age_days(registration_date, now=self.now),
            registrar=_registrar(payload),
            source="AUTHORITATIVE RDAP",
        )
