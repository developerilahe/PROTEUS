"""Tenant-scoped brand reference profiles.

This is an in-memory registry with an explicit JSON seam. It performs no
database access, creates no migrations and claims no production persistence.
A caller that wants durable references must supply its own authorised storage.

Asset hash values use the textual form ``<algorithm>-<version>:<hash-value>``,
for example ``dhash-1:0101...`` or ``sha256:<hex>``. Only hashes are stored; no
image bytes, URLs or filesystem paths are kept in a profile.

``brand``/``reference_id`` and ``register``/``get`` are compatibility aliases
for application callers; use ``select(brand_id, tenant_id)`` whenever tenant
scope matters.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from datetime import date, datetime
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

_DEFAULT_SOURCE = "local reference fixture"


def normalize_domain(value: Any) -> str:
    """Return a host-only, lower-case domain; empty string when unusable.

    Paths, ports, userinfo, query strings and whitespace are discarded. This is
    a static string operation only: nothing is resolved or fetched.
    """
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text:
        return ""
    if "://" in text:
        text = urlsplit(text).hostname or ""
    elif text.startswith("//"):
        text = urlsplit("https:" + text).hostname or ""
    text = text.strip().lower().rstrip(".")
    if text.startswith("www."):
        text = text[4:]
    if not text or len(text) > 253 or any(ch.isspace() for ch in text):
        return ""
    try:
        return text.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return ""


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return value.strip() if isinstance(value, str) else ""


@dataclass(frozen=True, init=False)
class ReferenceProfile:
    """One authorised brand reference belonging to exactly one tenant."""

    brand_id: str = ""
    tenant_id: str = ""
    version: str = "1"
    official_domains: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    created_at: str | datetime = ""
    source: str = _DEFAULT_SOURCE
    permission: str = ""
    asset_hashes: dict[str, str] = field(default_factory=dict)
    reference_id: str = ""

    def __init__(
        self,
        brand_id: str = "",
        tenant_id: str = "",
        version: str = "1",
        official_domains: Any = (),
        aliases: Any = (),
        created_at: str | datetime = "",
        source: str = _DEFAULT_SOURCE,
        permission: str = "",
        asset_hashes: Mapping[str, str] | None = None,
        *,
        brand: str | None = None,
        reference_id: str | None = None,
    ) -> None:
        if brand is not None:
            brand_id = brand
        if reference_id is not None:
            if not tenant_id and "/" in reference_id:
                tenant_id, tail = reference_id.split("/", 1)
                if not brand_id:
                    brand_id = tail
            else:
                tenant_id = tenant_id or "default"
        object.__setattr__(self, "brand_id", brand_id)
        object.__setattr__(self, "tenant_id", tenant_id)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "official_domains", official_domains)
        object.__setattr__(self, "aliases", aliases)
        object.__setattr__(self, "created_at", created_at)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "permission", permission)
        object.__setattr__(self, "asset_hashes", asset_hashes or {})
        object.__setattr__(self, "reference_id", reference_id or "")
        self.__post_init__()

    def __post_init__(self) -> None:
        for name in ("brand_id", "tenant_id", "version"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        object.__setattr__(self, "brand_id", self.brand_id.strip())
        object.__setattr__(self, "tenant_id", self.tenant_id.strip())
        object.__setattr__(self, "version", self.version.strip())
        object.__setattr__(self, "created_at", _iso(self.created_at))
        object.__setattr__(self, "official_domains", tuple(sorted({
            d for d in (normalize_domain(item) for item in self.official_domains) if d
        })))
        object.__setattr__(self, "aliases", tuple(sorted({
            str(item).strip().lower() for item in self.aliases if str(item).strip()
        })))
        hashes = dict(self.asset_hashes or {})
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in hashes.items()):
            raise ValueError("asset_hashes must map strings to strings")
        object.__setattr__(self, "asset_hashes", dict(sorted(hashes.items())))
        reference_id = self.reference_id.strip() or f"{self.tenant_id}/{self.brand_id}"
        object.__setattr__(self, "reference_id", reference_id)

    @property
    def brand(self) -> str:
        return self.brand_id

    def as_dict(self) -> dict[str, str]:
        return {
            "brand": self.brand,
            "reference_id": self.reference_id,
            "version": self.version,
        }


def _rank(profile: ReferenceProfile) -> tuple[str, str]:
    """Deterministic selection order: newest created_at, then highest version."""
    return (profile.created_at, profile.version)


class ReferenceRegistry:
    """In-memory, tenant-scoped reference registry with a JSON file seam."""

    FORMAT_VERSION = 1

    def __init__(self) -> None:
        self._profiles: dict[tuple[str, str], dict[str, ReferenceProfile]] = {}

    def add(self, profile: ReferenceProfile) -> None:
        """Add or replace one version of a profile. No database is touched."""
        if not isinstance(profile, ReferenceProfile):
            raise TypeError("profile must be a ReferenceProfile")
        key = (profile.tenant_id, profile.brand_id)
        self._profiles.setdefault(key, {})[profile.version] = profile

    def select(self, brand_id: str, tenant_id: str) -> ReferenceProfile | None:
        """Select the newest profile for a brand inside the given tenant only.

        Exact brand IDs win over aliases. Alias matches are considered only for
        profiles in the same tenant and are resolved by a stable sort, never by
        insertion order. A brand in another tenant can never be returned.
        """
        if not isinstance(brand_id, str) or not isinstance(tenant_id, str):
            return None
        brand = brand_id.strip()
        tenant = tenant_id.strip()
        if not brand or not tenant:
            return None
        exact = self._profiles.get((tenant, brand))
        if exact:
            return max(exact.values(), key=_rank)
        alias_matches: list[ReferenceProfile] = []
        for (profile_tenant, _profile_brand), versions in self._profiles.items():
            if profile_tenant != tenant:
                continue
            for profile in versions.values():
                if brand.lower() in profile.aliases:
                    alias_matches.append(profile)
        if not alias_matches:
            return None
        return max(
            alias_matches,
            key=lambda profile: (_rank(profile), profile.brand_id, profile.version),
        )

    def get(
        self, brand_id: str, tenant_id: str | None = None
    ) -> ReferenceProfile | None:
        """Compatibility alias. Pass ``tenant_id`` to keep tenant isolation.

        Without a tenant, selection is deterministic across all registered
        tenants; this form is only for callers that have no tenant context.
        """
        if tenant_id is not None:
            return self.select(brand_id, tenant_id)
        brand = str(brand_id).strip()
        matches = [
            profile
            for (tenant, registered_brand), versions in self._profiles.items()
            for profile in versions.values()
            if registered_brand == brand or brand.lower() in profile.aliases
        ]
        if not matches:
            return None
        return max(matches, key=lambda p: (_rank(p), p.tenant_id, p.brand_id))

    def register(self, profile: ReferenceProfile) -> None:
        """Compatibility alias for :meth:`add`."""
        self.add(profile)

    def has(self, brand_id: str) -> bool:
        return self.get(brand_id) is not None

    def brands(self) -> tuple[str, ...]:
        return tuple(sorted({brand for _tenant, brand in self._profiles}))

    def clear(self) -> None:
        self._profiles.clear()

    def to_json(self) -> str:
        """Serialize the registry deterministically for a caller-owned file."""
        profiles = [
            asdict(profile)
            for key in sorted(self._profiles)
            for profile in sorted(self._profiles[key].values(), key=_rank)
        ]
        return json.dumps(
            {"format_version": self.FORMAT_VERSION, "profiles": profiles},
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, text: str) -> "ReferenceRegistry":
        """Load a registry from JSON produced by :meth:`to_json`."""
        data = json.loads(text)
        if not isinstance(data, dict) or data.get("format_version") != cls.FORMAT_VERSION:
            raise ValueError("unsupported reference registry format")
        raw_profiles = data.get("profiles")
        if not isinstance(raw_profiles, list):
            raise ValueError("profiles must be a list")
        registry = cls()
        allowed = {field.name for field in fields(ReferenceProfile)}
        for item in raw_profiles:
            if not isinstance(item, dict):
                raise ValueError("each profile must be an object")
            unknown = set(item) - allowed
            if unknown:
                raise ValueError("unexpected profile fields: " + ", ".join(sorted(unknown)))
            registry.add(ReferenceProfile(**item))
        return registry

    def to_file(self, path: str | Path) -> None:
        """Write the JSON seam to a caller-supplied path (no implicit I/O)."""
        Path(path).write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def from_file(cls, path: str | Path) -> "ReferenceRegistry":
        """Read the JSON seam from a caller-supplied path."""
        return cls.from_json(Path(path).read_text(encoding="utf-8"))

    def __len__(self) -> int:
        return sum(len(versions) for versions in self._profiles.values())

    def brands_for_tenant(self, tenant_id: str) -> tuple[str, ...]:
        """List brand IDs visible to one tenant; never crosses tenant scope."""
        if not isinstance(tenant_id, str):
            return ()
        return tuple(sorted(
            brand for (tenant, brand) in self._profiles if tenant == tenant_id.strip()
        ))

    @property
    def as_mapping(self) -> Mapping[tuple[str, str], Mapping[str, ReferenceProfile]]:
        """Read-only view for diagnostics; callers must not mutate it."""
        return self._profiles
