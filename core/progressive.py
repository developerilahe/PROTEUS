"""Deterministic, explainable progressive intelligence collection.

This module is policy and accounting only. It never opens a socket, reads a
credential, activates a provider, or infers benignness. Collection levels are
*collection* levels, not risk tiers: they describe how far evidence gathering
was allowed to go, never how dangerous a candidate is.

All external-provider flags default to False. An API token on disk never
activates anything: provider collection additionally requires an explicit flag,
an explicit owner authorization string, a registered policy permit, and a
durable quota decision supplied by the caller.
"""
from __future__ import annotations

import os
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from typing import Any, Callable, Mapping

from .enrichment.models import DomainEnrichment


class CollectionLevel(IntEnum):
    """Collection depth. These are NOT risk tiers."""

    BASIC = 1
    DEEP_NATIVE = 2
    PROVIDER = 3
    WEBSITE = 4


@dataclass(frozen=True)
class CollectionDecision:
    """An explainable record of what a collection level allowed.

    Each bucket holds short reason codes (never collected values). The buckets
    are disjoint by construction: a step is either executed, skipped because it
    was not needed/disabled, denied by policy, unavailable, deferred to an
    external path, or blocked by a budget ceiling.
    """

    level: CollectionLevel = CollectionLevel.BASIC
    executed: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    denied: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()
    deferred: tuple[str, ...] = ()
    budget_exhausted: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()

    def explain(self) -> dict[str, Any]:
        return {
            "level": int(self.level),
            "level_name": self.level.name,
            "executed": list(self.executed),
            "skipped": list(self.skipped),
            "denied": list(self.denied),
            "unavailable": list(self.unavailable),
            "deferred": list(self.deferred),
            "budget_exhausted": list(self.budget_exhausted),
            "reason_codes": list(self.reason_codes),
        }


# Collection-only counters. These are deliberately separate from candidate
# budgets (generation/verification/retention/IP caps): no new candidate is ever
# created here, so there is no hidden verification fan-out.
BUDGET_KINDS: tuple[str, ...] = (
    "dns_queries",
    "rdap_requests",
    "tls_connections",
    "ptr_lookups",
    "provider_requests",
)


@dataclass
class BudgetLedger:
    """Per-request accounting for network collection primitives.

    A fresh ledger is created per scan/URL evaluation by the application, so a
    stalled or hostile domain cannot consume another request's allowance.
    """

    max_dns_queries: int = 24
    max_rdap_requests: int = 2
    max_tls_connections: int = 1
    max_ptr_lookups: int = 4
    max_provider_requests: int = 4
    counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def limit(self, kind: str) -> int:
        return int(getattr(self, f"max_{kind}", 0) or 0)

    def used(self, kind: str) -> int:
        return int(self.counts.get(kind, 0))

    def can(self, kind: str, amount: int = 1) -> bool:
        if kind not in BUDGET_KINDS or amount <= 0:
            return False
        return self.used(kind) + amount <= self.limit(kind)

    def record(self, kind: str, amount: int = 1) -> bool:
        """Reserve budget; returns False (without charging) when exhausted."""
        if not self.can(kind, amount):
            return False
        self.counts[kind] = self.used(kind) + amount
        return True

    def snapshot(self) -> dict[str, int]:
        return {kind: self.used(kind) for kind in BUDGET_KINDS}


@dataclass(frozen=True)
class CollectionEligibility:
    """Inputs from the existing scan/inspection path, never a maliciousness score."""

    candidate_eligible: bool = True
    website_inspection_enabled: bool = False
    # Step-level permissions already established by the caller. Unknown step
    # names are treated as not permitted (fail closed).
    permitted_collections: tuple[str, ...] = ()

    def permits(self, step: str) -> bool:
        # An empty tuple means the caller adds no restriction beyond policy.
        return not self.permitted_collections or step in self.permitted_collections


def _eligibility_value(eligibility: Any, key: str, default: Any) -> Any:
    if isinstance(eligibility, Mapping):
        return eligibility.get(key, default)
    return getattr(eligibility, key, default)


_TRUE_FLAG_VALUES = frozenset({"1", "true", "yes", "on"})


def _flag(environ: Mapping[str, str], name: str) -> bool:
    return str(environ.get(name, "")).strip().lower() in _TRUE_FLAG_VALUES


@dataclass(frozen=True)
class ProgressiveConfig:
    """Explicit opt-ins. Defaults keep the existing bounded behaviour.

    ``quota_available`` is the durable-quota decision for the request. It is
   False by default and is consulted in addition to flags/authorization/policy.
    """

    progressive_native: bool = False
    extended_dns: bool = False
    native_tls: bool = False
    ipinfo: bool = False
    whoisjson_whois: bool = False
    dns_provider: bool = False
    certificate_fallback: bool = False
    owner_authorization: str | None = None
    environment: str = "production"
    quota_available: Callable[[], bool] = lambda: False
    cancelled: Callable[[], bool] = lambda: False
    now_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    dns_ttl_seconds: int = 300
    registration_ttl_seconds: int = 86_400
    certificate_ttl_seconds: int = 604_800

    @property
    def authorized(self) -> bool:
        return isinstance(self.owner_authorization, str) and bool(
            self.owner_authorization.strip()
        )

    @property
    def provider_flags(self) -> dict[str, bool]:
        return {
            "ipinfo": self.ipinfo,
            "whoisjson_whois": self.whoisjson_whois,
            "dns_provider": self.dns_provider,
            "certificate_fallback": self.certificate_fallback,
        }

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "ProgressiveConfig":
        env = os.environ if environ is None else environ
        return cls(
            progressive_native=_flag(env, "PROTEUS_ENABLE_PROGRESSIVE_NATIVE"),
            extended_dns=_flag(env, "PROTEUS_ENABLE_EXTENDED_DNS"),
            native_tls=_flag(env, "PROTEUS_ENABLE_NATIVE_TLS"),
            ipinfo=_flag(env, "PROTEUS_ENABLE_IPINFO"),
            whoisjson_whois=_flag(env, "PROTEUS_ENABLE_WHOISJSON_WHOIS"),
            dns_provider=_flag(env, "PROTEUS_ENABLE_DNS_PROVIDER"),
            certificate_fallback=_flag(env, "PROTEUS_ENABLE_CERTIFICATE_FALLBACK"),
            owner_authorization=(
                str(env.get("PROTEUS_PROVIDER_OWNER_AUTHORIZATION", "")).strip() or None
            ),
        )


@dataclass(frozen=True)
class ProgressiveEnrichment(DomainEnrichment):
    """DomainEnrichment plus the decision/accounting that produced it.

    A plain, additive extension of the existing enrichment model: all existing
    consumers keep reading the same attributes, while evidence/observers can
    explain exactly which collection level ran and why.
    """

    collection_decision: CollectionDecision | None = None
    collection_budgets: Mapping[str, int] = field(default_factory=dict)
    native_tls_outcome: str | None = None
    native_rdap_outcome: str | None = None
    # Normalized, attributable registration fallback evidence (never a score input).
    whoisjson_evidence: Mapping[str, Any] | None = None
    whoisjson_registration_merge: Mapping[str, Any] | None = None

    @classmethod
    def from_enrichment(
        cls,
        base: DomainEnrichment,
        *,
        decision: CollectionDecision,
        budgets: Mapping[str, int],
        native_tls_outcome: str | None = None,
        native_rdap_outcome: str | None = None,
        **overrides: Any,
    ) -> "ProgressiveEnrichment":
        values: dict[str, Any] = {
            "domain": base.domain,
            "registrable": base.registrable,
            "rdap": base.rdap,
            "dns": base.dns,
            "reputation": base.reputation,
            "certificates": base.certificates,
            "infrastructure": base.infrastructure,
            "provider_labels": dict(base.provider_labels or {}),
            "collection_note": base.collection_note,
        }
        values.update(overrides)
        return cls(
            collection_decision=decision,
            collection_budgets=dict(budgets),
            native_tls_outcome=native_tls_outcome,
            native_rdap_outcome=native_rdap_outcome,
            **values,
        )


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _stale(value: Any, ttl_seconds: int, now: datetime) -> tuple[bool, bool]:
    """Return (is_stale, has_timestamp). Missing time is never 'fresh'."""
    parsed = _parse_time(value)
    if parsed is None:
        return False, False
    age = (now - parsed).total_seconds()
    return age > ttl_seconds, True


def _missing_important(facts: Any, enrichment: Any) -> tuple[str, ...]:
    missing: list[str] = []
    dns = getattr(enrichment, "dns", None)
    addresses = tuple(getattr(facts, "a_records", ()) or ()) + tuple(
        getattr(facts, "aaaa_records", ()) or ()
    )
    mx = tuple(getattr(facts, "mx_records", ()) or ())
    ns = tuple(getattr(facts, "ns_records", ()) or ())
    if not addresses and not mx and not ns:
        missing.append("MISSING_DNS")
    rdap = getattr(enrichment, "rdap", None)
    registration = getattr(rdap, "data", None)
    if registration is None or not getattr(registration, "registration_date", None):
        missing.append("MISSING_REGISTRATION")
    infrastructure = tuple(getattr(enrichment, "infrastructure", ()) or ())
    if not infrastructure:
        missing.append("MISSING_INFRASTRUCTURE")
    certificates = getattr(enrichment, "certificates", None)
    if not getattr(certificates, "data", None):
        missing.append("MISSING_CERTIFICATE")
    return tuple(missing)


def _dns_degraded(facts: Any) -> bool:
    status = str(getattr(facts, "dns_status", "") or "")
    return status in {
        "timeout", "servfail", "refused", "lookup_failed",
        "source_unavailable", "not_collected", "unknown",
    }


def _provider_permitted(provider_id: str, config: ProgressiveConfig) -> tuple[bool, str]:
    """Fail-closed policy check; returns (allowed, reason_code)."""
    if not config.authorized:
        return False, "PROVIDER_NOT_AUTHORIZED"
    try:
        from .providers import Environment, Operation, ProviderPolicyRegistry
    except Exception:  # noqa: BLE001 - policy module must exist; fail closed regardless
        return False, "PROVIDER_POLICY_UNAVAILABLE"
    # (registered provider id, registered capability) for each progressive flag.
    policy_keys = {
        "ipinfo": ("ipinfo_lite", "ip_geolocation"),
        "whoisjson_whois": ("whoisjson", "whois_lookup"),
        "dns_provider": ("dnsniffer", "domain_registration"),
        "certificate_fallback": ("sslmate", "certificate_transparency"),
    }
    keys = policy_keys.get(provider_id)
    if keys is None:
        return False, "PROVIDER_UNKNOWN"
    try:
        decision = ProviderPolicyRegistry().permit(
            keys[0], keys[1], Operation.COLLECT, environment=config.environment
        )
    except Exception:  # noqa: BLE001
        return False, "PROVIDER_POLICY_UNAVAILABLE"
    return (True, "PROVIDER_POLICY_ALLOWED") if decision.allow else (
        False,
        f"PROVIDER_POLICY_{decision.reason_code.value.upper()}",
    )


class ProgressivePolicy:
    """Pure, deterministic level selection. No I/O and no final risk verdict."""

    def select(
        self,
        *,
        facts: Any,
        enrichment: Any,
        eligibility: Any,
        config: ProgressiveConfig,
        budgets: BudgetLedger,
    ) -> CollectionDecision:
        executed: list[str] = ["BASIC_DNS", "BASIC_RDAP"]
        skipped: list[str] = []
        denied: list[str] = []
        unavailable: list[str] = []
        deferred: list[str] = []
        budget_exhausted: list[str] = []
        reasons: list[str] = []
        level = CollectionLevel.BASIC

        candidate_eligible = bool(_eligibility_value(eligibility, "candidate_eligible", True))
        if not candidate_eligible:
            denied.append("CANDIDATE_INELIGIBLE")
            reasons.append("CANDIDATE_INELIGIBLE")

        now = config.now_fn()
        missing = _missing_important(facts, enrichment)
        for code in missing:
            reasons.append(code)
        if _dns_degraded(facts):
            reasons.append("NATIVE_DNS_DEGRADED")

        stale_reasons: list[str] = []
        dns = getattr(enrichment, "dns", None)
        for label, value, ttl in (
            ("DNS", getattr(getattr(dns, "a", None), "checked_at", None), config.dns_ttl_seconds),
            ("RDAP", getattr(getattr(enrichment, "rdap", None), "checked_at", None),
             config.registration_ttl_seconds),
            ("CERTIFICATE", getattr(getattr(enrichment, "certificates", None), "checked_at", None),
             config.certificate_ttl_seconds),
        ):
            stale, has_time = _stale(value, ttl, now)
            if stale:
                stale_reasons.append(f"{label}_STALE")
                reasons.append(f"{label}_STALE")
            elif not has_time:
                reasons.append(f"{label}_TIME_UNKNOWN")

        needs_more = bool(missing or stale_reasons or _dns_degraded(facts))

        def permitted(step: str) -> bool:
            value = _eligibility_value(eligibility, "permits", None)
            if callable(value):
                return bool(value(step))
            value = _eligibility_value(eligibility, "permitted_collections", ())
            return not value or step in tuple(value)

        # --- Level 2: deep native -------------------------------------------
        if not config.progressive_native:
            skipped.append("DEEP_NATIVE_DISABLED")
        elif not candidate_eligible:
            skipped.append("DEEP_NATIVE_INELIGIBLE")
        elif not needs_more:
            skipped.append("DEEP_NATIVE_NOT_NEEDED")
        elif config.cancelled():
            deferred.append("COLLECTION_CANCELLED")
        else:
            if config.extended_dns:
                if budgets.can("dns_queries"):
                    executed.append("EXTENDED_DNS")
                    level = CollectionLevel.DEEP_NATIVE
                else:
                    budget_exhausted.append("DNS_QUERY_BUDGET")
            else:
                skipped.append("EXTENDED_DNS_DISABLED")

            if budgets.can("rdap_requests"):
                executed.append("IMPROVED_RDAP")
                level = CollectionLevel.DEEP_NATIVE
            else:
                budget_exhausted.append("RDAP_REQUEST_BUDGET")

            if config.native_tls:
                if not config.authorized:
                    denied.append("NATIVE_TLS_NOT_AUTHORIZED")
                elif not permitted("native_tls"):
                    denied.append("NATIVE_TLS_NOT_PERMITTED")
                elif not budgets.can("tls_connections"):
                    budget_exhausted.append("TLS_CONNECTION_BUDGET")
                else:
                    executed.append("NATIVE_TLS")
                    level = CollectionLevel.DEEP_NATIVE
            else:
                skipped.append("NATIVE_TLS_DISABLED")

            addresses = tuple(getattr(facts, "a_records", ()) or ()) + tuple(
                getattr(facts, "aaaa_records", ()) or ()
            )
            if addresses and permitted("ip_rdap_ptr"):
                if budgets.can("ptr_lookups"):
                    executed.append("IP_RDAP_PTR")
                    level = CollectionLevel.DEEP_NATIVE
                else:
                    budget_exhausted.append("PTR_LOOKUP_BUDGET")
            elif not addresses:
                skipped.append("IP_RDAP_PTR_NO_ADDRESS")
            else:
                denied.append("IP_RDAP_PTR_NOT_PERMITTED")

        # --- Level 3: provider ----------------------------------------------
        any_provider = any(config.provider_flags.values())
        if not any_provider:
            skipped.append("PROVIDER_ALL_DISABLED")
        elif not candidate_eligible:
            skipped.append("PROVIDER_INELIGIBLE")
        elif not needs_more:
            skipped.append("PROVIDER_NOT_NEEDED")
        elif config.cancelled():
            deferred.append("COLLECTION_CANCELLED")
        else:
            for provider_id, enabled in config.provider_flags.items():
                code = provider_id.upper()
                if not enabled:
                    skipped.append(f"{code}_DISABLED")
                    continue
                allowed, reason = _provider_permitted(provider_id, config)
                if not allowed:
                    denied.append(reason)
                    continue
                if not config.quota_available():
                    unavailable.append(f"{code}_NO_DURABLE_QUOTA")
                    continue
                if not budgets.can("provider_requests"):
                    budget_exhausted.append("PROVIDER_REQUEST_BUDGET")
                    continue
                executed.append(f"PROVIDER_{code}")
                level = CollectionLevel.PROVIDER

        # --- Level 4: website (existing inspection path only) ---------------
        website_enabled = bool(_eligibility_value(eligibility, "website_inspection_enabled", False))
        if website_enabled:
            executed.append("WEBSITE_EXISTING_PATH")
            level = CollectionLevel.WEBSITE
            deferred.append("NO_VISUAL_INTELLIGENCE")
        else:
            skipped.append("WEBSITE_INSPECTION_NOT_ENABLED")

        # Stable, deterministic ordering; no duplicates.
        def dedupe(items: list[str]) -> tuple[str, ...]:
            return tuple(dict.fromkeys(items))

        return CollectionDecision(
            level=level,
            executed=dedupe(executed),
            skipped=dedupe(skipped),
            denied=dedupe(denied),
            unavailable=dedupe(unavailable),
            deferred=dedupe(deferred),
            budget_exhausted=dedupe(budget_exhausted),
            reason_codes=dedupe(reasons),
        )


__all__ = [
    "CollectionLevel",
    "CollectionDecision",
    "BudgetLedger",
    "BUDGET_KINDS",
    "CollectionEligibility",
    "ProgressiveConfig",
    "ProgressiveEnrichment",
    "ProgressivePolicy",
]
