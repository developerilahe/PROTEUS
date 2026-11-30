"""DIE-12 watchlist contract and lifecycle service.

Pure, deterministic and offline. A watchlist item is a caller-authored request
to observe one entity. Creating an item never activates external collection:
automatic execution is disabled by default and can only be enabled through an
explicit activation context (see :mod:`core.monitoring.engine`). The service
performs no network, provider, database or scoring work of its own; all
persistence goes through the injected ``store``.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping

# Single source of truth for the DIE-12 policy version. Other monitoring
# modules import this constant so a stored policy_version can never drift.
POLICY_VERSION = "die12-monitoring-alert-policy-v1"

# Module-level default: no automatic external monitoring execution. This is a
# value, not a live process or a background worker.
AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT = False


class Lifecycle(str, Enum):
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    ARCHIVED = "ARCHIVED"


class AuthorizationState(str, Enum):
    """Whether the caller has asserted authority to monitor this entity."""

    UNKNOWN = "UNKNOWN"
    PENDING = "PENDING"
    AUTHORIZED = "AUTHORIZED"
    UNAUTHORIZED = "UNAUTHORIZED"


DEFAULT_COLLECTION_OPTIONS: Mapping[str, bool] = {
    "dns": False,
    "rdap": False,
    "tls": False,
    "browser": False,
    "provider": False,
    "native": False,
}


def _norm(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _enum(value: Any, enum_type: type[Enum], default: Enum) -> Enum:
    if isinstance(value, enum_type):
        return value
    text = _norm(value).upper()
    try:
        return enum_type(text)
    except ValueError:
        return default


def _options(value: Any) -> dict[str, bool]:
    out = dict(DEFAULT_COLLECTION_OPTIONS)
    if isinstance(value, Mapping):
        for key, enabled in value.items():
            out[_norm(key).lower()] = bool(enabled)
    return out


@dataclass(frozen=True)
class WatchlistItem:
    """A tenant's request to periodically observe one entity.

    ``interval`` is expressed in whole seconds. ``collection_options`` is a
    method -> boolean map where every method defaults to ``False``; enabling a
    method here still does not grant runtime permission to execute it.
    """

    tenant_id: str
    item_id: str
    entity: str
    scope: str = "DOMAIN"
    policy_version: str = POLICY_VERSION
    authorization_state: AuthorizationState = AuthorizationState.UNKNOWN
    lifecycle: Lifecycle = Lifecycle.ACTIVE
    creator: str = ""
    interval: int = 3600
    reference_profile_id: str = ""
    collection_options: dict[str, bool] = field(default_factory=lambda: dict(DEFAULT_COLLECTION_OPTIONS))

    def __post_init__(self) -> None:
        object.__setattr__(self, "tenant_id", _norm(self.tenant_id))
        object.__setattr__(self, "item_id", _norm(self.item_id))
        object.__setattr__(self, "entity", _norm(self.entity).lower())
        object.__setattr__(self, "scope", _norm(self.scope).upper() or "DOMAIN")
        object.__setattr__(self, "policy_version", _norm(self.policy_version) or POLICY_VERSION)
        object.__setattr__(
            self,
            "authorization_state",
            _enum(self.authorization_state, AuthorizationState, AuthorizationState.UNKNOWN),
        )
        object.__setattr__(self, "lifecycle", _enum(self.lifecycle, Lifecycle, Lifecycle.ACTIVE))
        object.__setattr__(self, "creator", _norm(self.creator))
        object.__setattr__(self, "reference_profile_id", _norm(self.reference_profile_id))
        try:
            seconds = int(self.interval)
        except (TypeError, ValueError):
            seconds = 0
        object.__setattr__(self, "interval", max(0, seconds))
        object.__setattr__(self, "collection_options", _options(self.collection_options))

    def to_dict(self) -> dict[str, Any]:
        text = lambda value: str(getattr(value, "value", value))
        return {
            "tenant_id": self.tenant_id,
            "item_id": self.item_id,
            "entity": self.entity,
            "scope": self.scope,
            "policy_version": self.policy_version,
            "authorization_state": text(self.authorization_state),
            "lifecycle": text(self.lifecycle),
            "creator": self.creator,
            "interval": self.interval,
            "reference_profile_id": self.reference_profile_id,
            "collection_options": dict(self.collection_options),
            "automatic_execution_enabled": False,
        }

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> WatchlistItem:
        return cls(
            tenant_id=raw.get("tenant_id", ""),
            item_id=raw.get("item_id", ""),
            entity=raw.get("entity", ""),
            scope=raw.get("scope", "DOMAIN"),
            policy_version=raw.get("policy_version", POLICY_VERSION),
            authorization_state=raw.get("authorization_state", AuthorizationState.UNKNOWN),
            lifecycle=raw.get("lifecycle", Lifecycle.ACTIVE),
            creator=raw.get("creator", ""),
            interval=raw.get("interval", 3600),
            reference_profile_id=raw.get("reference_profile_id", ""),
            collection_options=raw.get("collection_options", {}),
        )


class WatchlistService:
    """Create, edit and transition watchlist items through an injected store.

    No mutation takes place unless ``store.save_watchlist_item`` succeeds, so a
    failed write never leaves a partially updated item behind. Transitions are
    validated: only an ACTIVE item with AUTHORIZED state may ever be scheduled
    for automatic execution, and even then the engine still requires an
    explicit activation context.
    """

    def __init__(self, store: Any) -> None:
        self.store = store

    def create(self, *, tenant_id: str, item_id: str, entity: str, **fields: Any) -> WatchlistItem:
        existing = self.store.get_watchlist_item(tenant_id, item_id)
        if existing is not None:
            raise ValueError(f"watchlist item already exists: {tenant_id}/{item_id}")
        # Creation is always non-executing: caller-supplied collection options
        # are dropped and every method stays off until edited explicitly.
        fields.pop("collection_options", None)
        item = WatchlistItem(
            tenant_id=tenant_id, item_id=item_id, entity=entity, **fields
        )
        self.store.save_watchlist_item(item)
        return item

    def edit(self, tenant_id: str, item_id: str, **changes: Any) -> WatchlistItem:
        item = self._require(tenant_id, item_id)
        protected = {"tenant_id", "item_id"}
        updates = {key: value for key, value in changes.items() if key not in protected}
        target = replace(item, **updates)
        self.store.save_watchlist_item(target)
        return target

    def pause(self, tenant_id: str, item_id: str) -> WatchlistItem:
        item = self._require(tenant_id, item_id)
        if item.lifecycle is Lifecycle.ARCHIVED:
            raise ValueError("archived items cannot be paused")
        target = replace(item, lifecycle=Lifecycle.PAUSED)
        self.store.save_watchlist_item(target)
        return target

    def resume(self, tenant_id: str, item_id: str) -> WatchlistItem:
        item = self._require(tenant_id, item_id)
        if item.lifecycle is Lifecycle.ARCHIVED:
            raise ValueError("archived items cannot be resumed")
        target = replace(item, lifecycle=Lifecycle.ACTIVE)
        self.store.save_watchlist_item(target)
        return target

    def archive(self, tenant_id: str, item_id: str) -> WatchlistItem:
        item = self._require(tenant_id, item_id)
        target = replace(item, lifecycle=Lifecycle.ARCHIVED)
        self.store.save_watchlist_item(target)
        return target

    def manual(self, tenant_id: str, item_id: str, *, context: Mapping[str, Any]) -> dict[str, Any]:
        """Record a manual (caller-triggered) observation request.

        Manual requests never run external collection here. They return a
        decision record that the caller may hand to an explicitly activated
        engine; missing authority or lifecycle state results in a denial.
        """
        item = self._require(tenant_id, item_id)
        ctx = context if isinstance(context, Mapping) else {}
        reasons: list[str] = []
        if item.lifecycle is not Lifecycle.ACTIVE:
            reasons.append("ITEM_NOT_ACTIVE")
        if item.authorization_state is not AuthorizationState.AUTHORIZED:
            reasons.append("AUTHORIZATION_NOT_CONFIRMED")
        if not self._activation_allowed(item, ctx):
            reasons.append("EXPLICIT_ACTIVATION_REQUIRED")
        allowed = not reasons
        decision = {
            "tenant_id": item.tenant_id,
            "item_id": item.item_id,
            "entity": item.entity,
            "allowed": allowed,
            "reasons": tuple(reasons),
            "requested_at": _iso(ctx.get("now")),
            "policy_version": item.policy_version,
        }
        if allowed and hasattr(self.store, "record_manual_request"):
            self.store.record_manual_request(decision)
        return decision

    @staticmethod
    def _activation_allowed(item: WatchlistItem, ctx: Mapping[str, Any]) -> bool:
        token = _norm(ctx.get("activation_token"))
        scopes = {
            _norm(scope).upper()
            for scope in (ctx.get("scopes") or ())
        }
        return bool(token) and (
            "MONITORING:EXECUTE" in scopes or item.tenant_id in scopes
        )

    def _require(self, tenant_id: str, item_id: str) -> WatchlistItem:
        raw = self.store.get_watchlist_item(tenant_id, item_id)
        if raw is None:
            raise KeyError(f"unknown watchlist item: {tenant_id}/{item_id}")
        return raw if isinstance(raw, WatchlistItem) else WatchlistItem.from_mapping(raw)

    def list(self, tenant_id: str) -> list[WatchlistItem]:
        rows = self.store.list_watchlist_items(tenant_id) or ()
        return [
            row if isinstance(row, WatchlistItem) else WatchlistItem.from_mapping(row)
            for row in rows
        ]


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat() if value.tzinfo else value.isoformat() + "Z"
    return _norm(value)


__all__ = [
    "POLICY_VERSION",
    "AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT",
    "DEFAULT_COLLECTION_OPTIONS",
    "Lifecycle",
    "AuthorizationState",
    "WatchlistItem",
    "WatchlistService",
]
