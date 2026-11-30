"""Typed resource graph with bounded hubs (DIE-11).

Shared infrastructure is represented as explicit resource nodes. The index
never produces entity-to-entity cliques through a common resource, never treats
tenant-local frequency as global rarity and bounds every neighbor traversal so
a high-degree CDN/hosting/ASN node cannot cause an all-pairs explosion.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .contract import EntityKind, EntityRef, _upper, _value

HUB_DEGREE_THRESHOLD = 6
HUB_PREVALENCE_THRESHOLD = 6
MAX_NEIGHBORS = 16
MAX_CLUSTER_MEMBERS = 64

_TYPED_FIELDS: tuple[tuple[str, EntityKind], ...] = (
    ("ip", EntityKind.IP),
    ("ip_address", EntityKind.IP),
    ("asn", EntityKind.ASN),
    ("nameserver", EntityKind.NAMESERVER),
    ("ns", EntityKind.NAMESERVER),
    ("mailserver", EntityKind.MAILSERVER),
    ("mx", EntityKind.MAILSERVER),
    ("certificate_fingerprint", EntityKind.CERTIFICATE),
    ("cert_fingerprint", EntityKind.CERTIFICATE),
    ("favicon_hash", EntityKind.FAVICON),
    ("asset_hash", EntityKind.ASSET),
    ("asset_key", EntityKind.ASSET),
    ("dom_signature", EntityKind.DOM_SIGNATURE),
    ("ocr_text", EntityKind.OCR_TEXT),
    ("redirect_to", EntityKind.DESTINATION),
    ("form_destination", EntityKind.DESTINATION),
    ("unexpected_destination", EntityKind.DESTINATION),
)


def _ref_from(obj: Any, *, tenant_id: str, source: str, provenance: str, default_kind: EntityKind = EntityKind.RESOURCE) -> EntityRef | None:
    if obj is None:
        return None
    if isinstance(obj, EntityRef):
        return obj
    if isinstance(obj, str):
        value, kind, scope = obj, default_kind, ""
    elif isinstance(obj, Mapping):
        value = obj.get("value") or obj.get("id") or obj.get("name") or ""
        kind = obj.get("kind") or default_kind
        scope = obj.get("canonical_scope") or obj.get("scope") or ""
    else:
        value = _value(obj, "value") or _value(obj, "id") or _value(obj, "name") or ""
        kind = _value(obj, "kind") or default_kind
        scope = _value(obj, "canonical_scope") or _value(obj, "scope") or ""
    if not str(value).strip():
        return None
    return EntityRef(
        kind=kind,
        value=str(value),
        canonical_scope=str(scope or ""),
        tenant_id=tenant_id,
        source=source,
        provenance=provenance,
    )


def canonical_entity_ref(observation: Any, *, context: Mapping[str, Any] | None = None) -> EntityRef | None:
    """The canonical tenant entity to which other resources are related."""
    ctx = dict(context or {})
    tenant = str(
        _value(observation, "tenant_id") or ctx.get("tenant_id") or ""
    )
    source = str(
        _value(observation, "upstream_source") or _value(observation, "provider_id") or ""
    )
    provenance = str(_value(observation, "provenance") or "")
    value = (
        _value(observation, "canonical_entity") or _value(observation, "entity")
        or _value(observation, "domain") or _value(observation, "scope_key")
        or ctx.get("canonical_entity") or ctx.get("entity") or ctx.get("domain")
    )
    if not value:
        return None
    return EntityRef(
        kind=EntityKind.CANONICAL_ENTITY,
        value=str(value),
        canonical_scope=_value(observation, "entity_scope") or str(ctx.get("entity_scope") or ""),
        tenant_id=tenant,
        source=source,
        provenance=provenance,
    )


def extract_entity_refs(observation: Any, *, context: Mapping[str, Any] | None = None) -> tuple[EntityRef, ...]:
    """Typed extraction of all canonical entities/resources in one observation."""
    ctx = dict(context or {})
    tenant = str(_value(observation, "tenant_id") or ctx.get("tenant_id") or "")
    source = str(_value(observation, "upstream_source") or _value(observation, "provider_id") or "")
    provenance = str(_value(observation, "provenance") or "")
    refs: dict[str, EntityRef] = {}
    primary = canonical_entity_ref(observation, context=ctx)
    if primary is not None:
        refs[primary.key] = primary

    def add(obj: Any, kind: EntityKind | None = None) -> None:
        ref = _ref_from(
            obj,
            tenant_id=tenant,
            source=source,
            provenance=provenance,
            default_kind=kind or EntityKind.RESOURCE,
        )
        if ref is not None:
            refs[ref.key] = ref

    for key, kind in _TYPED_FIELDS:
        value = _value(observation, key)
        if isinstance(value, (list, tuple)):
            for item in value:
                add(item, kind)
        else:
            add(value, kind)
    for san in _value(observation, "san") or _value(observation, "san_list") or ():
        add(san, EntityKind.SAN)
    for ref in _value(observation, "entities") or ():
        add(ref)
    for role in ("source_entity", "target_entity"):
        nested = _value(observation, role)
        if nested is not None:
            add(nested)
    source_kind = _upper(_value(observation, "source_kind"))
    target_kind = _upper(_value(observation, "target_kind"))
    if source_kind:
        add(_value(observation, "source_value"), _source_kind_enum(source_kind))
    if target_kind:
        add(_value(observation, "target_value"), _source_kind_enum(target_kind))
    return tuple(sorted(refs.values(), key=lambda ref: ref.key))


def _source_kind_enum(kind: str) -> EntityKind:
    try:
        return EntityKind(kind)
    except ValueError:
        return EntityKind.RESOURCE


@dataclass(frozen=True)
class ResourceNode:
    """One shared/tenant-local resource with explicit degree and provenance."""

    ref: EntityRef
    degree: int
    entities: tuple[str, ...]
    sources: tuple[str, ...]
    hub: bool = False
    prevalence: int = 0
    prevalence_scope: str = "TENANT_LOCAL"

    @property
    def key(self) -> str:
        return self.ref.key

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": self.ref.to_dict(),
            "degree": self.degree,
            "entities": list(self.entities),
            "sources": list(self.sources),
            "hub": self.hub,
            "prevalence": self.prevalence,
            "prevalence_scope": self.prevalence_scope,
        }


@dataclass(frozen=True)
class ResourceIndex:
    """Bounded entity/resource adjacency; no entity-entity all-pairs edges."""

    entities: Mapping[str, EntityRef] = field(default_factory=dict)
    resources: Mapping[str, ResourceNode] = field(default_factory=dict)
    neighbors: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    hub_keys: frozenset[str] = frozenset()
    tenant_id: str = ""
    prevalence_scope: str = "TENANT_LOCAL"

    def is_hub(self, ref: EntityRef | str) -> bool:
        key = ref if isinstance(ref, str) else ref.key
        return key in self.hub_keys

    def neighbors_for(self, ref: EntityRef | str, *, limit: int | None = None) -> tuple[str, ...]:
        key = ref if isinstance(ref, str) else ref.key
        values = self.neighbors.get(key, ())
        return values[: limit or MAX_NEIGHBORS]

    def resource_for(self, ref: EntityRef | str) -> ResourceNode | None:
        key = ref if isinstance(ref, str) else ref.key
        return self.resources.get(key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "prevalence_scope": self.prevalence_scope,
            "entities": [self.entities[key].to_dict() for key in sorted(self.entities)],
            "resources": [self.resources[key].to_dict() for key in sorted(self.resources)],
            "neighbors": {key: list(self.neighbors[key]) for key in sorted(self.neighbors)},
            "hub_keys": sorted(self.hub_keys),
        }


def build_resource_index(
    observations: Iterable[Any],
    *,
    prevalence: Mapping[str, Any] | None = None,
) -> ResourceIndex:
    """Build a bounded, tenant-local entity/resource index.

    ``prevalence`` accepts either a plain ``{resource_key: count}`` mapping or
    a mapping with ``counts`` / ``hub_keys`` / ``hub_threshold`` entries. It is
    tenant-local frequency only; it is never a global rarity claim.
    """
    supplied = tuple(observations or ())
    config_keys = frozenset({"counts", "hub_keys", "hub_threshold", "tenant_id"})
    if prevalence and isinstance(prevalence, Mapping) and config_keys & set(prevalence):
        counts_raw = prevalence.get("counts") or {}
        explicit_hubs = prevalence.get("hub_keys") or ()
        threshold = int(prevalence.get("hub_threshold", HUB_PREVALENCE_THRESHOLD))
        tenant = str(prevalence.get("tenant_id") or "")
    else:
        counts_raw = prevalence or {}
        explicit_hubs = ()
        threshold = HUB_PREVALENCE_THRESHOLD
        tenant = ""
    counts = {str(key): int(value) for key, value in dict(counts_raw).items()}
    explicit_hub_keys = {str(key) for key in explicit_hubs}

    entities: dict[str, EntityRef] = {}
    resources: dict[str, EntityRef] = {}
    links: dict[str, set[str]] = {}
    sources: dict[str, set[str]] = {}
    observed_tenant = ""
    for observation in supplied:
        if not observed_tenant:
            observed_tenant = str(_value(observation, "tenant_id") or "")
        refs = extract_entity_refs(observation)
        primary = next((ref for ref in refs if ref.kind == EntityKind.CANONICAL_ENTITY), None)
        if primary is None:
            continue
        entities[primary.key] = primary
        for ref in refs:
            if ref.key == primary.key:
                continue
            resources[ref.key] = ref
            links.setdefault(ref.key, set()).add(primary.key)
            sources.setdefault(ref.key, set()).add(ref.source or "UNATTRIBUTED")

    degree = {key: len(members) for key, members in links.items()}
    hub_keys = frozenset({
        key for key in links
        if explicit_hub_keys and key in explicit_hub_keys
        or degree[key] >= HUB_DEGREE_THRESHOLD
        or counts.get(key, 0) >= threshold
    })
    resource_nodes = {
        key: ResourceNode(
            ref=resources[key],
            degree=degree[key],
            entities=tuple(sorted(links[key])),
            sources=tuple(sorted(sources.get(key, ()))),
            hub=key in hub_keys,
            prevalence=counts.get(key, degree[key]),
        )
        for key in resources
    }

    def rank_resource(key: str) -> tuple[int, int, str]:
        node = resource_nodes[key]
        return (1 if node.hub else 0, node.degree, key)

    def rank_entity(key: str) -> tuple[int, int, str]:
        resource_count = sum(1 for members in links.values() if key in members)
        return (resource_count, key)

    neighbors: dict[str, tuple[str, ...]] = {}
    for entity_key in entities:
        linked = sorted((key for key, members in links.items() if entity_key in members), key=rank_resource)
        neighbors[entity_key] = tuple(linked[:MAX_NEIGHBORS])
    for resource_key in resources:
        linked = sorted(sorted(links[resource_key]), key=rank_entity)
        neighbors[resource_key] = tuple(linked[:MAX_NEIGHBORS])

    return ResourceIndex(
        entities=dict(entities),
        resources=resource_nodes,
        neighbors=neighbors,
        hub_keys=hub_keys,
        tenant_id=tenant or observed_tenant,
    )


__all__ = [
    "HUB_DEGREE_THRESHOLD",
    "HUB_PREVALENCE_THRESHOLD",
    "MAX_NEIGHBORS",
    "MAX_CLUSTER_MEMBERS",
    "ResourceNode",
    "ResourceIndex",
    "canonical_entity_ref",
    "extract_entity_refs",
    "build_resource_index",
]
