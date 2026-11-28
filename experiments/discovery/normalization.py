"""Experimental observation normalization for DIE-05A (offline, additive).

This module does not implement a normalizer of its own. Every canonical value
comes from :mod:`core.identity`, which owns IDNA, PSL and confusable policy.
The only work done here is *scope projection*: deciding whether the observed
string is a hostname, a wildcard hostname or a URL, and keeping the ICANN and
private PSL views separate.  The verbatim input is always retained.

Nothing in this module is imported by production code and no network I/O is
performed.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Mapping

from core.identity import (
    DomainIdentity,
    URLIdentity,
    parse_domain_identity,
    parse_url_identity,
)

__all__ = [
    "UrlScope",
    "NormalizedObservation",
    "IdentityConflictError",
    "DERIVED_IDENTITY_FIELDS",
    "reconcile_source_identity",
    "normalize_entity",
    "normalize_observation",
    "normalize_candidate",
]

# Fields that must be derived by core.identity, never trusted from a source.
DERIVED_IDENTITY_FIELDS: tuple[str, ...] = (
    "canonical_hostname",
    "registrable_domain",
    "private_registrable_domain",
    "public_suffix",
)


class IdentityConflictError(ValueError):
    """A source-supplied derived identity field contradicts core.identity."""

    def __init__(
        self,
        field: str,
        source_value: Any,
        authoritative_value: Any,
        reason: str = "IDENTITY_FIELD_CONFLICT",
    ) -> None:
        self.field = field
        self.source_value = source_value
        self.authoritative_value = authoritative_value
        self.reason = reason
        super().__init__(
            f"{reason}: {field} source={source_value!r} "
            f"authoritative={authoritative_value!r}"
        )


def reconcile_source_identity(record: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve supplied identity fields against the authoritative identity.

    The original source values are returned unchanged in ``source_supplied``
    so they remain distinguishable from the authoritative projection. A source
    may omit derived fields, but a supplied field that conflicts is rejected
    rather than silently trusted. Private-PSL values supplied as ICANN
    registrable domains get a specific rejection reason.
    """
    raw = (
        record.get("original_entity")
        or record.get("hostname")
        or record.get("entity")
        or record.get("canonical_entity")
        or ""
    )
    original = raw if isinstance(raw, str) else str(raw)
    normalized = normalize_entity(
        original, entity_type=str(record.get("entity_type", "domain"))
    )
    authoritative = {
        "canonical_hostname": normalized.canonical_hostname,
        "registrable_domain": normalized.registrable_domain,
        "private_registrable_domain": normalized.private_registrable_domain,
        "public_suffix": normalized.public_suffix,
        "validation": normalized.validation,
        "input_form": normalized.input_form,
        "wildcard": normalized.wildcard or normalized.wildcard_input,
    }
    supplied = {
        field: record[field]
        for field in DERIVED_IDENTITY_FIELDS
        if record.get(field) not in (None, "")
    }
    if record.get("canonical_entity") and normalized.input_form == "domain":
        supplied["canonical_entity"] = record["canonical_entity"]

    for field, source_value in supplied.items():
        target = (
            normalized.canonical_hostname
            if field == "canonical_entity" else authoritative[field]
        )
        source_text = str(source_value).lower().rstrip(".")
        target_text = str(target).lower().rstrip(".")
        if target_text and source_text == target_text:
            continue
        if not target_text:
            # An authoritative reject cannot be overridden by a supplied value.
            raise IdentityConflictError(
                field, source_value, target, "IDENTITY_VALIDATION_FAILED"
            )
        reason = "IDENTITY_FIELD_CONFLICT"
        if (
            field == "registrable_domain"
            and source_text == str(normalized.private_registrable_domain).lower()
        ):
            reason = "PRIVATE_SUFFIX_SCOPE_CONFLICT"
        raise IdentityConflictError(field, source_value, target, reason)

    return {
        "original": original,
        "authoritative": authoritative,
        "source_supplied": dict(supplied),
        "normalized": normalized,
        "input_form": normalized.input_form,
        "wildcard": bool(authoritative["wildcard"]),
        "url_scope": normalized.url_scope,
    }


@dataclass(frozen=True, slots=True)
class UrlScope:
    """Non-normalized URL components, taken verbatim from ``URLIdentity``."""

    scheme: str
    canonical_hostname: str
    port: int | None
    path: str
    query: str
    fragment: str
    display_url: str
    dedup_key: tuple[Any, ...]


@dataclass(frozen=True, slots=True)
class NormalizedObservation:
    """A single observation projected into explicit identity scopes."""

    original: str
    canonical_entity: str = ""
    entity_type: str = "domain"
    input_form: str = "domain"  # domain | wildcard | url
    canonical_hostname: str = ""
    unicode_hostname: str = ""
    labels: tuple[str, ...] = ()
    subdomain: str = ""
    root_dot: bool = False
    registrable_domain: str = ""
    private_registrable_domain: str = ""
    public_suffix: str = ""
    private_public_suffix: str = ""
    suffix_match: str = ""
    private_suffix_match: str = ""
    suffix_rule: str = ""
    private_suffix_rule: str = ""
    wildcard: bool = False
    wildcard_input: bool = False
    url_scope: UrlScope | None = None
    validation: str = "rejected"
    scripts: frozenset[str] = frozenset()
    mixed_script: bool = False
    confusable_skeleton: str = ""
    identity_key: tuple[Any, ...] | None = None
    source_supplied_identity: Mapping[str, Any] = field(default_factory=dict)


def _url_scope(identity: URLIdentity) -> UrlScope:
    return UrlScope(
        scheme=identity.scheme,
        canonical_hostname=identity.canonical_hostname,
        port=identity.port,
        path=identity.path,
        query=identity.query,
        fragment=identity.fragment,
        display_url=identity.display_url,
        dedup_key=identity.dedup_key,
    )


def _from_identity(
    original: str,
    icann: DomainIdentity,
    private: DomainIdentity,
    *,
    input_form: str,
    wildcard_input: bool,
    url_scope: UrlScope | None,
    validation: str,
    entity_type: str,
    canonical_entity: str = "",
) -> NormalizedObservation:
    wildcard = (
        wildcard_input
        or icann.suffix_match.value == "wildcard"
        or private.suffix_match.value == "wildcard"
    )
    return NormalizedObservation(
        original=original,
        canonical_entity=canonical_entity,
        entity_type=entity_type,
        input_form=input_form,
        canonical_hostname=icann.canonical_hostname,
        unicode_hostname=icann.unicode_hostname,
        labels=icann.labels,
        subdomain=icann.subdomain,
        root_dot=icann.root_dot,
        registrable_domain=icann.icann_registrable_domain or "",
        private_registrable_domain=private.private_registrable_domain or "",
        public_suffix=icann.public_suffix or "",
        private_public_suffix=private.public_suffix or "",
        suffix_match=icann.suffix_match.value,
        private_suffix_match=private.suffix_match.value,
        suffix_rule=icann.suffix_rule or "",
        private_suffix_rule=private.suffix_rule or "",
        wildcard=wildcard,
        wildcard_input=wildcard_input,
        url_scope=url_scope,
        validation=validation,
        scripts=icann.scripts,
        mixed_script=icann.mixed_script,
        confusable_skeleton=icann.confusable_skeleton,
        identity_key=icann.identity_key,
    )


def normalize_entity(
    value: str, *, private: bool = False, entity_type: str = "domain"
) -> NormalizedObservation:
    """Project one observed string into core.identity-backed scopes.

    ``private=True`` changes only the reported *private* scope. ICANN values are
    always computed independently and are never replaced.
    """
    original = value if isinstance(value, str) else str(value)
    if not isinstance(value, str):
        return NormalizedObservation(original=original, entity_type=entity_type)

    lowered = value.lower()
    if lowered.startswith("http://") or lowered.startswith("https://"):
        url = parse_url_identity(value)
        scope = _url_scope(url) if url.domain_identity is not None else None
        if url.domain_identity is not None:
            icann = url.domain_identity
            private_identity = parse_domain_identity(url.host_original, private=True)
            return _from_identity(
                original, icann, private_identity,
                input_form="url", wildcard_input=False, url_scope=scope,
                validation=url.validation.value, entity_type=entity_type,
            )
        return NormalizedObservation(
            original=original, entity_type=entity_type, input_form="url",
            url_scope=scope, validation=url.validation.value,
        )

    wildcard_input = value.startswith("*.")
    host = value[2:] if wildcard_input else value
    icann = parse_domain_identity(host, private=False)
    private_identity = parse_domain_identity(host, private=True)
    return _from_identity(
        original, icann, private_identity,
        input_form="wildcard" if wildcard_input else "domain",
        wildcard_input=wildcard_input, url_scope=None,
        validation=icann.validation.value, entity_type=entity_type,
    )


def normalize_observation(
    observation: Any, *, private: bool = False
) -> NormalizedObservation:
    """Normalize a ``DiscoveryObservation`` while keeping both entity strings."""
    raw = observation.original_entity or observation.canonical_entity
    normalized = normalize_entity(
        raw, private=private, entity_type=observation.entity_type
    )
    supplied = dict(observation.source_metadata or {}).get("source_supplied_identity", {})
    return replace(
        normalized,
        canonical_entity=observation.canonical_entity,
        source_supplied_identity=dict(supplied) if isinstance(supplied, Mapping) else {},
    )


def normalize_candidate(candidate: Any, *, private: bool = False) -> NormalizedObservation:
    """Normalize a ``DiscoveryCandidate`` canonical entity (experiment-only)."""
    normalized = normalize_entity(
        candidate.canonical_entity, private=private, entity_type="domain"
    )
    return replace(normalized, canonical_entity=candidate.canonical_entity)
