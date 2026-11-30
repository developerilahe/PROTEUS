"""Typed relationship taxonomy and conservative semantics (DIE-11).

A relationship type describes *what kind of association* was observed. It never
asserts common control, ownership, maliciousness or a takedown conclusion.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .contract import (
    ClusterCategory,
    Direction,
    Strength,
    _enum,
)


class RelationshipType(str, Enum):
    RESOLVES_TO = "RESOLVES_TO"
    USES_NAMESERVER = "USES_NAMESERVER"
    USES_MAILSERVER = "USES_MAILSERVER"
    ROUTED_VIA_ASN = "ROUTED_VIA_ASN"
    PRESENTS_CERTIFICATE = "PRESENTS_CERTIFICATE"
    LISTED_IN_CERTIFICATE = "LISTED_IN_CERTIFICATE"
    SHARES_EXACT_ASSET = "SHARES_EXACT_ASSET"
    SHARES_SIMILAR_ASSET = "SHARES_SIMILAR_ASSET"
    SHARES_FAVICON = "SHARES_FAVICON"
    STRUCTURAL_RESEMBLANCE = "STRUCTURAL_RESEMBLANCE"
    REDIRECTS_TO = "REDIRECTS_TO"
    FORM_REFERENCES_DESTINATION = "FORM_REFERENCES_DESTINATION"
    TEMPORALLY_ASSOCIATED = "TEMPORALLY_ASSOCIATED"
    DOCUMENTED_RELATIONSHIP = "DOCUMENTED_RELATIONSHIP"


@dataclass(frozen=True)
class RelationshipSemantics:
    """Descriptive limits for one relationship type (no weights or scores)."""

    category: ClusterCategory
    ceiling: Strength
    direction: Direction = Direction.FORWARD
    hub_prone: bool = False
    shared_control_forbidden: bool = True
    support_only: bool = False
    requires_overlap: bool = False
    note: str = ""


SEMANTICS: dict[RelationshipType, RelationshipSemantics] = {
    RelationshipType.RESOLVES_TO: RelationshipSemantics(
        ClusterCategory.INFRASTRUCTURE,
        Strength.LIMITED_ASSOCIATION,
        note="DNS resolution is existence/context, never ownership or maliciousness.",
    ),
    RelationshipType.USES_NAMESERVER: RelationshipSemantics(
        ClusterCategory.INFRASTRUCTURE,
        Strength.CONTEXTUAL_ASSOCIATION,
        Direction.BIDIRECTIONAL,
        hub_prone=True,
        note="Public DNS / common nameservers are shared resources, not common control.",
    ),
    RelationshipType.USES_MAILSERVER: RelationshipSemantics(
        ClusterCategory.INFRASTRUCTURE,
        Strength.CONTEXTUAL_ASSOCIATION,
        Direction.BIDIRECTIONAL,
        hub_prone=True,
        note="Shared email providers are shared resources, not common control.",
    ),
    RelationshipType.ROUTED_VIA_ASN: RelationshipSemantics(
        ClusterCategory.INFRASTRUCTURE,
        Strength.CONTEXTUAL_ASSOCIATION,
        hub_prone=True,
        note="Cloud/CDN ASNs are shared infrastructure, not common control.",
    ),
    RelationshipType.PRESENTS_CERTIFICATE: RelationshipSemantics(
        ClusterCategory.INFRASTRUCTURE,
        Strength.LIMITED_ASSOCIATION,
        hub_prone=True,
        note="Large SAN, wildcard and common issuers do not establish ownership.",
    ),
    RelationshipType.LISTED_IN_CERTIFICATE: RelationshipSemantics(
        ClusterCategory.INFRASTRUCTURE,
        Strength.CONTEXTUAL_ASSOCIATION,
        hub_prone=True,
        note="A SAN listing is not an entity identity or common control.",
    ),
    RelationshipType.SHARES_EXACT_ASSET: RelationshipSemantics(
        ClusterCategory.VISUAL_ASSET,
        Strength.DISTINCTIVE_TECHNICAL_ASSOCIATION,
        Direction.BIDIRECTIONAL,
        support_only=True,
        note="Exact asset match is technical support, not threat attribution.",
    ),
    RelationshipType.SHARES_SIMILAR_ASSET: RelationshipSemantics(
        ClusterCategory.VISUAL_ASSET,
        Strength.LIMITED_ASSOCIATION,
        Direction.BIDIRECTIONAL,
        support_only=True,
        note="Perceptual similarity is supporting evidence only.",
    ),
    RelationshipType.SHARES_FAVICON: RelationshipSemantics(
        ClusterCategory.VISUAL_ASSET,
        Strength.LIMITED_ASSOCIATION,
        Direction.BIDIRECTIONAL,
        hub_prone=True,
        support_only=True,
        note="Generic favicons are common resources, not common control.",
    ),
    RelationshipType.STRUCTURAL_RESEMBLANCE: RelationshipSemantics(
        ClusterCategory.BEHAVIORAL,
        Strength.LIMITED_ASSOCIATION,
        Direction.BIDIRECTIONAL,
        support_only=True,
        note="Framework/DOM/IdP/payment resemblance is supporting context only.",
    ),
    RelationshipType.REDIRECTS_TO: RelationshipSemantics(
        ClusterCategory.BEHAVIORAL,
        Strength.LIMITED_ASSOCIATION,
        support_only=True,
        note="A passive redirect is an association, not a shared operator.",
    ),
    RelationshipType.FORM_REFERENCES_DESTINATION: RelationshipSemantics(
        ClusterCategory.BEHAVIORAL,
        Strength.LIMITED_ASSOCIATION,
        support_only=True,
        note="A form destination is URL-scoped passive behavior only.",
    ),
    RelationshipType.TEMPORALLY_ASSOCIATED: RelationshipSemantics(
        ClusterCategory.BEHAVIORAL,
        Strength.LIMITED_ASSOCIATION,
        Direction.BIDIRECTIONAL,
        support_only=True,
        requires_overlap=True,
        note="Non-overlapping observations do not establish simultaneous co-location.",
    ),
    RelationshipType.DOCUMENTED_RELATIONSHIP: RelationshipSemantics(
        ClusterCategory.INDEPENDENTLY_DOCUMENTED_CAMPAIGN,
        Strength.INDEPENDENTLY_DOCUMENTED_RELATIONSHIP,
        Direction.BIDIRECTIONAL,
        shared_control_forbidden=False,
        note="Requires attributed, independently documented evidence; never an association alone.",
    ),
}


# Explicitly forbidden conclusions. Qualitative labels, not probabilities.
FORBIDDEN_CLAIMS: tuple[str, ...] = (
    "SHARED_IP_IS_NOT_COMMON_CONTROL",
    "SHARED_ASN_IS_NOT_COMMON_CONTROL",
    "CDN_TERMINATION_IS_NOT_OWNERSHIP",
    "SHARED_CERTIFICATE_OR_LARGE_SAN_IS_NOT_OWNERSHIP",
    "COMMON_NAMESERVER_OR_MAILSERVER_IS_NOT_COMMON_CONTROL",
    "GENERIC_FAVICON_OR_FRAMEWORK_IS_NOT_DISTINCTIVE",
    "IDP_PAYMENT_OR_GENERIC_LOGIN_IS_NOT_DISTINCTIVE",
    "TENANT_LOCAL_FREQUENCY_IS_NOT_GLOBAL_RARITY",
    "CLUSTER_SIZE_IS_NOT_IMPACT",
    "MEMBERSHIP_DOES_NOT_INHERIT_A_THREAT_VERDICT",
    "NON_OVERLAPPING_TIME_IS_NOT_CO_LOCATION",
    "TIMEOUT_IS_NOT_AUTHORITATIVE_REMOVAL",
    "UNKNOWN_OWNERSHIP_IS_NOT_UNAUTHORIZED",
    "RESEMBLANCE_IS_NOT_OWNERSHIP_OR_AUTHORIZATION",
    "NO_THREAT_VERDICT_IS_NOT_A_BENIGN_LABEL",
)


def semantics_for(relationship_type: Any) -> RelationshipSemantics:
    value = _enum(RelationshipType, relationship_type, RelationshipType.TEMPORALLY_ASSOCIATED)
    return SEMANTICS[value]


__all__ = [
    "RelationshipType",
    "RelationshipSemantics",
    "SEMANTICS",
    "FORBIDDEN_CLAIMS",
    "semantics_for",
]
