"""Fail-closed selection; live authorization is never inferred from resemblance."""
import ipaddress
from datetime import datetime, timezone

from core.identity import parse_domain_identity, ValidationStatus
from core.inspection.network import is_prohibited_address


def eligibility(candidate, configuration, *, now=None, fresh=False, remaining=0):
    now = datetime.now(timezone.utc) if now is None else now
    if configuration.get("enabled") is not True:
        return False, "DISABLED"
    identity = parse_domain_identity(candidate.get("canonical_hostname", ""))
    if identity.validation != ValidationStatus.VALID or not identity.registrable_domain:
        return False, "INVALID_HOSTNAME"
    host = identity.canonical_hostname
    if host != candidate.get("canonical_hostname"):
        return False, "NONCANONICAL_HOSTNAME"
    if host not in configuration.get("approved_scope", []):
        return False, "OUTSIDE_APPROVED_SCOPE"
    if not candidate.get("observed") or candidate.get("source") not in configuration.get("permitted_sources", []):
        return False, "UNQUALIFIED_PROVENANCE"
    if candidate.get("investigation_ready") is not True:
        return False, "INSUFFICIENT_RELEVANCE"
    try:
        age = (now-datetime.fromisoformat(candidate["resolved_at"].replace("Z", "+00:00"))).total_seconds()
        addresses = candidate["public_addresses"]
        if not 0 <= age <= 3600 or not addresses or any(is_prohibited_address(ipaddress.ip_address(a)) for a in addresses):
            return False, "PUBLIC_RESOLUTION_REQUIRED"
    except (ValueError, KeyError, TypeError):
        return False, "PUBLIC_RESOLUTION_REQUIRED"
    if fresh:
        return False, "FRESH_INSPECTION_EXISTS"
    if remaining <= 0:
        return False, "QUOTA_EXHAUSTED"
    if configuration.get("isolated_transport_verified") is not True:
        return False, "ISOLATED_TRANSPORT_UNAVAILABLE"
    return True, "ELIGIBLE"
