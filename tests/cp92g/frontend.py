"""Proposed Domain Management frontend component/state specification."""

COMPONENTS = {
    "DomainList": ["domain", "ownership_status", "verification_method",
                   "last_verified", "verification_expiry", "actions"],
    "AddDomainDialog": ["domain_input", "validation_message", "submit"],
    "VerificationInstructions": ["txt_type", "txt_host", "txt_value",
                                 "copy_buttons", "expiry", "verify_button",
                                 "regenerate_button"],
    "VerificationResult": ["verified", "pending_propagation", "expired_challenge",
                           "dns_unavailable", "incorrect_txt", "ownership_conflict"],
}

STATES = (
    "loading", "added_pending", "challenge_issued", "awaiting_dns",
    "verifying", "verified", "propagation_pending", "dns_unavailable",
    "incorrect_txt", "expired", "conflict", "revoked",
)

UX_RULES = (
    "No success state before backend confirmation",
    "Propagation delay is not presented as a security failure",
    "Accessible status indicators with text, not colour alone",
    "Copy buttons for TXT host and value",
    "Loading and retry states on verify and regenerate",
    "Responsive layout for DNS-provider instructions",
    "Never render another tenant's challenge",
)


def specification() -> dict:
    return {
        "schema_version": "cp92g-frontend-design-1",
        "components": COMPONENTS,
        "states": STATES,
        "ux_rules": UX_RULES,
        "status": "DESIGN ONLY — no production frontend changed",
    }
