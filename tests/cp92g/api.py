"""Proposed REST contract for domain ownership management (design only)."""

ENDPOINTS = {
    "GET /api/organizations/{org_id}/domains": {
        "role": "viewer", "csrf": False, "rate_limit": "read-default",
        "response": "OrganizationDomainList", "errors": ["400", "401", "404"],
    },
    "POST /api/organizations/{org_id}/domains": {
        "role": "admin", "csrf": True, "rate_limit": "domain-create-10/h",
        "request": {"domain": "string"}, "response": "OrganizationDomain",
        "errors": ["400", "401", "403", "409", "422", "429"],
    },
    "GET /api/organizations/{org_id}/domains/{domain_id}": {
        "role": "viewer", "csrf": False, "rate_limit": "read-default",
        "response": "OrganizationDomain", "errors": ["401", "404"],
    },
    "POST /api/organizations/{org_id}/domains/{domain_id}/verification-challenges": {
        "role": "admin", "csrf": True, "rate_limit": "challenge-5/domain/h",
        "response": "VerificationChallengeInstructions",
        "errors": ["401", "403", "404", "409", "429"],
    },
    "POST /api/organizations/{org_id}/domains/{domain_id}/verify": {
        "role": "admin", "csrf": True, "rate_limit": "verify-3/challenge",
        "request": {"challenge_id": "uuid"},
        "response": "VerificationResult",
        "errors": ["401", "403", "404", "409", "422", "429"],
    },
    "POST /api/organizations/{org_id}/domains/{domain_id}/revoke": {
        "role": "admin", "csrf": True, "rate_limit": "domain-mutate-10/h",
        "response": "OrganizationDomain", "errors": ["401", "403", "404", "429"],
    },
    "GET /api/organizations/{org_id}/domains/{domain_id}/verification-history": {
        "role": "viewer", "csrf": False, "rate_limit": "read-default",
        "response": "VerificationHistory", "errors": ["401", "404"],
    },
}

RBAC = {
    "view_domains": ("owner", "admin", "member", "viewer"),
    "add_domain": ("owner", "admin"),
    "issue_challenge": ("owner", "admin"),
    "verify_domain": ("owner", "admin"),
    "rotate_challenge": ("owner", "admin"),
    "revoke_domain": ("owner", "admin"),
    "view_history": ("owner", "admin", "member", "viewer"),
}


def contract() -> dict:
    return {
        "schema_version": "cp92g-api-design-1",
        "endpoints": ENDPOINTS,
        "rbac": RBAC,
        "tenant_context": "X-Organization-Id header via existing get_header_tenant_context",
        "authorization": "active membership + tenancy.authz.require_admin for mutations",
        "csrf": "existing CSRF middleware on state-changing requests",
        "idempotency": "verification is idempotent after VERIFIED; no new challenge consumed",
        "audit": "one AuditEvent per action with org, actor, domain, outcome",
        "status": "DESIGN ONLY — no production route created",
    }
