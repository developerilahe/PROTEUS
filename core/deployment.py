"""Production deployment configuration guard.

Called during FastAPI startup when PROTEUS_ENV=production. It fails fast with
sanitized messages; no secret values are included. Development/test runs keep
their existing permissive defaults.
"""
from __future__ import annotations

import os

from auth.config import AuthConfigurationError, AuthSettings


class DeploymentConfigurationError(RuntimeError):
    pass


def _workers() -> str | None:
    for name in ("PROTEUS_WEB_CONCURRENCY", "WEB_CONCURRENCY"):
        raw = os.environ.get(name, "").strip()
        if raw:
            return raw
    return None


# Optional provider opt-ins. Absent flags mean disabled; these flags never turn
# a provider on by themselves — they only permit an explicitly configured
# provider to be checked against its registered production policy below.
_PROVIDER_ENABLE_FLAGS: dict[str, str] = {
    "dnsniffer": "PROTEUS_ENABLE_DNSNIFFER",
    "whoisjson": "PROTEUS_ENABLE_WHOISJSON",
    "ipinfo_lite": "PROTEUS_ENABLE_IPINFO_LITE",
    "whoisfreaks": "PROTEUS_ENABLE_WHOISFREAKS",
    "google_web_risk": "PROTEUS_ENABLE_GOOGLE_WEB_RISK",
    "virustotal": "PROTEUS_ENABLE_VIRUSTOTAL",
    "urlhaus": "PROTEUS_ENABLE_URLHAUS",
    "threatfox": "PROTEUS_ENABLE_THREATFOX",
    "abuseipdb": "PROTEUS_ENABLE_ABUSEIPDB",
    "otx": "PROTEUS_ENABLE_OTX",
    "sslmate": "PROTEUS_ENABLE_SSLMATE",
}
_TRUE_FLAG_VALUES = frozenset({"1", "true", "yes", "on"})

# DIE-07B: progressive collection opt-ins. Additive only — these do not alter
# the existing provider flags or their production validation above. Every flag
# defaults to disabled; a credential on disk never enables a provider by itself.
_PROGRESSIVE_ENABLE_FLAGS: dict[str, str] = {
    "progressive_native": "PROTEUS_ENABLE_PROGRESSIVE_NATIVE",
    "extended_dns": "PROTEUS_ENABLE_EXTENDED_DNS",
    "native_tls": "PROTEUS_ENABLE_NATIVE_TLS",
    "ipinfo": "PROTEUS_ENABLE_IPINFO",
    "whoisjson_whois": "PROTEUS_ENABLE_WHOISJSON_WHOIS",
    "dns_provider": "PROTEUS_ENABLE_DNS_PROVIDER",
    "certificate_fallback": "PROTEUS_ENABLE_CERTIFICATE_FALLBACK",
}
PROVIDER_OWNER_AUTHORIZATION_FLAG = "PROTEUS_PROVIDER_OWNER_AUTHORIZATION"


def _flag_enabled(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAG_VALUES


def provider_production_enabled(provider_id: str) -> bool:
    """Explicit opt-in only; a missing flag never enables a provider."""
    flag = _PROVIDER_ENABLE_FLAGS.get(provider_id.strip().lower())
    return flag is not None and _flag_enabled(flag)


def progressive_flag_enabled(name: str) -> bool:
    """Explicit opt-in only for a progressive collection capability."""
    flag = _PROGRESSIVE_ENABLE_FLAGS.get(name.strip().lower())
    return flag is not None and _flag_enabled(flag)


def progressive_provider_flags() -> dict[str, bool]:
    """Snapshot of the DIE-07B opt-ins; never reads or validates credentials."""
    return {name: _flag_enabled(flag) for name, flag in _PROGRESSIVE_ENABLE_FLAGS.items()}


def _provider_policy_errors() -> list[str]:
    """Reject explicit production opt-ins that the policy registry denies."""
    from core.providers import Environment, Operation, ProviderPolicyRegistry

    registry = ProviderPolicyRegistry()
    errors: list[str] = []
    for provider_id in _PROVIDER_ENABLE_FLAGS:
        if not provider_production_enabled(provider_id):
            continue
        policies = registry.policies_for(provider_id)
        if not policies:
            errors.append(
                f"provider '{provider_id}' has no registered policy for production"
            )
            continue
        for policy in policies:
            decision = registry.permit(
                provider_id,
                policy.capability,
                Operation.COLLECT,
                environment=Environment.PRODUCTION,
            )
            if not decision.allow:
                errors.append(
                    f"provider '{provider_id}' cannot be enabled in production "
                    f"({decision.reason_code.value})"
                )
                break
    return errors


def validate_production_config() -> None:
    """Fail closed when mandatory production security settings are missing."""
    if os.environ.get("PROTEUS_ENV", "development").strip().lower() != "production":
        return

    errors: list[str] = []
    try:
        settings = AuthSettings.from_env()
    except AuthConfigurationError as exc:
        raise DeploymentConfigurationError(str(exc)) from None

    secret = os.environ.get("PROTEUS_RATE_LIMIT_SECRET", "").strip()
    if len(secret) < 16:
        errors.append("PROTEUS_RATE_LIMIT_SECRET must be at least 16 characters")

    if not settings.cookie_secure:
        errors.append("production requires Secure session cookies")
    if not settings.public_base_url.startswith("https://"):
        errors.append("PROTEUS_PUBLIC_BASE_URL must use HTTPS")
    if "localhost" in settings.public_base_url or "127.0.0.1" in settings.public_base_url:
        errors.append("PROTEUS_PUBLIC_BASE_URL must not target localhost")
    if not settings.allowed_origins or any(
        not origin.startswith("https://")
        or "localhost" in origin
        or "127.0.0.1" in origin
        or origin == "*"
        for origin in settings.allowed_origins
    ):
        errors.append("PROTEUS_ALLOWED_ORIGINS must be an explicit HTTPS allowlist")

    from domain_ownership.service import key_issue

    domain_key_issue = key_issue()
    if domain_key_issue:
        errors.append(domain_key_issue)
    fixture = os.environ.get(
        "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE", ""
    ).strip()
    if fixture:
        errors.append("DNS verification fixtures are not allowed in production")

    errors.extend(_provider_policy_errors())

    workers = _workers()
    if workers is not None and workers != "1":
        errors.append("MVP supports exactly one backend worker process")

    if errors:
        raise DeploymentConfigurationError(
            "production configuration invalid: " + "; ".join(errors)
        )
