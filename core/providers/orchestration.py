"""Default-disabled production seams for conditional provider enrichment.

DIE-07A wires provider adapters into the existing scan/URL evidence path
without activating any external provider. Callers inject these callables into
``DynamicResolver(provider_enricher=...)``; nothing is constructed or called by
default, and a configured credential alone never enables collection.
"""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .ipinfo import (
    IpinfoLiteAdapter,
    IpinfoError,
    RequestBlocked,
    Secret,
    load_api_key as load_ipinfo_key,
)
from .whoisjson import (
    AdapterCapability,
    AdapterError,
    WhoisJsonFallbackAdapter,
    load_api_key as load_whoisjson_key,
)


class IpinfoProviderEnricher:
    """Policy-gated callback producing explicit IP labels for projection.

    Disabled unless both ``enabled`` and a non-empty ``owner_authorization``
    are supplied. A transport can be injected for controlled tests; live
    transport is only constructed when explicitly requested by the owner.
    """

    def __init__(
        self,
        *,
        enabled: bool = False,
        owner_authorization: str | None = None,
        credential_path: str | Path | None = None,
        token: Secret | None = None,
        transport: Any = None,
        enable_live_transport: bool = False,
        environment: str = "production",
        max_addresses: int = 8,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        if not 1 <= max_addresses <= 8:
            raise ValueError("max_addresses must be within the investigation cap")
        self.enabled = enabled
        self.max_addresses = max_addresses
        self._adapter: IpinfoLiteAdapter | None = None
        if enabled:
            # An injected test transport needs no credential read. Live
            # transport loads only IPINFO_TOKEN from the explicit path.
            secret = token
            if secret is None and enable_live_transport:
                secret = load_ipinfo_key(credential_path=credential_path)
            self._adapter = IpinfoLiteAdapter(
                enabled=True,
                token=secret,
                owner_authorization=owner_authorization,
                transport=transport,
                enable_live_transport=enable_live_transport,
                environment=environment,
            )

    def __call__(self, addresses: tuple[str, ...]) -> dict[str, dict[str, Any]]:
        if self._adapter is None:
            return {}
        labels: dict[str, dict[str, Any]] = {}
        for address in tuple(dict.fromkeys(addresses))[: self.max_addresses]:
            try:
                result = self._adapter.fetch(address)
            except (RequestBlocked, IpinfoError):
                # Failed/blocked collection is not evidence and never becomes a
                # negative claim. The native observation remains authoritative.
                continue
            if result.collected:
                labels[address] = result.as_dict()
        return labels

    def safe_report(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "max_addresses": self.max_addresses,
            "adapter": self._adapter.safe_report() if self._adapter else None,
        }


class WhoisJsonFallbackEnricher:
    """Conditional, default-disabled WHOIS fallback for the evidence path."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        credential_path: str | Path | None = None,
        transport: Any = None,
        environment: str = "production",
    ) -> None:
        self.enabled = enabled
        self.adapter: WhoisJsonFallbackAdapter | None = None
        if enabled:
            key = load_whoisjson_key(credential_path=credential_path)
            self.adapter = WhoisJsonFallbackAdapter(
                api_key=key, transport=transport, environment=environment
            )

    def registration_fallback(
        self,
        domain: str,
        *,
        rdap_result: Any = None,
        corroboration_requested: bool = False,
        permitted_investigation: bool = False,
    ) -> Any | None:
        """Return evidence only when the adapter's own policy allows it."""
        if self.adapter is None:
            return None
        try:
            return self.adapter.collect_whois(
                domain,
                rdap_result=rdap_result,
                corroboration_requested=corroboration_requested,
                permitted_investigation=permitted_investigation,
            )
        except AdapterError:
            return None
        except Exception:  # noqa: BLE001 - malformed/blocked provider never fails a scan
            return None


def evidence_operation_allowed(record: Any, operation: str, runtime_mode: str) -> bool:
    """Central downstream gate used by serializers, exports and AI prompts."""
    from .enforcement import DownstreamOperation, enforce_evidence_operation

    try:
        op = DownstreamOperation(operation)
    except ValueError:
        return False
    return bool(enforce_evidence_operation(record, op, runtime_mode=runtime_mode).allow)
