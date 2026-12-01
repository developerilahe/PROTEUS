"""Default-disabled production seams for conditional provider enrichment.

DIE-07A wires provider adapters into the existing scan/URL evidence path
without activating any external provider. Callers inject these callables into
``DynamicResolver(provider_enricher=...)``; nothing is constructed or called by
default, and a configured credential alone never enables collection.

DIE-07B adds the durable accounting backend and the nine-condition activation
gate to these production seams. Controlled tests that inject a transport remain
inert by default; a live transport requires every gate condition to pass.
"""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .ipinfo import (
    ACCOUNTING_AVAILABLE,
    ACTIVATION_CONDITIONS,
    ActivationDecision,
    IpinfoLiteAdapter,
    IpinfoError,
    RequestBlocked,
    Secret,
    evaluate_activation,
    validate_public_ip,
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
    transport is only constructed when explicitly requested by the owner and
    the full DIE-07B activation gate passes.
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
        runtime_mode: Any = None,
        accountant: Any | None = None,
        database_url: str | None = None,
        organization_id: str | None = None,
        investigation_id: str | None = None,
        account_request_ceiling: int | None = None,
        secure_transport: bool | None = None,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        if not 1 <= max_addresses <= 8:
            raise ValueError("max_addresses must be within the investigation cap")
        self.enabled = enabled
        self.max_addresses = max_addresses
        self._owner_authorization = owner_authorization
        self._token = token
        self._enable_live_transport = bool(enable_live_transport)
        self._denials: list[dict[str, str]] = []
        self._adapter: IpinfoLiteAdapter | None = None
        if enabled:
            # An injected test transport needs no credential read. Live
            # transport loads only IPINFO_TOKEN from the explicit path.
            secret = token
            if secret is None and enable_live_transport:
                secret = load_ipinfo_key(credential_path=credential_path)
            adapter_kwargs: dict[str, Any] = {}
            if account_request_ceiling is not None:
                adapter_kwargs["account_request_ceiling"] = account_request_ceiling
            gate_required = enable_live_transport or runtime_mode is not None
            self._adapter = IpinfoLiteAdapter(
                enabled=True,
                token=secret,
                owner_authorization=owner_authorization,
                transport=transport,
                enable_live_transport=enable_live_transport,
                environment=environment,
                runtime_mode=runtime_mode,
                accountant=accountant,
                database_url=database_url,
                organization_id=organization_id,
                investigation_id=investigation_id,
                require_activation_gate=gate_required,
                secure_transport=secure_transport,
                **adapter_kwargs,
            )

    def _gate(self, address: str) -> ActivationDecision:
        """Evaluate the nine conditions for one target before any request."""
        adapter = self._adapter
        assert adapter is not None
        if not adapter._activation_gate_required:
            return ActivationDecision(True, "ALLOWED")
        adapter._prune_window(adapter._clock())
        try:
            scope_ok = bool(validate_public_ip(address))
        except (RequestBlocked, ValueError):
            scope_ok = False
        return evaluate_activation(
            capability_enabled=self.enabled,
            runtime_classification=adapter._runtime_classification,
            policy_verified=adapter._policy.allowed,
            owner_authorized=isinstance(self._owner_authorization, str)
            and bool(self._owner_authorization.strip()),
            credential_valid=isinstance(self._token, Secret),
            durable_backend_available=ACCOUNTING_AVAILABLE and adapter._accounting.durable,
            request_budget_available=adapter._used < adapter._max_scan
            and len(adapter._window) < adapter._minute_cap,
            target_scope_permitted=scope_ok,
            secure_transport=adapter._secure_transport,
            verified_conditions=ACTIVATION_CONDITIONS,
        )

    def __call__(self, addresses: tuple[str, ...]) -> dict[str, dict[str, Any]]:
        if self._adapter is None:
            return {}
        labels: dict[str, dict[str, Any]] = {}
        for address in tuple(dict.fromkeys(addresses))[: self.max_addresses]:
            decision = self._gate(address)
            if not decision.allowed:
                self._denials.append({"address": address, "reason": decision.reason_code})
                continue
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
            "activation_gate_conditions": list(ACTIVATION_CONDITIONS),
            "activation_denials": list(self._denials),
            "adapter": self._adapter.safe_report() if self._adapter else None,
        }

    def close(self) -> None:
        if self._adapter is not None:
            self._adapter.close()


class WhoisJsonFallbackEnricher:
    """Conditional, default-disabled WHOIS fallback for the evidence path."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        credential_path: str | Path | None = None,
        transport: Any = None,
        environment: str = "production",
        owner_authorization: str | None = None,
        runtime_mode: Any = None,
        accountant: Any | None = None,
        database_url: str | None = None,
        organization_id: str | None = None,
        investigation_id: str | None = None,
        account_request_ceiling: int | None = None,
        secure_transport: bool | None = None,
        enable_live_transport: bool = False,
    ) -> None:
        self.enabled = enabled
        self._owner_authorization = owner_authorization
        self._enable_live_transport = bool(enable_live_transport)
        self._denials: list[dict[str, str]] = []
        self.adapter: WhoisJsonFallbackAdapter | None = None
        if enabled:
            key = load_whoisjson_key(credential_path=credential_path)
            adapter_kwargs: dict[str, Any] = {}
            if account_request_ceiling is not None:
                adapter_kwargs["account_request_ceiling"] = account_request_ceiling
            gate_required = enable_live_transport or runtime_mode is not None
            self.adapter = WhoisJsonFallbackAdapter(
                api_key=key, transport=transport, environment=environment,
                owner_authorization=owner_authorization, runtime_mode=runtime_mode,
                accountant=accountant, database_url=database_url,
                organization_id=organization_id, investigation_id=investigation_id,
                enable_whois_fallback=True,
                allow_live_transport=enable_live_transport,
                durable_quota_confirmed=ACCOUNTING_AVAILABLE,
                require_activation_gate=gate_required,
                secure_transport=secure_transport,
                **adapter_kwargs,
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
        if self.adapter._activation_gate_required:
            decision = self.adapter._evaluate_activation(
                AdapterCapability.WHOIS_FALLBACK, domain
            )
            if not decision.allowed:
                self._denials.append({"domain": domain, "reason": decision.reason_code})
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

    def safe_report(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "activation_gate_conditions": list(ACTIVATION_CONDITIONS),
            "activation_denials": list(self._denials),
            "adapter": self.adapter.safe_report() if self.adapter else None,
        }

    def close(self) -> None:
        if self.adapter is not None:
            self.adapter.close()


def evidence_operation_allowed(record: Any, operation: str, runtime_mode: str) -> bool:
    """Central downstream gate used by serializers, exports and AI prompts."""
    from .enforcement import DownstreamOperation, enforce_evidence_operation

    try:
        op = DownstreamOperation(operation)
    except ValueError:
        return False
    return bool(enforce_evidence_operation(record, op, runtime_mode=runtime_mode).allow)
