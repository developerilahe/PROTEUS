"""Single fail-closed resolver for organization-scoped AI provider selection.

There is no fallback: a disabled, unauthorized, malformed or undecryptable
configuration denies the request before any provider callable is reached.
"""
from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field
from typing import Any

from core.ai_config import is_approved_model, is_supported_provider

from .config import CredentialStatus, OrgAiDenied, OrgAiMode
from .crypto import CredentialCrypto, CredentialIntegrityError, CredentialKeyConfigError


@dataclass(frozen=True)
class ResolvedAi:
    mode: str
    provider_id: str
    model_id: str
    config_version: int
    credential_ref: str | None
    funding: str
    credential: str | None = field(repr=False, default=None)

    def __repr__(self) -> str:  # pragma: no cover - defence in depth
        return (
            f"ResolvedAi(mode={self.mode!r}, provider_id={self.provider_id!r}, "
            f"model_id={self.model_id!r}, config_version={self.config_version}, "
            f"funding={self.funding!r})"
        )

    def safe_metadata(self) -> dict[str, Any]:
        """Non-secret usage metadata only; no credential or key material."""
        return {
            "provider": self.provider_id,
            "model": self.model_id,
            "mode": self.mode,
            "config_version": self.config_version,
            "funding": self.funding,
        }


class OrgAiResolver:
    """Resolve the only permitted provider/model/credential for one organization."""

    def __init__(
        self,
        *,
        store: Any = None,
        crypto: CredentialCrypto | None = None,
        managed_key_probe: Any = None,
    ) -> None:
        self._store = store
        self._crypto = crypto
        self._probe = managed_key_probe or self._default_managed_probe

    @staticmethod
    def _default_managed_probe(provider_id: str) -> bool:
        # Presence only; the value stays in the provider transport, never here.
        if provider_id == "gemini":
            return bool(os.environ.get("GEMINI_API_KEY", "").strip())
        return False

    async def resolve(
        self,
        org_id: uuid.UUID | str,
        *,
        db: Any,
        actor_id: uuid.UUID | str | None,
        store: Any = None,
    ) -> ResolvedAi:
        if db is None or actor_id is None:
            raise OrgAiDenied("missing_request_context")
        source = store or self._store
        if source is None:
            raise OrgAiDenied("missing_configuration_store")
        org = uuid.UUID(str(org_id))
        actor = uuid.UUID(str(actor_id))
        role, record = await source.resolve_snapshot(org, actor)
        if role is None:
            raise OrgAiDenied("inactive_membership")
        if record is None or record.mode == OrgAiMode.DISABLED.value:
            raise OrgAiDenied("organization_ai_disabled")
        if not record.external_ai_authorized:
            raise OrgAiDenied("external_ai_not_authorized")
        provider_id = record.provider_id or ""
        model_id = record.model_id or ""
        if not is_supported_provider(provider_id):
            raise OrgAiDenied("unsupported_provider")
        if not is_approved_model(model_id):
            raise OrgAiDenied("unapproved_model")

        if record.mode == OrgAiMode.MANAGED.value:
            # Possession of a platform key is not authorization to spend on
            # behalf of a tenant. Managed inference requires an explicit
            # server-side opt-in in addition to the organization setting.
            if os.environ.get("PROTEUS_ORG_AI_MANAGED_ENABLED", "").strip().lower() != "true":
                raise OrgAiDenied("managed_access_disabled")
            if not self._probe(provider_id):
                raise OrgAiDenied("managed_credential_unavailable")
            return ResolvedAi(
                mode=record.mode, provider_id=provider_id, model_id=model_id,
                config_version=record.version, credential_ref=None,
                funding="managed",
            )

        if record.mode != OrgAiMode.BYOK.value:
            raise OrgAiDenied("unsupported_mode")
        if record.credential_status != CredentialStatus.ACTIVE.value:
            raise OrgAiDenied("organization_credential_inactive")
        if not record.credential_ref:
            raise OrgAiDenied("organization_credential_inactive")
        crypto = self._crypto
        if crypto is None:
            try:
                crypto = CredentialCrypto.from_env()
            except CredentialKeyConfigError as exc:
                raise OrgAiDenied("credential_keyring_unavailable") from exc
        try:
            credential = crypto.decrypt(
                organization_id=org, provider_id=provider_id,
                credential_ref=record.credential_ref,
                nonce=record.credential_nonce,
                ciphertext=record.credential_ciphertext,
                key_id=record.credential_key_id,
            )
        except (CredentialIntegrityError, CredentialKeyConfigError) as exc:
            raise OrgAiDenied("credential_invalid") from exc
        return ResolvedAi(
            mode=record.mode, provider_id=provider_id, model_id=model_id,
            config_version=record.version, credential_ref=record.credential_ref,
            funding="org_byok", credential=credential,
        )
