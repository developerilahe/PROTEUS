"""Explicit DIE-14B role matrix. No role hierarchy or substring comparison."""
from __future__ import annotations

from .config import OrgAiAction, OrgAiPermissionError

_ACTIONS: dict[str, frozenset[OrgAiAction]] = {
    "owner": frozenset(OrgAiAction),
    "admin": frozenset({
        OrgAiAction.READ, OrgAiAction.CONFIGURE, OrgAiAction.SET_CREDENTIAL,
        OrgAiAction.ROTATE_CREDENTIAL, OrgAiAction.REVOKE_CREDENTIAL,
    }),
    "member": frozenset({OrgAiAction.READ}),
    "viewer": frozenset({OrgAiAction.READ}),
}


def allowed_actions(role: str | None) -> frozenset[OrgAiAction]:
    return _ACTIONS.get(str(role or "").strip().lower(), frozenset())


def can(role: str | None, action: OrgAiAction | str) -> bool:
    try:
        value = action if isinstance(action, OrgAiAction) else OrgAiAction(str(action))
    except ValueError:
        return False
    return value in allowed_actions(role)


def require(role: str | None, action: OrgAiAction | str) -> None:
    if not can(role, action):
        raise OrgAiPermissionError(
            action if isinstance(action, str) else action.value
        )
