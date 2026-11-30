"""DIE-14 role permissions. Existing tenant roles only; no new role is invented."""
from __future__ import annotations

from .models import CaseAction, CasePermissionError

# owner/admin may do everything; members work cases but cannot archive;
# viewers may read only. These are explicit per-action grants, never a
# substring/level comparison.
_ACTIONS: dict[str, frozenset[CaseAction]] = {
    "owner": frozenset(CaseAction),
    "admin": frozenset(CaseAction),
    "member": frozenset({
        CaseAction.READ, CaseAction.CREATE, CaseAction.ASSIGN,
        CaseAction.COMMENT, CaseAction.LINK, CaseAction.TRANSITION,
        CaseAction.DISPOSITION,
    }),
    "viewer": frozenset({CaseAction.READ}),
}


def allowed_actions(role: str | None) -> frozenset[CaseAction]:
    return _ACTIONS.get(str(role or "").strip().lower(), frozenset())


def can(role: str | None, action: CaseAction | str) -> bool:
    try:
        value = action if isinstance(action, CaseAction) else CaseAction(str(action))
    except ValueError:
        return False
    return value in allowed_actions(role)


def require(role: str | None, action: CaseAction | str) -> None:
    if not can(role, action):
        raise CasePermissionError(
            f"role cannot {action if isinstance(action, str) else action.value} a case"
        )
