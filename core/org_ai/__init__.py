"""DIE-14B organization-scoped AI configuration.

Server-side policy, credential encryption and the fail-closed resolver. No
module in this package performs network I/O or persists a credential in plain
text.
"""
from .config import (
    CredentialStatus,
    OrgAiAction,
    OrgAiConfigError,
    OrgAiDenied,
    OrgAiMode,
    OrgAiPermissionError,
    OrgAiRecord,
    OrgAiStaleVersion,
    OrgAiView,
)
from .permissions import can, require
from .resolver import OrgAiResolver, ResolvedAi

__all__ = [
    "CredentialStatus", "OrgAiAction", "OrgAiConfigError", "OrgAiDenied",
    "OrgAiMode", "OrgAiPermissionError", "OrgAiRecord", "OrgAiStaleVersion",
    "OrgAiView", "can", "require", "OrgAiResolver", "ResolvedAi",
]
