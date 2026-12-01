import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.org_ai.routes import _authorized_org, _settings_input


def test_settings_path_is_bound_to_authenticated_organization():
    org = uuid.uuid4()
    tenant = SimpleNamespace(organization=SimpleNamespace(id=org), role="owner")
    assert _authorized_org(org, tenant, "configure") == org
    with pytest.raises(HTTPException) as exc:
        _authorized_org(uuid.uuid4(), tenant, "configure")
    assert exc.value.status_code == 404
    tenant.role = "viewer"
    with pytest.raises(HTTPException) as exc:
        _authorized_org(org, tenant, "configure")
    assert exc.value.status_code == 403


def test_settings_reject_unapproved_provider_and_model():
    with pytest.raises(HTTPException) as exc:
        _settings_input("BYOK", "other", "gemini-4-hydrogen")
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException):
        _settings_input("BYOK", "gemini", "unapproved")
    assert _settings_input("DISABLED", None, None) == ("DISABLED", None, None)
