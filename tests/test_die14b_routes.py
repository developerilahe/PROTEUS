"""Organization AI authenticated route checks on disposable PostgreSQL only."""
import uuid

import pytest

from tests import test_cp51_database_foundation as foundation
from tests.test_cp51_database_foundation import migrated, client, clean_db  # noqa: F401
from tests.test_persistence import _headers, _login

pytestmark = foundation.pytestmark


def test_settings_and_credential_auth_version_and_secret_readback(client, monkeypatch):
    user = client.portal.call(foundation._create_user, "die14b-route-owner@example.com")
    org = client.portal.call(foundation._personal_org, user)
    path = f"/api/organizations/{org}/ai"
    assert client.get(f"{path}/settings").status_code == 401
    csrf, _ = _login(client, "die14b-route-owner@example.com")
    headers = _headers(csrf, str(org))
    other = client.portal.call(foundation._create_user, "die14b-route-other@example.com")
    other_org = client.portal.call(foundation._personal_org, other)
    assert client.get(f"/api/organizations/{other_org}/ai/settings", headers=headers).status_code == 404
    initial = client.get(f"{path}/settings", headers=headers)
    assert initial.status_code == 200 and initial.json()["mode"] == "DISABLED"
    assert initial.json()["version"] == 0
    enabled = client.patch(f"{path}/settings", headers=headers, json={
        "mode": "BYOK", "provider": "gemini", "model": "gemini-4-hydrogen",
        "external_ai_authorized": True, "version": 0,
    })
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["version"] == 1
    assert client.patch(f"{path}/settings", headers=headers, json={
        "mode": "DISABLED", "external_ai_authorized": False, "version": 0,
    }).status_code == 409
    assert client.post(f"{path}/credential", headers={
        **headers, "X-CSRF-Token": "wrong",
    }, json={"provider": "gemini", "api_key": "fake-credential", "version": 1}).status_code == 403
    monkeypatch.setenv("PROTEUS_ORG_AI_KEYS", __import__("json").dumps({
        "v1": __import__("base64").urlsafe_b64encode(b"a" * 32).decode(),
    }))
    monkeypatch.setenv("PROTEUS_ORG_AI_ACTIVE_KEY_ID", "v1")
    fake = "fake-opaque-credential-not-for-provider"
    credential = client.post(f"{path}/credential", headers=headers, json={
        "provider": "gemini", "api_key": fake, "version": 1,
    })
    assert credential.status_code == 200, credential.text
    assert credential.json()["version"] == 2
    assert credential.json()["credential_configured"] is True
    assert fake not in credential.text
    assert fake not in client.get(f"{path}/settings", headers=headers).text
    assert client.delete(f"{path}/credential?version=1", headers=headers).status_code == 409
    revoked = client.delete(f"{path}/credential?version=2", headers=headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["credential_configured"] is False
