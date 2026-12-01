from tests import test_cp51_database_foundation as foundation
from tests.test_cp51_database_foundation import migrated, client, clean_db  # noqa: F401
from tests.test_persistence import _headers, _login

pytestmark = foundation.pytestmark


def test_integrations_require_tenant_csrf_and_explicit_activation(client, monkeypatch):
    user = client.portal.call(foundation._create_user, "die15-owner@example.com")
    org = client.portal.call(foundation._personal_org, user)
    path = f"/api/organizations/{org}/integrations"
    assert client.get(path).status_code == 401
    csrf, _ = _login(client, "die15-owner@example.com")
    headers = _headers(csrf, str(org))
    body = {"kind": "webhook", "destination": "https://soc.example/events",
            "event_types": ["monitoring.observation"]}
    assert client.post(path, json=body, headers={**headers, "X-CSRF-Token": "bad"}).status_code == 403
    created = client.post(path, json=body, headers=headers)
    assert created.status_code == 200, created.text
    item = created.json()
    assert not item["enabled"]
    target = f"{path}/{item['id']}"
    assert client.patch(target, headers=headers, json={
        "version": 1, "enabled": True, "authorized": True}).status_code == 409
    monkeypatch.setenv("PROTEUS_ORG_AI_KEYS", '{"v1":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}')
    monkeypatch.setenv("PROTEUS_ORG_AI_ACTIVE_KEY_ID", "v1")
    secret = "test-only-secret-never-send-externally"
    assert client.post(target + "/credential", headers=headers,
                       json={"version": 1, "secret": secret}).status_code == 200
    result = client.get(path, headers=headers)
    assert secret not in result.text
    assert result.json()["items"][0]["credential_configured"]
    assert client.patch(target, headers=headers, json={
        "version": 2, "enabled": True, "authorized": True}).status_code == 200
    assert client.delete(target + "/credential?version=3", headers=headers).status_code == 200
    assert not client.get(path, headers=headers).json()["items"][0]["enabled"]
    other = client.portal.call(foundation._create_user, "die15-other@example.com")
    other_org = client.portal.call(foundation._personal_org, other)
    assert client.get(f"/api/organizations/{other_org}/integrations", headers=headers).status_code == 404
