import json
from uuid import uuid4

from core.experimental.inspection_controller import Controller


def test_default_disabled_and_unapproved_scope_never_resolves(tmp_path, monkeypatch):
    import core.experimental.inspection_controller as module
    def forbidden(*args, **kwargs):
        raise AssertionError("unapproved acquisition")
    monkeypatch.setattr(module, "resolve_public", forbidden)
    tenant = str(uuid4())
    controller = Controller(tmp_path)
    run = {"checkpoint": "HCD5", "candidates": [{"canonical_hostname": "example.com"}]}
    assert controller.run(tenant, run, forbidden)["status"] == "DISABLED"
    controller.configure(tenant, True)
    assert controller.run(tenant, run, forbidden)["skipped"][0]["reason"] == "SCOPE_OR_PERMISSION_UNESTABLISHED"
    assert controller.run(str(uuid4()), run, forbidden)["status"] == "DISABLED"


def test_reserved_quota_and_fresh_history_are_durable(tmp_path, monkeypatch):
    import core.experimental.inspection_controller as module
    monkeypatch.setattr(module, "resolve_public", lambda host: ["8.8.8.8"])
    monkeypatch.setattr(module, "fetch_public", lambda *a, **k: {
        "status": 200, "headers": {"content-type": "text/html"}, "body": b"<p>fixture</p>", "bytes": 14})
    (tmp_path/"approved-hcd5-inspection-scope.json").write_text(json.dumps({
        "cohort": "existing-HCD5", "targets": [{"hostname": "example.com",
            "permission": "ordinary-public-viewing", "permission_basis": "test fixture",
            "permitted_sources": ["retained"]}]}))
    tenant = str(uuid4())
    run = {"checkpoint": "HCD5", "candidates": [{"canonical_hostname": "example.com", "observed": True,
            "source_ids": ["retained"], "verification": {"investigation_ready": True}}]}
    controller = Controller(tmp_path)
    controller.configure(tenant, True)
    assert controller.run(tenant, run, lambda acquired: [{"capture": True}])["records"] == [{"capture": True}]
    later = Controller(tmp_path).run(tenant, run, lambda acquired: [])
    assert later["skipped"][0]["reason"] == "QUOTA_FRESHNESS_OR_BUSY"
