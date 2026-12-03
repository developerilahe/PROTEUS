from uuid import uuid4
import pytest

from core.experimental.inspection_evidence import EvidenceStore
from core.experimental.inspection_policy import eligibility


def test_artifacts_tenant_integrity_history_and_physical_expiry(tmp_path):
    store = EvidenceStore(tmp_path)
    tenant, other = uuid4(), uuid4()
    first = store.put(tenant, {"requested_url": "https://example.com"}, html="<p>actual</p>",
                      screenshot=b"\x89PNG\r\n\x1a\ncontrol")
    second = store.put(tenant, {}, html="<p>later</p>")
    assert first["id"] != second["id"]
    assert store.artifact(tenant, first["id"], "snapshot.html") == b"<p>actual</p>"
    with pytest.raises(FileNotFoundError):
        store.get(other, first["id"])
    path = tmp_path / str(tenant) / first["id"] / "snapshot.html"
    path.write_text("changed")
    with pytest.raises(ValueError, match="integrity"):
        store.artifact(tenant, first["id"], "snapshot.html")
    assert store.purge(tenant, now=second["expires_at"]+1) == 2
    assert not path.parent.exists()


def test_automatic_selection_requires_every_gate():
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    candidate = dict(canonical_hostname="example.com", observed=True, source="retained-hcd5",
                     investigation_ready=True, resolved_at=now.isoformat(), public_addresses=["8.8.8.8"])
    config = dict(enabled=True, approved_scope=["example.com"], permitted_sources=["retained-hcd5"],
                  isolated_transport_verified=True)
    assert eligibility(candidate, config, remaining=1, now=now) == (True, "ELIGIBLE")
    assert not eligibility(candidate, {}, remaining=1, now=now)[0]
    for key, value in [("observed", False), ("investigation_ready", False), ("source", "hypothesis"),
                       ("public_addresses", ["::1"]), ("public_addresses", ["169.254.169.254"]),
                       ("public_addresses", []), ("canonical_hostname", "other.com")]:
        assert not eligibility({**candidate, key: value}, config, remaining=1, now=now)[0]
    assert not eligibility(candidate, config, fresh=True, remaining=1, now=now)[0]
    assert not eligibility(candidate, config, remaining=0, now=now)[0]
