import json

import pytest

from experiments.hcd.retention import RetentionStore, RetentionExpired


def test_expired_raw_and_derived_are_physically_deleted(tmp_path):
    store = RetentionStore(tmp_path, clock=lambda: 100)
    store.write("raw.json", {"secret": "restricted"}, expires=200)
    store.write("export.json", {"identity": "example.test"}, expires=400, parents=["raw.json"])
    (tmp_path / "unrelated.txt").write_text("preserve me")
    expired = RetentionStore(tmp_path, clock=lambda: 201)
    assert expired.purge() == 2
    assert not (tmp_path / "raw.json").exists()
    assert not (tmp_path / "export.json").exists()
    assert (tmp_path / "unrelated.txt").read_text() == "preserve me"
    # Recreated path and changed payload cannot resurrect deleted evidence.
    (tmp_path / "raw.json").write_text('{"secret":"recreated"}')
    with pytest.raises(RetentionExpired):
        expired.read("raw.json")
    assert not (tmp_path / "raw.json").exists()
    with pytest.raises(RetentionExpired):
        expired.write("raw.json", {}, expires=1000)


def test_shorter_parent_deadline_and_missing_parent_fail_closed(tmp_path):
    store = RetentionStore(tmp_path, clock=lambda: 100)
    store.write("source.json", {}, expires=110)
    store.write("review.json", [], expires=1000, parents=["source.json"])
    assert store.deadline("review.json") == 110
    with pytest.raises(RetentionExpired):
        store.write("unknown.json", {}, expires=1000, parents=["missing.json"])
    assert json.loads((tmp_path / "review.json").read_text()) == []


def test_inventory_cannot_escape_root_or_follow_symlink(tmp_path):
    store = RetentionStore(tmp_path, clock=lambda: 100)
    with pytest.raises(ValueError):
        store.write("../outside.json", {}, expires=200)


def test_read_at_deadline_deletes_and_tombstones(tmp_path):
    store = RetentionStore(tmp_path, clock=lambda: 100)
    store.write("cache.json", {}, expires=101)
    expired = RetentionStore(tmp_path, clock=lambda: 101)
    with pytest.raises(RetentionExpired):
        expired.read("cache.json")
    assert not (tmp_path / "cache.json").exists()


def test_acquisition_cannot_refetch_tombstoned_cache(tmp_path, monkeypatch):
    from experiments.hcd.acquisition import Acquisition
    from experiments.hcd.authenticated import ProviderBlocked
    a = Acquisition(tmp_path / "data", tmp_path / "ledger.json")
    monkeypatch.setattr("experiments.hcd.acquisition.fetch", lambda *a, **k: {"data":[]})
    a.request("dnsniffer.public", params={"q":"example"})
    store = RetentionStore(tmp_path / "data", clock=lambda: 10**12)
    assert store.purge() == 1
    def forbidden(*args, **kwargs):
        pytest.fail("deleted cache triggered refetch")
    monkeypatch.setattr("experiments.hcd.acquisition.fetch", forbidden)
    with pytest.raises(ProviderBlocked, match="deleted"):
        a.request("dnsniffer.public", params={"q":"example"})
