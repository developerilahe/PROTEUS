import gzip
import hashlib
import json
import sqlite3
from contextlib import closing

import pytest
from core.discovery.public_datasets.acquisition import acquire
from core.discovery.public_datasets.search import match, search
from core.discovery.public_datasets.snapshots import build, compare, records
from core.discovery.public_datasets.sources import SOURCES


def fixture(tmp_path, name, text, source="cert-polska"):
    raw = tmp_path / f"{name}.txt"
    raw.write_text(text, encoding="utf-8")
    snapshot = tmp_path / f"{name}.sqlite"
    meta = {"source": source, "url": SOURCES[source][0], "acquired_at": "synthetic",
            "snapshot_date": None, "sha256": hashlib.sha256(raw.read_bytes()).hexdigest()}
    result = build(source, raw, snapshot, meta)
    return snapshot, result


def test_normalization_duplicates_idna_and_psl(tmp_path):
    path, meta = fixture(tmp_path, "old", "Login.Example.CO.UK.\nlogin.example.co.uk\nbücher.de\nbad host\n")
    assert (meta["rows"], meta["unique"], meta["duplicates"], meta["invalid"]) == (4, 2, 1, 1)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT host,registered FROM domains ORDER BY host").fetchall() == [
            ("login.example.co.uk", "example.co.uk"), ("xn--bcher-kva.de", "xn--bcher-kva.de")]


def test_brand_results_exclude_legitimate_and_preserve_provenance(tmp_path):
    path, meta = fixture(tmp_path, "old", "login.paypal.com\npaypal-login.net\npaypalhelp.org\nunrelated.com\n")
    found = search(path, None, "paypal.com", (), limit=1)
    assert found["searched"] == 4 and found["matches"] == 2
    assert found["results"][0]["observed_domain"] == "paypal-login.net"
    assert found["results"][0]["provenance"]["sha256"] == meta["sha256"]
    assert found["results"][0]["verification_status"] == "unverified"


@pytest.mark.parametrize(("label", "expected"), [
    ("abb-bank", "short_brand_with_context"), ("abb", "exact_label"),
    ("rabbit", None), ("abbacus", None), ("ab-bank", None)
])
def test_short_brand(label, expected):
    found = match(label, "abb", 82)
    assert (found[0] if found else None) == expected


def test_snapshot_membership(tmp_path):
    previous, _ = fixture(tmp_path, "old", "previous.org\nsame.org\n")
    current, _ = fixture(tmp_path, "new", "paypal-login.net\nsame.org\n")
    report = compare(previous, current, 1, "paypal")
    assert report["added"]["examples"] == ["paypal-login.net"]
    assert report["removed"]["examples"] == ["previous.org"]
    assert report["unchanged"]["count"] == 1
    assert report["new_brand_candidates"]["count"] == 1
    with pytest.raises(FileNotFoundError):
        compare(tmp_path / "missing.sqlite", current, 1, None)


def test_gzip_and_expanded_limit(tmp_path, monkeypatch):
    path = tmp_path / "input.gz"
    path.write_bytes(gzip.compress(b"example.com\n"))
    counts = {"expanded_bytes": 0}
    assert list(records(path, "cert-polska", counts)) == ["example.com"]
    monkeypatch.setattr("core.discovery.public_datasets.snapshots.MAX_EXPANDED", 4)
    with pytest.raises(ValueError, match="expanded-byte"):
        list(records(path, "cert-polska", {"expanded_bytes": 0}))


def test_failed_integrity_keeps_existing_output(tmp_path):
    path, _ = fixture(tmp_path, "old", "example.com\n")
    raw = tmp_path / "old.txt"
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="SHA-256"):
        build("cert-polska", raw, path, {"source": "cert-polska", "url": SOURCES["cert-polska"][0], "acquired_at": "synthetic"})
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before


def test_untrusted_url_is_parsed_without_fetch(tmp_path):
    path, meta = fixture(tmp_path, "old", "https://example.org/login\nhttps://[malformed\n")
    assert meta["invalid"] == 1
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT host FROM domains").fetchone()[0] == "example.org"



class FakeResponse:
    status = 200

    def __init__(self, content=b"example.com\n", status=200):
        self.content = content
        self.status = status

    def getheader(self, name, default=None):
        return default

    def read1(self, count):
        chunk, self.content = self.content[:count], self.content[count:]
        return chunk

    def close(self):
        pass


def fake_provider(monkeypatch, responses, address="8.8.8.8"):
    from core.discovery.public_datasets import acquisition as module

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def close(self):
            pass

        def request(self, method, path, headers):
            assert method == "GET" and path == "/domains/v2/domains.txt"

        def getresponse(self):
            response = next(responses)
            if isinstance(response, Exception):
                raise response
            return response

    monkeypatch.setattr(module.http.client, "HTTPSConnection", Connection)
    monkeypatch.setattr(module, "validated_addresses", lambda _: [(2, address, address)])
    monkeypatch.setattr(module.time, "sleep", lambda _: None)


def test_acquisition_success_and_local_refresh_limit(tmp_path, monkeypatch):
    fake_provider(monkeypatch, iter([FakeResponse()]))
    raw = tmp_path / "feed.txt"
    result = acquire("cert-polska", raw)
    assert result["sha256"] == hashlib.sha256(raw.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="refresh"):
        acquire("cert-polska", raw)


@pytest.mark.parametrize(("response", "message"), [
    (FakeResponse(status=301), "HTTP 301"),
    (FakeResponse(status=429), "rate limit"),
    (FakeResponse(status=403), "HTTP 403"),
    (FakeResponse(content=b"abcd"), "byte limit"),
])
def test_provider_rejections_do_not_publish(tmp_path, monkeypatch, response, message):
    monkeypatch.setitem(SOURCES, "cert-polska", (SOURCES["cert-polska"][0], 3, 300))
    fake_provider(monkeypatch, iter([response]))
    raw = tmp_path / "feed.txt"
    with pytest.raises(ValueError, match=message):
        acquire("cert-polska", raw)
    assert not list(tmp_path.iterdir())


def test_retry_only_once_and_reject_private_address(tmp_path, monkeypatch):
    fake_provider(monkeypatch, iter([TimeoutError(), FakeResponse()]))
    acquire("cert-polska", tmp_path / "feed.txt")
    fake_provider(monkeypatch, iter(()), address="127.0.0.1")
    with pytest.raises(ValueError, match="address policy"):
        acquire("cert-polska", tmp_path / "blocked.txt")



@pytest.mark.parametrize("value", ["http://example.com/feed","https://user:pass@example.com/feed",
                                   "https://example.com:8443/feed", "https://example.com/feed?secret=x"])
def test_unsafe_url_rejected_before_dns(tmp_path, monkeypatch, value):
    from core.discovery.public_datasets import acquisition
    monkeypatch.setitem(SOURCES, "cert-polska", (value, 16, 300))
    monkeypatch.setattr(acquisition, "validated_addresses", lambda _: pytest.fail("DNS was contacted"))
    with pytest.raises(ValueError, match="Unsafe"):
        acquire("cert-polska", tmp_path / "sample")


def test_scope_mismatch_and_brand_validation(tmp_path):
    old, _ = fixture(tmp_path, "older", "paypal-login.net\n")
    new, _ = fixture(tmp_path, "newer", "example.org\n")
    with pytest.raises(ValueError, match="brand"):
        compare(old, new, 3, "invalid/brand")
    with closing(sqlite3.connect(new)) as db:
        meta = json.loads(db.execute("SELECT document FROM metadata").fetchone()[0])
        db.execute("UPDATE metadata SET document=?", (json.dumps({**meta, "scope": "different"}),))
        db.commit()
    with pytest.raises(ValueError, match="different sources"):
        compare(old, new, 3, None)


def test_url_userinfo_is_not_in_evidence(tmp_path):
    path, _ = fixture(tmp_path, "private", "https://user:secret@paypal-login.net/path?token=private\n")
    result = search(path, "paypal", None, ())
    assert result["results"][0]["original_hostname"] == "paypal-login.net"
    assert "secret" not in json.dumps(result)


def test_tld_variation_and_unicode_similarity(tmp_path):
    path, _ = fixture(tmp_path, "lookalikes", "paypal.de\npаypal.net\n")
    found = search(path, None, "paypal.com", ())
    assert {entry["match_type"] for entry in found["results"]} == {"tld_variation", "unicode_skeleton"}


def test_streaming_build_and_limit(tmp_path):
    path, meta = fixture(tmp_path, "large", "".join(
        f"paypal-login-{i}.example.net\n" for i in range(10_000)))
    assert meta["unique"] == 10_000
    result = search(path, "example", None, (), limit=3)
    assert result["matches"] == 10_000 and len(result["results"]) == 3




def test_cli_validates_output_collision_before_acquiring(tmp_path, monkeypatch, capsys):
    import sys
    from core.discovery.public_datasets import __main__ as cli
    path = str(tmp_path / "same.txt")
    monkeypatch.setattr(sys, "argv", ["public-datasets", "acquire", "--source", "cert-polska",
                                     "--raw", path, "--snapshot", path])
    monkeypatch.setattr(cli, "acquire", lambda *args: pytest.fail("Download was attempted"))
    with pytest.raises(SystemExit) as failure:
        cli.main()
    assert failure.value.code == 1
    assert "separate paths" in capsys.readouterr().err


def test_majestic_does_not_retry_within_provider_interval(tmp_path, monkeypatch):
    from core.discovery.public_datasets import acquisition
    calls = []

    def timeout(*args):
        calls.append(args)
        raise TimeoutError("test timeout")

    monkeypatch.setattr(acquisition, "_acquire_once", timeout)
    with pytest.raises(TimeoutError):
        acquire("majestic", tmp_path / "sample")
    assert len(calls) == 1


def test_import_drops_unrecognized_sidecar_fields(tmp_path):
    snapshot, meta = fixture(tmp_path, "source", "paypal-login.net\n")
    result = build("cert-polska", tmp_path / "source.txt", snapshot,
                   {**meta, "unrelated": "private-test-value"})
    assert "unrelated" not in result
    assert "private-test-value" not in json.dumps(search(snapshot, "paypal", None, ()))


def test_invalid_exclusion_fails_closed(tmp_path):
    snapshot, _ = fixture(tmp_path, "valid", "paypal-login.net\n")
    with pytest.raises(ValueError, match="Invalid exclusion"):
        search(snapshot, "paypal", None, ("not/a/domain",))



def test_elapsed_download_deadline_leaves_no_artifacts(tmp_path, monkeypatch):
    from core.discovery.public_datasets import acquisition
    fake_provider(monkeypatch, iter([FakeResponse(), FakeResponse()]))
    clock = iter([0.0, 1.0, 61.0, 62.0, 63.0, 124.0])
    monkeypatch.setattr(acquisition.time, "monotonic", lambda: next(clock))
    with pytest.raises(TimeoutError, match="deadline"):
        acquire("cert-polska", tmp_path / "timed-out")
    assert not list(tmp_path.iterdir())
