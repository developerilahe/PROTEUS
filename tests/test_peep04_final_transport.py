import pytest
from core.experimental.inspection_transport import resolve_public, fetch_public, PinnedConnection


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "169.254.169.254", "10.1.1.1",
                                   "100.64.0.1", "::ffff:127.0.0.1"])
def test_private_resolution_rejected(address):
    with pytest.raises(ValueError, match="PROHIBITED"):
        resolve_public("example.com", lambda *a, **k: [(2, 1, 6, "", (address, 443))])


def test_public_fetch_connects_to_pinned_numeric_ip_and_closes():
    calls = []
    class Response:
        status = 200
        def getheaders(self): return [("Content-Type", "text/html")]
        def getheader(self, name, default=None): return default
        def read(self, size): return b""
    class Connection:
        def __init__(self, host, port, address, **kwargs): calls.append((host, address))
        def request(self, method, path, headers): assert method == "GET"
        def getresponse(self): return Response()
        def close(self): calls.append("closed")
    result = fetch_public("https://example.com", {"example.com"},
        resolver=lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 443))], connection=Connection)
    assert calls == [("example.com", "8.8.8.8"), "closed"]
    assert result["body"] == b""


def test_scope_rejected_before_dns_or_connection():
    def forbidden(*args, **kwargs):
        pytest.fail("No network resolution should occur")
    with pytest.raises(ValueError, match="PROHIBITED"):
        fetch_public("https://outside.test", {"example.com"}, resolver=forbidden)


@pytest.mark.parametrize("kind,expected", [
    ("redirect", "REDIRECT_BLOCKED"), ("download", "DOWNLOAD_BLOCKED"),
    ("oversize", "TRANSFER_LIMIT"),
])
def test_response_limits_and_redirect_scope(kind, expected):
    class Response:
        status = 302 if kind == "redirect" else 200
        def getheaders(self): return []
        def getheader(self, name, default=None):
            return {"Location": "http://127.0.0.1/secret",
                    "Content-Disposition": "attachment" if kind == "download" else ""}.get(name, default)
        def read(self, size): return b"x"*size
    class Connection:
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): pass
        def getresponse(self): return Response()
        def close(self): pass
    with pytest.raises(ValueError, match=expected):
        fetch_public("https://example.com", {"example.com"}, max_bytes=10,
            resolver=lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 443))], connection=Connection)


def test_header_body_reader_enforces_aggregate_and_flushes():
    from io import BytesIO
    from core.experimental.inspection_transport import _BoundedReader
    stream = _BoundedReader(BytesIO(b"a\n"+b"b"*10), limit=5)
    assert stream.readline() == b"a\n"
    stream.flush()
    with pytest.raises(ValueError, match="TRANSFER_LIMIT"):
        stream.read()
    stream.close()
