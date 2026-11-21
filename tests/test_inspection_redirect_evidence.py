"""Stage 3 remediation: redirect and meta-refresh evidence (DEFECT-3-002/005/006)."""
from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest
import pytest_asyncio

import core.inspection.browser as browser_module
from core.inspection.browser import BrowserService, InspectionError
from core.inspection.models import InspectionConfig

FINAL = b"<html><head><title>Final Destination</title></head><body>final</body></html>"
META = (b"<html><head><title>Meta Source</title>"
        b"<meta http-equiv='refresh' content='0;url=/final'></head><body>meta</body></html>")
JS = (b"<html><head><title>JS Source</title></head>"
      b"<body><script>window.location.href='/final';</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: A003
        pass

    def _send(self, code, body=b"", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        p = urlsplit(self.path).path
        port = self.server.server_port
        if p == "/final":
            return self._send(200, FINAL)
        if p == "/meta":
            return self._send(200, META)
        if p == "/js":
            return self._send(200, JS)
        if p == "/rel":
            return self._send(302, b"", {"Location": "/final"})
        if p == "/abs":
            return self._send(302, b"", {"Location": f"http://127.0.0.1:{port}/final"})
        if p == "/proto":
            return self._send(302, b"", {"Location": f"//127.0.0.1:{port}/final"})
        if p == "/chain":
            return self._send(302, b"", {"Location": "/chain2"})
        if p == "/chain2":
            return self._send(302, b"", {"Location": "/final"})
        if p == "/loop":
            return self._send(302, b"", {"Location": "/loop"})
        if p == "/blocked":
            return self._send(302, b"", {"Location": "http://10.255.255.1/"})
        if p.startswith("/code/"):
            return self._send(int(p.rsplit("/", 1)[1]), b"", {"Location": "/final"})
        return self._send(404, b"not found")


@pytest.fixture(scope="module")
def server():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield port
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(autouse=True)
def loopback_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    real = browser_module.is_destination_allowed

    def policy(url: str) -> bool:
        host = urlsplit(url).hostname or ""
        if host in ("127.0.0.1", "localhost"):
            return True
        return real(url)

    monkeypatch.setattr(browser_module, "is_destination_allowed", policy)
    monkeypatch.setattr(browser_module, "is_redirect_destination_allowed", policy)


@pytest_asyncio.fixture
async def service(tmp_path):
    svc = BrowserService(InspectionConfig(
        navigation_timeout=4.0,
        extraction_timeout=5.0,
        capture_viewport_screenshot=False,
        screenshot_dir=str(tmp_path / "shots"),
    ))
    await svc.start()
    try:
        yield svc
    finally:
        await svc.stop()


async def _inspect(service, port, path):
    return await service.inspect(f"http://127.0.0.1:{port}{path}")


@pytest.mark.asyncio
@pytest.mark.parametrize("path,status", [("/rel", 302), ("/abs", 302), ("/proto", 302),
                                         ("/code/301", 301), ("/code/302", 302),
                                         ("/code/307", 307), ("/code/308", 308)])
async def test_relative_and_absolute_locations_recorded_once(service, server, path, status):
    res = await _inspect(service, server, path)
    hops = res.redirects.value
    assert len(hops) == 1, hops
    hop = hops[0]
    assert hop["redirect_type"] == "http"
    assert hop["status_code"] == status
    assert hop["to_url"] == f"http://127.0.0.1:{server}/final"
    assert "reason" not in hop
    assert res.final_url == f"http://127.0.0.1:{server}/final"


@pytest.mark.asyncio
async def test_redirect_chain_records_each_hop_without_client_side_duplicates(service, server):
    res = await _inspect(service, server, "/chain")
    hops = res.redirects.value
    assert [(h["to_url"], h["status_code"]) for h in hops] == [
        (f"http://127.0.0.1:{server}/chain2", 302),
        (f"http://127.0.0.1:{server}/final", 302),
    ]
    assert all(h["redirect_type"] == "http" for h in hops)


@pytest.mark.asyncio
async def test_redirect_loop_still_fails_safely(service, server):
    with pytest.raises(InspectionError):
        await _inspect(service, server, "/loop")


@pytest.mark.asyncio
async def test_blocked_redirect_preserved_in_result(service, server):
    res = await _inspect(service, server, "/blocked")
    hops = res.redirects.value
    assert len(hops) == 1, hops
    assert hops[0]["to_url"] == "http://10.255.255.1/"
    assert hops[0]["reason"] == "ssrf_blocked"
    assert hops[0]["status_code"] == 302
    assert res.errors.status.value == "observed"
    assert res.errors.value, "navigation failure must be recorded"
    assert res.title.status.value == "not_found"


@pytest.mark.asyncio
async def test_meta_refresh_distinct_and_has_no_status(service, server):
    res = await _inspect(service, server, "/meta")
    hops = res.redirects.value
    assert len(hops) == 1, hops
    assert hops[0]["redirect_type"] == "meta_refresh"
    assert hops[0]["status_code"] is None
    assert hops[0]["to_url"] == f"http://127.0.0.1:{server}/final"
    assert res.final_url == f"http://127.0.0.1:{server}/final"
    assert res.title.value == "Final Destination"


@pytest.mark.asyncio
async def test_js_navigation_is_client_side_only(service, server):
    res = await _inspect(service, server, "/js")
    hops = res.redirects.value
    assert len(hops) == 1, hops
    assert hops[0]["redirect_type"] == "client_side"
    assert hops[0]["status_code"] is None
    assert hops[0]["to_url"] == f"http://127.0.0.1:{server}/final"
