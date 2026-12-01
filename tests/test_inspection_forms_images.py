"""Stage 3 remediation: form classification, value handling, image evidence,
and brand=None safety (DEFECT-3-007/008/009/010)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest
import pytest_asyncio

import core.inspection.browser as browser_module
from core.inspection.browser import BrowserService, navigation_result_to_schema
from core.inspection.models import InspectionConfig

SECRET = "TOP-SECRET-VALUE"

FORMS = f"""<!doctype html><html><head><title>Forms</title></head><body>
<form action="/login" method="post">
  <input name="email" type="email"><input name="password" type="password" value="{SECRET}">
</form>
<form action="/register" method="post">
  <input name="email" type="email"><input name="password" type="password">
  <input name="confirm_password" type="password"><input name="fullname" type="text">
</form>
<form action="/pw" method="post"><input name="password" type="password"></form>
<form action="/pay" method="post">
  <input name="card_number" type="text"><input name="cvv" type="text">
</form>
<form action="/otp" method="post"><input name="otp_code" type="text"></form>
</body></html>""".encode()

IMAGES = b"""<!doctype html><html><head><title>Images</title></head><body>
<img src="/img/ok.png" alt="Acme logo">
<img src="/img/missing.png" alt="Acme logo">
<img src="http://10.255.255.1/x.png" alt="blocked logo">
</body></html>"""

TEXT = b"<html><head><title>Acme Portal</title></head><body><p>Welcome to Acme.</p></body></html>"

PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: A003
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        p = urlsplit(self.path).path
        if p == "/forms":
            return self._send(200, FORMS)
        if p == "/images":
            return self._send(200, IMAGES)
        if p == "/text":
            return self._send(200, TEXT)
        if p == "/img/ok.png":
            return self._send(200, PNG, "image/png")
        return self._send(404, b"missing", "text/plain")


@pytest.fixture(scope="module")
def server():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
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
        navigation_timeout=5.0,
        extraction_timeout=5.0,
        capture_viewport_screenshot=False,
        screenshot_dir=str(tmp_path / "shots"),
    ))
    await svc.start()
    try:
        yield svc
    finally:
        await svc.stop()


@pytest.mark.asyncio
async def test_form_classification_distinguishes_registration_and_login(service, server):
    res = await service.inspect(f"http://127.0.0.1:{server}/forms")
    types = [f["form_type"] for f in res.forms.value]
    assert types == ["login", "registration", "unknown", "payment", "otp"]


@pytest.mark.asyncio
async def test_form_values_are_never_read(service, server):
    res = await service.inspect(f"http://127.0.0.1:{server}/forms")
    for form in res.forms.value:
        for field in form["fields"]:
            assert "value" not in field
    assert SECRET not in json.dumps(res.forms.value)
    schema = navigation_result_to_schema(res, brand="Acme")
    assert SECRET not in schema.model_dump_json()


def test_form_extractor_source_does_not_read_field_values() -> None:
    """DEFECT-3-008: values are not read at all, not merely dropped later."""
    import inspect as pyinspect

    from core.inspection import browser as browser_module

    source = pyinspect.getsource(browser_module.BrowserService._extract_forms)
    assert "el.value" not in source
    assert "value:" not in source


@pytest.mark.asyncio
async def test_failed_and_blocked_images_are_not_logo_evidence(service, server):
    res = await service.inspect(f"http://127.0.0.1:{server}/images")
    images = {img["src"].rsplit("/", 1)[-1]: img for img in res.images.value}
    ok = images["ok.png"]
    missing = images["missing.png"]
    blocked = images["x.png"]
    assert ok["loaded"] is True and ok["is_logo_candidate"] is True
    assert missing["loaded"] is False and missing["is_logo_candidate"] is False
    assert blocked["loaded"] is False and blocked["is_logo_candidate"] is False


@pytest.mark.asyncio
async def test_brand_none_is_safe(service, server):
    res = await service.inspect(f"http://127.0.0.1:{server}/text", brand=None)
    assert res.brand_mentions.status.value == "not_found"
    assert res.brand_mentions.error is None


@pytest.mark.asyncio
async def test_brand_present_is_detected(service, server):
    res = await service.inspect(f"http://127.0.0.1:{server}/text", brand="Acme")
    assert res.brand_mentions.status.value == "observed"
    assert res.brand_mentions.value == ["Acme"]
