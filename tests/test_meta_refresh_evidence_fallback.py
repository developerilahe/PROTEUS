"""Deterministic tests for meta-refresh evidence recovery.

Regression for CI run 45585658030: a zero-delay meta refresh can release the
original Playwright response body before ``Response.body()`` is read. The
specific evidence must still be recovered from the same validated document and
must never be fabricated.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import core.inspection.browser as browser_module

META_HTML = (
    b"<html><head><title>Meta Source</title>"
    b"<meta http-equiv='refresh' content='0;url=/final'></head><body>meta</body></html>"
)
URL = "http://127.0.0.1:12345/meta"
TARGET = "http://127.0.0.1:12345/final"


class BodyUnavailableResponse:
    url = URL

    async def body(self) -> bytes:
        raise RuntimeError(
            "Response.body: Protocol error (Network.getResponseBody): "
            "No resource with given identifier found"
        )


class BodyAvailableResponse:
    url = URL

    async def body(self) -> bytes:
        return META_HTML


class FakeAPIResponse:
    status = 200

    async def body(self) -> bytes:
        return META_HTML


class FakeRequest:
    def __init__(self, response, error=None):
        self.response = response
        self.error = error
        self.calls: list[dict] = []

    async def get(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        if self.error:
            raise self.error
        return self.response


def _context(request):
    return SimpleNamespace(request=request)


@pytest.mark.asyncio
async def test_fallback_recovers_meta_refresh_from_same_validated_document(monkeypatch):
    checked = []
    monkeypatch.setattr(
        browser_module, "is_destination_allowed", lambda url: checked.append(url)
    )
    request = FakeRequest(FakeAPIResponse())

    target = await browser_module._meta_refresh_target_from_response(
        BodyUnavailableResponse(), _context(request)
    )

    assert target == TARGET
    assert checked == [URL]
    assert len(request.calls) == 1
    assert request.calls[0]["url"] == URL
    assert request.calls[0]["max_redirects"] == 0


@pytest.mark.asyncio
async def test_primary_body_is_used_without_fallback(monkeypatch):
    monkeypatch.setattr(
        browser_module, "is_destination_allowed", lambda url: pytest.fail("no fallback expected")
    )
    request = FakeRequest(FakeAPIResponse())

    target = await browser_module._meta_refresh_target_from_response(
        BodyAvailableResponse(), _context(request)
    )

    assert target == TARGET
    assert request.calls == []


@pytest.mark.asyncio
async def test_fallback_failure_returns_none_without_fabricating_evidence(monkeypatch):
    monkeypatch.setattr(browser_module, "is_destination_allowed", lambda url: None)
    request = FakeRequest(FakeAPIResponse(), error=RuntimeError("offline"))

    target = await browser_module._meta_refresh_target_from_response(
        BodyUnavailableResponse(), _context(request)
    )

    assert target is None


@pytest.mark.asyncio
async def test_fallback_error_status_returns_none(monkeypatch):
    monkeypatch.setattr(browser_module, "is_destination_allowed", lambda url: None)
    error_response = FakeAPIResponse()
    error_response.status = 500
    request = FakeRequest(error_response)

    target = await browser_module._meta_refresh_target_from_response(
        BodyUnavailableResponse(), _context(request)
    )

    assert target is None


@pytest.mark.asyncio
async def test_fallback_blocked_destination_returns_none(monkeypatch):
    from core.inspection.network import NavigationBlocked

    def blocked(url):
        raise NavigationBlocked("blocked", url)

    monkeypatch.setattr(browser_module, "is_destination_allowed", blocked)
    request = FakeRequest(FakeAPIResponse())

    target = await browser_module._meta_refresh_target_from_response(
        BodyUnavailableResponse(), _context(request)
    )

    assert target is None
    assert request.calls == []
