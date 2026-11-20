"""HTTP transport for public enrichment sources."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .models import LookupResult, LookupStatus


_MAX_JSON_BYTES = 2 * 1024 * 1024


class _HttpsRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise HTTPError(req.full_url, code, "Redirect requires HTTPS", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = build_opener(_HttpsRedirectHandler())


def fetch_json(
    url: str,
    *,
    timeout: float,
    accept: str = "application/json",
    auth_headers: dict[str, str] | None = None,
    form: dict[str, str] | None = None,
) -> tuple[object, str]:
    data = urlencode(form).encode("ascii") if form is not None else None
    request = Request(url, data=data, headers={"Accept": accept, "User-Agent": "PROTEUS enrichment"})
    for name, value in (auth_headers or {}).items():
        request.add_unredirected_header(name, value)
    try:
        with _opener.open(request, timeout=timeout) as response:
            payload = response.read(_MAX_JSON_BYTES + 1)
            if len(payload) > _MAX_JSON_BYTES:
                raise ValueError("Response exceeded the size limit")
            return json.loads(payload), response.geturl()
    except HTTPException as error:
        raise OSError("Invalid HTTP response") from error


def checked_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def lookup_error(
    error: OSError | ValueError, source: str, checked_at: str
) -> LookupResult[None]:
    status = LookupStatus.LOOKUP_FAILED
    detail = "Invalid provider response" if isinstance(error, ValueError) else "Request failed"
    if isinstance(error, HTTPError):
        if error.code in (401, 403, 429) or 500 <= error.code < 600:
            status = LookupStatus.SOURCE_UNAVAILABLE
        detail = f"HTTP {error.code}"
        error.close()
    return LookupResult(status, source=source, checked_at=checked_at, detail=detail)
