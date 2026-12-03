"""Bounded, allowlisted HTTP transport for experimental provider retrieval.

Fail-closed properties: HTTPS only, exact host allowlist, path-prefix allowlist,
GET only, no redirects, TLS verification, fixed timeout, response-size ceiling,
per-provider request ceilings, no retries, and a ledger that counts failures.
No credential value is ever placed in a log or a result artifact.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .qualification import redact

POLICY_VERSION = "hcd-transport-v1"

ALLOWLIST: dict[str, tuple[str, ...]] = {
    "dnsniffer.com": ("/api/v1/domains",),
}


class TransportBlocked(RuntimeError):
    pass


class TransportFailure(RuntimeError):
    pass


@dataclass(slots=True)
class RequestLedgerEntry:
    provider: str
    url: str
    method: str
    attempted_at: str
    status: int | None
    bytes_transferred: int
    sha256: str
    success: bool
    error_kind: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "url": redact(self.url)}


@dataclass(slots=True)
class Ledger:
    max_requests: int
    max_bytes: int
    entries: list[RequestLedgerEntry] = field(default_factory=list)
    bytes_transferred: int = 0

    @property
    def attempted(self) -> int:
        return len(self.entries)

    @property
    def successful(self) -> int:
        return sum(entry.success for entry in self.entries)

    @property
    def failed(self) -> int:
        return self.attempted - self.successful

    def as_dict(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "max_requests": self.max_requests,
            "max_bytes": self.max_bytes,
            "attempted": self.attempted,
            "successful": self.successful,
            "failed": self.attempted - self.successful,
            "bytes_transferred": self.bytes_transferred,
            "entries": [e.as_dict() for e in self.entries],
        }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise TransportBlocked("redirects are not permitted")


def _validate(url: str, allowed_paths: Mapping[str, tuple[str, ...]]) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise TransportBlocked("only HTTPS is permitted")
    if parsed.username or parsed.password or parsed.query.lower().find("apikey") >= 0:
        raise TransportBlocked("credentials in URL are not permitted")
    host = (parsed.hostname or "").lower()
    paths = allowed_paths.get(host)
    if not paths:
        raise TransportBlocked(f"host not allowlisted: {host}")
    if not any(parsed.path == p or parsed.path.startswith(p + "/") for p in paths):
        raise TransportBlocked(f"path not allowlisted: {parsed.path}")
    if parsed.fragment:
        raise TransportBlocked("fragments are not permitted")
    return parsed


def fetch_json(
    url: str,
    ledger: Ledger,
    *,
    params: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
    allowed_paths: Mapping[str, tuple[str, ...]] | None = None,
    max_bytes: int = 2_000_000,
    timeout: float = 15.0,
    keep_response: Path | None = None,
) -> dict[str, Any]:
    """One bounded request. No retry. Returns parsed JSON or raises."""
    if ledger.attempted >= ledger.max_requests:
        raise TransportBlocked("request ceiling reached")
    if ledger.bytes_transferred >= ledger.max_bytes:
        raise TransportBlocked("transfer ceiling reached")
    target = url
    if params:
        target = url + ("&" if urllib.parse.urlsplit(url).query else "?") + urllib.parse.urlencode(params)
    _validate(target, ALLOWLIST if allowed_paths is None else allowed_paths)
    request_headers = {
        "User-Agent": "PROTEUS-HCD-Research/1.0 (experimental; source-assisted discovery)",
        "Accept": "application/json",
    }
    request_headers.update(dict(headers or {}))
    request = urllib.request.Request(target, method="GET", headers=request_headers)
    opener = urllib.request.build_opener(NoRedirect)
    status: int | None = None
    body = b""
    error_kind: str | None = None
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            declared = response.headers.get("Content-Length")
            if declared and int(declared) > min(max_bytes, ledger.max_bytes - ledger.bytes_transferred):
                raise TransportBlocked("declared response exceeds byte ceiling")
            body = response.read(min(max_bytes, ledger.max_bytes - ledger.bytes_transferred) + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        error_kind = f"http_{exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        error_kind = type(exc).__name__
    except TransportBlocked:
        raise

    if len(body) > min(max_bytes, ledger.max_bytes - ledger.bytes_transferred):
        error_kind = "response_too_large"
        body = b""
    if status is not None and not 200 <= status < 300:
        error_kind = error_kind or f"http_{status}"
    ledger.bytes_transferred += len(body)
    ledger.entries.append(RequestLedgerEntry(
        provider=(urllib.parse.urlsplit(target).hostname or "unknown"),
        url=target, method="GET", attempted_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        status=status, bytes_transferred=len(body),
        sha256=hashlib.sha256(body).hexdigest(), success=error_kind is None and bool(body),
        error_kind=error_kind,
    ))
    if error_kind or not body:
        raise TransportFailure(redact(error_kind or "empty_response"))
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransportFailure(f"invalid_json:{type(exc).__name__}") from exc
    if not isinstance(payload, dict):
        raise TransportFailure("json_root_not_object")
    if keep_response is not None:
        keep_response.parent.mkdir(parents=True, exist_ok=True)
        keep_response.write_bytes(body)
    return payload
