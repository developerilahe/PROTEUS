"""Controlled, unauthenticated SSLMate CT evaluation probe.

Only APPROVED providers may be queried. This script performs exactly one fixed
GET to api.certspotter.com with no credentials, no redirects, a short timeout
and a hard response-size cap. It writes normalized observations outside the
repository; no raw response is committed.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import HTTPError, HTTPRedirectHandler, Request, build_opener

from . import models, provider_approval, source


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise models.ProviderError("redirects are not allowed")


def fetch(url: str, timeout: float, max_bytes: int) -> bytes:
    if not provider_approval.approved("sslmate-ct-search"):
        raise models.ProviderError("provider not approved for evaluation")
    request = Request(url, headers={"User-Agent": "PROTEUS-CP92E-evaluation"})
    opener = build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as reply:
            body = reply.read(max_bytes + 1)
            status = reply.status
    except HTTPError as exc:
        status = exc.code
        body = b""
    if status == 429:
        raise models.ProviderRateLimited("HTTP 429")
    if status in (401, 403):
        raise models.ProviderAuthFailure(f"HTTP {status}")
    if 500 <= status <= 599:
        raise models.ProviderServerError(f"HTTP {status}")
    if status != 200:
        raise models.ProviderResponseError(f"HTTP {status}")
    if len(body) > max_bytes:
        raise models.ProviderResponseError("response too large")
    return body


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", default="example.com",
                        help="single protected domain for the evaluation query")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    adapter = source.SSLMateCTSource(
        fetcher=fetch, timeout=15.0, max_bytes=source.MAX_RESPONSE_BYTES
    )
    batch = adapter.discover(args.domain, limit=args.limit)
    stamped = datetime.now(timezone.utc).isoformat()
    payload = {
        "checkpoint": "CP9.2E",
        "provider": "sslmate-ct-search",
        "approval": provider_approval.SOURCES["sslmate-ct-search"]["decision"],
        "query_scope": "List Issuances for a Domain (unauthenticated evaluation)",
        "retrieved_at": stamped,
        "batch": batch.to_dict(),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "status": "ok",
        "domain": args.domain,
        "observations": len(batch.observations),
        "request_count": batch.request_count,
        "partial": batch.partial,
        "error_class": batch.error_class,
        "out": str(args.out),
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
