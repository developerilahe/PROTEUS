"""Bounded public HTTP acquisition with DNS-pinned sockets, no browser network."""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from core.inspection.network import is_prohibited_address


def resolve_public(host, resolver=socket.getaddrinfo):
    rows = resolver(host, 443, type=socket.SOCK_STREAM)
    addresses = sorted({row[4][0] for row in rows})
    if not addresses or any(is_prohibited_address(ipaddress.ip_address(a)) for a in addresses):
        raise ValueError("PROHIBITED_DESTINATION")
    return addresses


class _BoundedReader:
    def __init__(self, stream, limit=300000):
        self.stream, self.remaining = stream, limit

    def _read(self, method, size=-1):
        size = min(size, self.remaining+1) if size >= 0 else self.remaining+1
        data = getattr(self.stream, method)(size)
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("TRANSFER_LIMIT")
        return data

    def read(self, size=-1):
        return self._read("read", size)

    def readline(self, size=-1):
        return self._read("readline", size)

    def close(self):
        self.stream.close()

    def flush(self):
        self.stream.flush()


class _BoundedResponse(http.client.HTTPResponse):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fp = _BoundedReader(self.fp)


class PinnedConnection(http.client.HTTPConnection):
    response_class = _BoundedResponse
    def __init__(self, host, port, address, *, tls, timeout):
        super().__init__(host, port, timeout=timeout)
        self.address, self.tls = address, tls

    def connect(self):
        # Connect to the checked numeric address, never resolve the name again.
        sock = socket.create_connection((self.address, self.port), self.timeout)
        if self.tls:
            try:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
            except Exception:
                sock.close()
                raise
        self.sock = sock
        self.bound_socket = self.sock


def fetch_public(url, approved_hosts, *, max_bytes=2_000_000, timeout=20,
                 resolver=socket.getaddrinfo, connection= PinnedConnection):
    start = time.monotonic()
    current = url
    redirects = []
    consumed = 0
    for hop in range(6):
        parts = urlsplit(current)
        if (parts.scheme not in {"http", "https"} or parts.username or parts.password
                or parts.hostname not in approved_hosts
                or parts.port not in (None, 80 if parts.scheme == "http" else 443)):
            raise ValueError("REDIRECT_BLOCKED" if redirects else "PROHIBITED_DESTINATION")
        addresses = resolve_public(parts.hostname, resolver)
        remaining = timeout - (time.monotonic()-start)
        if remaining <= 0:
            raise TimeoutError("NAVIGATION_TIMEOUT")
        client = connection(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80),
                            addresses[0], tls=parts.scheme == "https", timeout=remaining)
        try:
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            client.request("GET", path, headers={"User-Agent": "PROTEUS-Research/1.0",
                                               "Accept-Encoding": "identity", "Connection": "close"})
            response = client.getresponse()
            headers = dict(response.getheaders())
            if response.status in (301, 302, 303, 307, 308):
                target = response.getheader("Location")
                if not target or hop == 5:
                    raise ValueError("REDIRECT_BLOCKED")
                final = urljoin(current, target)
                redirects.append({"from_url": current, "to_url": final, "status": response.status})
                current = final
                continue
            if "attachment" in response.getheader("Content-Disposition", "").lower():
                raise ValueError("DOWNLOAD_BLOCKED")
            encoding = response.getheader("Content-Encoding", "identity").lower()
            if encoding not in ("", "identity"):
                raise ValueError("ENCODED_RESPONSE_UNSUPPORTED")
            body = bytearray()
            while True:
                if time.monotonic()-start >= timeout:
                    raise TimeoutError("NAVIGATION_TIMEOUT")
                chunk = response.read(min(65536, max_bytes-len(body)+1))
                if not chunk:
                    break
                body.extend(chunk)
                consumed += len(chunk)
                if len(body) > max_bytes:
                    raise ValueError("TRANSFER_LIMIT")
            return {"requested_url": url, "final_url": current, "redirects": redirects,
                    "status": response.status, "headers": {k: v for k,v in headers.items()
                        if k.lower() in {"content-type", "content-length", "last-modified", "etag"}},
                    "body": bytes(body), "bytes": consumed, "resolved_addresses": addresses,
                    "duration_seconds": time.monotonic()-start}
        finally:
            client.close()
    raise ValueError("REDIRECT_BLOCKED")
