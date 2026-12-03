"""Bounded HTTPS acquisition from fixed provider endpoints."""
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from core.discovery.secure_http import validated_addresses
from .sources import SOURCES, SOURCE_POLICY

TAIL_BYTES = 16384


def utc():
    return datetime.now(timezone.utc).isoformat()


class TransientProviderError(OSError):
    pass


def acquire(source, raw):
    attempts = 1 if source == "majestic" else 2
    for attempt in range(attempts):
        try:
            return _acquire_once(source, raw)
        except (TransientProviderError, TimeoutError, ConnectionError):
            if attempt + 1 == attempts:
                raise
            time.sleep(1.0)


def _acquire_once(source, raw):
    url, maximum, interval = SOURCES[source]
    previous = raw.with_suffix(raw.suffix + ".json")
    if previous.exists() and time.time() - previous.stat().st_mtime < interval:
        raise ValueError("Provider refresh interval has not elapsed. Reuse the local snapshot.")
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.port not in (None, 443)
            or parts.query or parts.fragment):
        raise ValueError("Unsafe dataset source URL")
    approved = [item[1] for item in validated_addresses(parts.hostname)]
    if not approved or not all(public_address(address) for address in approved):
        raise ValueError("Provider address policy rejected DNS response")
    address = approved[0]
    started = utc()
    clock = time.monotonic()
    headers = {"Accept-Encoding": "identity", "User-Agent": "PROTEUS-public-domain-audit/1"}
    if source == "majestic":
        headers["Range"] = f"bytes=0-{maximum-1}"
    with closing(http.client.HTTPSConnection(parts.hostname, timeout=10)) as connection:
        connection._create_connection = lambda _, timeout, *args: socket.create_connection((address, 443), timeout)
        connection.request("GET", parts.path, headers=headers)
        with closing(connection.getresponse()) as reply:
            if reply.status == 429:
                raise ValueError("Provider rate limit reached. Honor Retry-After before retrying.")
            if reply.status in (502, 503, 504) and not reply.getheader("Retry-After"):
                raise TransientProviderError(f"Provider temporarily unavailable (HTTP {reply.status})")
            expected = 206 if source == "majestic" else 200
            if reply.status != expected or reply.getheader("Content-Encoding", "identity") != "identity":
                raise ValueError(f"Provider response rejected (HTTP {reply.status})")
            if expected == 206 and not re.fullmatch(
                rf"bytes 0-{maximum-1}/[0-9]+", reply.getheader("Content-Range", "")
            ):
                raise ValueError("Provider returned an unexpected byte range")
            raw.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=raw.parent, delete=False) as stage:
                temporary = Path(stage.name)
                try:
                    remaining = maximum
                    while True:
                        if time.monotonic() - clock > 60:
                            raise TimeoutError("Acquisition deadline exceeded")
                        # read1 returns after a single buffered read, so a slow
                        # sender cannot defer the elapsed-time check until 64 KiB arrive.
                        chunk = reply.read1(min(65536, remaining + 1))
                        if not chunk:
                            break
                        remaining -= len(chunk)
                        if remaining < 0:
                            raise ValueError("Download exceeds source byte limit")
                        stage.write(chunk)
                    if expected == 206 and remaining != 0:
                        raise ValueError("Incomplete byte range")
                    if remaining == maximum:
                        raise ValueError("Provider returned an empty dataset")
                    snapshot = reply.getheader("Last-Modified")
                except BaseException:
                    stage.close()
                    temporary.unlink()
                    raise
    try:
        if source == "majestic":
            with temporary.open("r+b") as f:
                f.seek(max(0, f.seek(0, 2) - TAIL_BYTES))
                start = f.tell()
                end = f.read().rfind(b"\n")
                if end < 0:
                    raise ValueError("No complete CSV row in the last input block")
                f.truncate(start + end + 1)
        meta = {**SOURCE_POLICY[source], "source": source, "url": url, "acquired_at": started,
                "snapshot_date": snapshot, "download_seconds": round(time.monotonic() - clock, 3),
                "sha256": digest(temporary), "bytes": temporary.stat().st_size}
        with tempfile.NamedTemporaryFile(dir=raw.parent, mode="w", encoding="utf-8", delete=False) as sidecar:
            sidecar_path = Path(sidecar.name)
            try:
                json.dump(meta, sidecar, indent=2)
                sidecar.close()
                temporary.replace(raw)
                sidecar_path.replace(previous)
            finally:
                sidecar.close()
                sidecar_path.unlink(missing_ok=True)
        return meta
    finally:
        temporary.unlink(missing_ok=True)


def public_address(value):
    address = ipaddress.ip_address(value)
    if not address.is_global or address.is_multicast:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return not (address.ipv4_mapped or address.sixtofour or address.teredo
                    or address in ipaddress.IPv6Network("64:ff9b::/96")
                    or address in ipaddress.IPv6Network("64:ff9b:1::/48"))
    return True


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
