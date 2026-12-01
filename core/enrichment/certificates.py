"""Certificate evidence: cached CT observations and explicit native TLS checks.

The default ``lookup_certificates`` path stays a provider-cached CT lookup and
never opens a TLS connection. ``collect_live_certificate`` is an opt-in native
collector: it requires a permitted public destination (or an explicitly opted
in loopback test server), verifies HTTPS transport by default, and records
verification failures as inconclusive observations rather than verdicts.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
import ssl
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import Enum
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlencode

from core.identity import CertificateObservationSource, ValidationStatus, parse_ip_identity
from core.normalize import to_ascii

from .cache import EnrichmentCache, cached_lookup
from .http import checked_now, fetch_json, lookup_error
from .models import Certificate, LookupResult, LookupStatus
from .names import ascii_hostname


_SOURCE = "crt.sh"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class CertificateChannel(str, Enum):
    """How a certificate observation reached the collector."""

    LIVE_TLS_HANDSHAKE = "live_tls_handshake"
    CT_LOG = "ct_log"
    PROVIDER_CACHED_CT = "provider_cached_ct"


class VerificationOutcome(str, Enum):
    VERIFIED = "verified"
    UNTRUSTED = "untrusted"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    NOT_PERFORMED = "not_performed"


class HostnameOutcome(str, Enum):
    VERIFIED = "verified"
    MISMATCH = "mismatch"
    NOT_PERFORMED = "not_performed"


class TlsStatus(str, Enum):
    FOUND = "found"
    NO_CERTIFICATE = "no_certificate"
    HANDSHAKE_FAILED = "handshake_failed"
    TIMEOUT = "timeout"
    POLICY_BLOCKED = "policy_blocked"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    HOSTNAME_MISMATCH = "hostname_mismatch"
    UNTRUSTED_ISSUER = "untrusted_issuer"


class ValidityState(str, Enum):
    VALID = "valid"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    UNKNOWN = "unknown"


class TlsTargetBlocked(ValueError):
    """Raised when a TLS destination fails the shared public-address policy."""


@dataclass(frozen=True)
class CertificateEvidence(Certificate):
    channel: CertificateChannel = CertificateChannel.PROVIDER_CACHED_CT
    observation_source: CertificateObservationSource = CertificateObservationSource.CT_LOG
    subject: str | None = None
    serial_number: str | None = None
    fingerprint_sha256: str | None = None
    verification: VerificationOutcome | None = None
    hostname_verification: HostnameOutcome | None = None
    san_hostname_match: bool | None = None
    tls_version: str | None = None
    cipher: str | None = None
    chain: tuple[str, ...] = ()
    collected_at: str | None = None
    ct_record_id: str | None = None
    source_host: str | None = None
    incomplete: bool = False


@dataclass(frozen=True)
class TlsAttempt:
    status: TlsStatus
    data: CertificateEvidence | None = None
    source: str | None = None
    checked_at: str | None = None
    detail: str | None = None

    def as_lookup_result(self) -> LookupResult[CertificateEvidence]:
        observed = {
            TlsStatus.FOUND, TlsStatus.EXPIRED, TlsStatus.NOT_YET_VALID,
            TlsStatus.HOSTNAME_MISMATCH, TlsStatus.UNTRUSTED_ISSUER,
        }
        status = (
            LookupStatus.FOUND if self.status in observed else
            LookupStatus.NO_RECORDS if self.status is TlsStatus.NO_CERTIFICATE else
            LookupStatus.SOURCE_UNAVAILABLE if self.status is TlsStatus.POLICY_BLOCKED else
            LookupStatus.LOOKUP_FAILED
        )
        return LookupResult(
            status, data=self.data, source=self.source,
            checked_at=self.checked_at, detail=self.detail,
        )


@dataclass(frozen=True)
class CertificateConflict:
    fingerprint: str
    san_sets: tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class CertificateConsistency:
    consistent: bool
    fingerprints: tuple[str, ...]
    canonical_sans: dict[str, tuple[str, ...]]
    conflicts: tuple[CertificateConflict, ...] = ()
    incomplete: int = 0


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    return None


def normalize_fingerprint(value: str | None) -> str | None:
    """Accept plain, colon-separated or ``sha256:`` fingerprints; never guess."""
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if normalized.startswith("sha256:"):
        normalized = normalized[len("sha256:"):]
    normalized = normalized.replace(":", "").replace("-", "").replace(" ", "")
    return normalized if _HEX64.fullmatch(normalized) else None


def fingerprint_sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def canonicalize_sans(names: Iterable[str]) -> tuple[str, ...]:
    """Deterministic DNS SAN set: ASCII/IDNA, lower-case, deduplicated, sorted."""
    result: set[str] = set()
    for raw in names:
        if not isinstance(raw, str):
            continue
        value = raw.strip().rstrip(".").lower()
        if not value:
            continue
        if value.startswith("*."):
            suffix = to_ascii(value[2:]).lower()
            value = f"*.{suffix}" if suffix else value
        else:
            value = to_ascii(value).lower()
        result.add(value)
    return tuple(sorted(result))


def _parse_validity(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def classify_validity(
    not_before: str | None, not_after: str | None, *, now: datetime | None = None
) -> ValidityState:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    start, end = _parse_validity(not_before), _parse_validity(not_after)
    if start is None or end is None:
        return ValidityState.UNKNOWN
    if end < moment:
        return ValidityState.EXPIRED
    if start > moment:
        return ValidityState.NOT_YET_VALID
    return ValidityState.VALID


def hostname_matches_sans(
    hostname: str | None,
    dns_names: Iterable[str],
    ip_names: Iterable[str] = (),
) -> bool | None:
    """Conservative SAN match, including one-label wildcards and IP SANs."""
    if not hostname:
        return None
    host = hostname.strip().rstrip(".").lower()
    try:
        literal = ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return any(
            value == str(literal)
            for value in (str(ip_address(item)) for item in ip_names if isinstance(item, str))
        )
    names = canonicalize_sans(dns_names)
    try:
        expected = to_ascii(host).lower()
    except (ValueError, UnicodeError):
        expected = host
    if expected in names:
        return True
    labels = expected.split(".")
    for name in names:
        if not name.startswith("*."):
            continue
        suffix = name[2:]
        if suffix.count(".") >= 1 and len(labels) == suffix.count(".") + 2 and ".".join(labels[1:]) == suffix:
            return True
    return False


def reconcile_certificates(observations: Iterable[CertificateEvidence]) -> CertificateConsistency:
    """Compare SAN sets only within identical DER fingerprints; never select one."""
    by_fingerprint: dict[str, list[tuple[str, ...]]] = {}
    incomplete = 0
    for item in observations:
        fingerprint = normalize_fingerprint(item.fingerprint_sha256)
        if fingerprint is None or item.incomplete:
            incomplete += 1
            continue
        by_fingerprint.setdefault(fingerprint, []).append(canonicalize_sans(item.names))
    canonical = {key: value[0] for key, value in by_fingerprint.items()}
    conflicts = tuple(
        CertificateConflict(key, tuple(dict.fromkeys(sets)))
        for key, sets in by_fingerprint.items() if len(set(sets)) > 1
    )
    return CertificateConsistency(
        consistent=not conflicts,
        fingerprints=tuple(sorted(by_fingerprint)),
        canonical_sans=canonical,
        conflicts=conflicts,
        incomplete=incomplete,
    )


def _optional_text(entry: dict, field: str) -> str | None:
    value = entry.get(field)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"Invalid crt.sh {field} field")
    return value or None


def _certificates(payload: object, domain: str) -> tuple[CertificateEvidence, ...]:
    if not isinstance(payload, list):
        raise ValueError("Expected a crt.sh result list")

    records: dict[CertificateEvidence, None] = {}
    for entry in payload:
        if not isinstance(entry, dict) or not isinstance(entry.get("name_value"), str):
            raise ValueError("Invalid crt.sh certificate entry")
        names = canonicalize_sans(
            name.strip().rstrip(".") for name in entry["name_value"].splitlines() if name.strip()
        )
        if domain not in names:
            continue
        issued = _optional_text(entry, "issuer_name")
        start = _optional_text(entry, "not_before")
        end = _optional_text(entry, "not_after")
        record_id = _optional_text(entry, "id")
        record = CertificateEvidence(
            names=names,
            issuer=issued,
            not_before=start,
            not_after=end,
            logged_at=_optional_text(entry, "entry_timestamp"),
            channel=CertificateChannel.PROVIDER_CACHED_CT,
            observation_source=CertificateObservationSource.CT_LOG,
            ct_record_id=record_id,
            # A CT provider gives no DER bytes, so no SHA-256 DER fingerprint
            # and no verification outcome may be claimed here.
            incomplete=not (issued and start and end and record_id),
        )
        records.setdefault(record, None)
    return tuple(records)


def _lookup_ct(domain: str, timeout: float) -> LookupResult[tuple[CertificateEvidence, ...]]:
    checked_at = checked_now()
    params = urlencode({"q": domain, "output": "json"})
    try:
        payload, _ = fetch_json(f"https://{_SOURCE}/?{params}", timeout=timeout)
        records = _certificates(payload, domain)
    except (OSError, ValueError) as error:
        return lookup_error(error, _SOURCE, checked_at)
    if not records:
        return LookupResult(LookupStatus.NO_RECORDS, source=_SOURCE, checked_at=checked_at)
    return LookupResult(LookupStatus.FOUND, data=records, source=_SOURCE, checked_at=checked_at)


def lookup_certificates(
    domain: str, *, timeout: float = 5.0, cache: EnrichmentCache | None = None
) -> LookupResult[tuple[Certificate, ...]]:
    """Return matching logged identities and dates from crt.sh (cached CT)."""
    domain = ascii_hostname(domain)
    return cached_lookup(cache, _SOURCE, "hostname", domain, lambda: _lookup_ct(domain, timeout))


def _decode_der(der: bytes) -> dict:
    """Decode a DER certificate when the handshake did not verify the chain.

    CPython leaves ``getpeercert()`` empty for unverified handshakes although
    the DER bytes are present. Decode those bytes with OpenSSL's certificate
    reader so names, validity and SANs stay factual rather than guessed.
    """
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    pem = "-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der).decode("ascii")
    pem += "-----END CERTIFICATE-----\n"
    handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii")
    try:
        with handle:
            handle.write(pem)
        return decoder(handle.name) or {}
    except (OSError, ValueError, ssl.SSLError):
        return {}
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass


def _dn(value: object) -> str | None:
    if not isinstance(value, tuple):
        return None
    parts = []
    for relative in value:
        if isinstance(relative, tuple):
            parts.extend(f"{key}={item}" for key, item in relative if isinstance(key, str))
    return ", ".join(parts) or None


def _chain_fingerprints(tls: ssl.SSLSocket, leaf_der: bytes) -> tuple[str, ...]:
    """Record a chain only when the peer actually supplied one."""
    for getter in ("get_verified_chain", "get_unverified_chain"):
        method: Any | None = getattr(tls, getter, None)
        if method is None:
            continue
        try:
            chain = method() or ()
        except (OSError, ssl.SSLError, ValueError):
            continue
        if chain:
            return tuple(
                fingerprint_sha256(der) for der in chain if der and der != leaf_der
            )
    return ()


def _resolve_targets(
    host: str, port: int, *, allow_private_target: bool
) -> list[tuple[int, tuple[Any, ...]]]:
    if not 1 <= port <= 65535:
        raise ValueError("Invalid TLS port")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise TlsTargetBlocked(f"Cannot resolve TLS destination: {error}") from error
    targets: list[tuple[int, tuple[Any, ...]]] = []
    for family, _type, _proto, _canonical, sockaddr in infos:
        try:
            address = ip_address(sockaddr[0])
        except ValueError as error:
            raise TlsTargetBlocked("Unparseable TLS destination address") from error
        identity = parse_ip_identity(str(address))
        if allow_private_target:
            if not address.is_loopback:
                raise TlsTargetBlocked("Local test override is limited to loopback addresses")
        elif identity.validation is not ValidationStatus.VALID or not identity.collection_target_allowed:
            raise TlsTargetBlocked(f"TLS destination {address} is prohibited by SSRF policy")
        target = (family, sockaddr)
        if target not in targets:
            targets.append(target)
    return targets


def _handshake(
    targets: list[tuple[int, tuple[Any, ...]]],
    context: ssl.SSLContext,
    server_hostname: str,
    timeout: float,
) -> ssl.SSLSocket:
    failure: Exception | None = None
    for family, sockaddr in targets:
        raw = socket.socket(family, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        try:
            raw.connect(sockaddr)
            return context.wrap_socket(raw, server_hostname=server_hostname)
        except Exception as error:  # noqa: BLE001 - try every pre-checked address
            failure = error
            raw.close()
    raise failure if failure is not None else OSError("No TLS destination available")


def _certificate_from_socket(
    tls: ssl.SSLSocket,
    *,
    host: str,
    checked_at: str,
    verification: VerificationOutcome,
    hostname_verification: HostnameOutcome,
) -> tuple[CertificateEvidence, tuple[str, ...], tuple[str, ...]]:
    der = tls.getpeercert(binary_form=True) or b""
    decoded = tls.getpeercert() or {}
    if der and not decoded:
        decoded = _decode_der(der)
    alt_names = tuple(decoded.get("subjectAltName", ()))
    dns_names = tuple(value for kind, value in alt_names if kind == "DNS")
    ip_names = tuple(value for kind, value in alt_names if kind in ("IP Address", "IP"))
    cipher_info = tls.cipher() or (None, None, None)
    record = CertificateEvidence(
        names=canonicalize_sans(dns_names),
        issuer=_dn(decoded.get("issuer")),
        not_before=_text(decoded.get("notBefore")),
        not_after=_text(decoded.get("notAfter")),
        subject=_dn(decoded.get("subject")),
        serial_number=_text(decoded.get("serialNumber")),
        fingerprint_sha256=fingerprint_sha256(der) if der else None,
        verification=verification,
        hostname_verification=hostname_verification,
        tls_version=tls.version(),
        cipher=cipher_info[0],
        chain=_chain_fingerprints(tls, der),
        collected_at=checked_at,
        source_host=host,
        channel=CertificateChannel.LIVE_TLS_HANDSHAKE,
        observation_source=CertificateObservationSource.LIVE_TLS_HANDSHAKE,
        incomplete=not der or not dns_names or not decoded.get("notBefore") or not decoded.get("notAfter"),
    )
    return record, dns_names, ip_names


def collect_live_certificate(
    host: str,
    *,
    port: int = 443,
    server_hostname: str | None = None,
    timeout: float = 5.0,
    allow_private_target: bool = False,
    now: datetime | None = None,
) -> TlsAttempt:
    """Collect one certificate from an explicitly permitted TLS destination.

    ``allow_private_target`` exists only for controlled loopback test servers;
    it must never be driven by untrusted input in production. Transport uses
    the system trust store and hostname verification unless the handshake
    fails, in which case separate chain-only/unverified handshakes only *read*
    the certificate for evidence and never claim it was trusted.
    """
    checked_at = checked_now()
    expected = server_hostname or host
    try:
        targets = _resolve_targets(host, port, allow_private_target=allow_private_target)
    except TlsTargetBlocked as error:
        return TlsAttempt(TlsStatus.POLICY_BLOCKED, source=host, checked_at=checked_at, detail=str(error))
    except ValueError as error:
        return TlsAttempt(TlsStatus.POLICY_BLOCKED, source=host, checked_at=checked_at, detail=str(error))

    verified = ssl.create_default_context()
    chain_only = ssl.create_default_context()
    chain_only.check_hostname = False
    unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE

    verification = VerificationOutcome.UNTRUSTED
    hostname_outcome = HostnameOutcome.NOT_PERFORMED
    try:
        tls = _handshake(targets, verified, expected, timeout)
    except TimeoutError:
        return TlsAttempt(TlsStatus.TIMEOUT, source=host, checked_at=checked_at, detail="TLS handshake timeout")
    except ssl.SSLCertVerificationError:
        try:
            chain_tls = _handshake(targets, chain_only, expected, timeout)
        except (ssl.SSLError, OSError):
            verification = VerificationOutcome.UNTRUSTED
            try:
                tls = _handshake(targets, unverified, expected, timeout)
            except TimeoutError:
                return TlsAttempt(TlsStatus.TIMEOUT, source=host, checked_at=checked_at, detail="TLS handshake timeout")
            except (ssl.SSLError, OSError) as error:
                return TlsAttempt(
                    TlsStatus.HANDSHAKE_FAILED, source=host, checked_at=checked_at,
                    detail=f"TLS handshake failure: {type(error).__name__}",
                )
        else:
            verification = VerificationOutcome.VERIFIED
            hostname_outcome = HostnameOutcome.MISMATCH
            tls = chain_tls
    except ssl.SSLError as error:
        return TlsAttempt(
            TlsStatus.HANDSHAKE_FAILED, source=host, checked_at=checked_at,
            detail=f"TLS handshake failure: {type(error).__name__}",
        )
    except OSError as error:
        return TlsAttempt(
            TlsStatus.HANDSHAKE_FAILED, source=host, checked_at=checked_at,
            detail=f"TLS connection failure: {type(error).__name__}",
        )
    else:
        verification = VerificationOutcome.VERIFIED
        hostname_outcome = HostnameOutcome.VERIFIED

    with tls:
        record, dns_names, ip_names = _certificate_from_socket(
            tls, host=host, checked_at=checked_at,
            verification=verification, hostname_verification=hostname_outcome,
        )
    if record.fingerprint_sha256 is None:
        return TlsAttempt(TlsStatus.NO_CERTIFICATE, source=host, checked_at=checked_at, detail="No certificate supplied")
    san_match = hostname_matches_sans(expected, dns_names, ip_names)
    state = classify_validity(record.not_before, record.not_after, now=now)
    if state is ValidityState.EXPIRED:
        verification = VerificationOutcome.EXPIRED
        status = TlsStatus.EXPIRED
    elif state is ValidityState.NOT_YET_VALID:
        verification = VerificationOutcome.NOT_YET_VALID
        status = TlsStatus.NOT_YET_VALID
    elif hostname_outcome is HostnameOutcome.MISMATCH or san_match is False:
        hostname_outcome = HostnameOutcome.MISMATCH
        status = TlsStatus.HOSTNAME_MISMATCH
    elif verification is not VerificationOutcome.VERIFIED:
        status = TlsStatus.UNTRUSTED_ISSUER
    else:
        status = TlsStatus.FOUND
    record = CertificateEvidence(
        **{
            **record.__dict__, "verification": verification,
            "hostname_verification": hostname_outcome, "san_hostname_match": san_match,
        }
    )
    return TlsAttempt(
        status, data=record, source=host, checked_at=checked_at,
        detail=f"TLS certificate {status.value}; not a verdict about legitimacy",
    )


__all__ = [
    "CertificateChannel", "VerificationOutcome", "HostnameOutcome", "TlsStatus",
    "ValidityState", "TlsTargetBlocked", "CertificateEvidence", "TlsAttempt",
    "CertificateConflict", "CertificateConsistency", "normalize_fingerprint",
    "fingerprint_sha256", "canonicalize_sans", "classify_validity",
    "hostname_matches_sans", "reconcile_certificates", "collect_live_certificate",
    "lookup_certificates",
]
