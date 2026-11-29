"""Single-URL risk evaluation.

This is the Python implementation of the URL Risk Evaluator surface. It reuses
the existing engine rather than duplicating it:

- normalization/confusables/TLD lists from ``core.normalize`` / ``core.lures``
- live DNS/RDAP/TLS/ASN collection from ``core.resolver.DynamicResolver``
- optional browser inspection from ``core.inspection.browser.BrowserService``
- confidence and business-impact models from ``core.analysis``

Scoring here is lexical/observed signal summation, matching the URL evaluator
contract. It does not use the brand-candidate scorer and therefore cannot alter
scan scoring behaviour.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from core.analysis import assess_business_impact, calculate_confidence
from core.analysis.risk import compute_domain_similarity
from core.confusables import skeleton
from core.enrichment.models import LookupStatus
from core.inspection.browser import navigation_result_to_schema
from core.inspection.network import is_prohibited_address
from core.lures import RISKY_TLDS, TYPO_TLDS, tld_of
from core.models import Candidate, DnsFacts, Signal
from core.normalize import (
    has_mixed_script,
    normalize,
    registrable_domain,
    to_ascii,
)
from core.resolver import COUNTRY_INFO, DynamicResolver
from core.schemas import (
    InspectionResultSchema,
    UrlInfrastructureSchema,
    UrlRegistrationSchema,
    UrlRiskEvaluation,
    UrlRiskSignalSchema,
)

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "data" / "fixtures" / "dns_fixture.json"

URL_LURE_TOKENS = (
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "account", "billing", "payment", "wallet", "banking",
    "auth", "oauth", "sso", "reset", "password", "confirm", "suspended",
    "unlock", "update", "webmail", "support", "helpdesk",
)
REDIRECT_PARAM_RE = re.compile(
    r"(?:next|redirect|redir|url|return|returnurl|continue|dest|target)=",
    re.IGNORECASE,
)
BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".lan", ".home", ".corp", ".localhost")


class UrlRiskError(ValueError):
    """Raised for a URL that cannot be evaluated safely."""


def _sig(key: str, label: str, points: int, evidence: str, provenance: str) -> Signal:
    return Signal(
        key=key, label=label, points=points, evidence=evidence, provenance=provenance
    )


def _severity(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 35:
        return "WATCH"
    return "LOW"


def _prepare(raw_url: str) -> tuple[str, str, str, str, str, bool]:
    """Return (target_url, hostname, ascii_host, registrable, scheme, had_userinfo)."""
    raw = (raw_url or "").strip()
    if not raw:
        raise UrlRiskError("url must be a non-empty string")
    if len(raw) > 2048:
        raise UrlRiskError("url is too long")
    if re.match(r"^(javascript|data|file|vbscript|blob):", raw, re.IGNORECASE):
        raise UrlRiskError("Only http and https URLs can be evaluated")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.IGNORECASE):
        raw = f"https://{raw}"

    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise UrlRiskError(f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise UrlRiskError("Only http and https URLs can be evaluated")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise UrlRiskError("URL has no hostname")

    if host == "localhost" or host.endswith(BLOCKED_HOST_SUFFIXES):
        raise UrlRiskError("Local and internal hostnames cannot be evaluated")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and is_prohibited_address(literal):
        raise UrlRiskError("Target address is not a public destination")

    # Drop userinfo from the navigation target; credentials in a URL are
    # themselves a signal, but must never be sent to the inspected host.
    had_userinfo = bool(parts.username or parts.password)
    netloc = parts.hostname or host
    if port is not None:
        netloc = f"{netloc}:{port}"
    target_url = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))

    ascii_host = to_ascii(host) or host
    registrable = registrable_domain(ascii_host) or ascii_host
    return target_url, host, ascii_host, registrable, scheme, had_userinfo


def _failed_inspection(domain: str, url: str, reason: str) -> InspectionResultSchema:
    return InspectionResultSchema(
        domain=domain,
        url=url,
        final_url=url,
        title=None,
        visible_text="",
        metadata={},
        brand_mentions=[],
        images=[],
        forms=[],
        redirects=[],
        screenshots={},
        errors=[reason],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=0,
    )


def _registration_from(enrichment: Any, facts: DnsFacts | None) -> UrlRegistrationSchema:
    rdap = None
    if enrichment is not None:
        result = getattr(enrichment, "rdap", None)
        if result is not None and result.status == LookupStatus.FOUND:
            rdap = result.data

    registration_date = getattr(rdap, "registration_date", None)
    expiration_date = getattr(rdap, "expiration_date", None)
    registrar = (facts.registrar if facts else None) or getattr(rdap, "registrar", None)
    statuses = list(getattr(rdap, "domain_statuses", ()) or ())
    nameservers = list(getattr(rdap, "nameservers", ()) or ())
    if not nameservers and facts is not None:
        nameservers = list(facts.ns_records)

    created_days_ago = facts.created_days_ago if facts is not None else None
    if created_days_ago is None and registration_date:
        created_days_ago = _days_since(registration_date)

    return UrlRegistrationSchema(
        registrar=registrar or None,
        registration_date=registration_date or None,
        expiration_date=expiration_date or None,
        created_days_ago=created_days_ago,
        abuse_contact=(facts.abuse_contact if facts else None) or None,
        statuses=statuses,
        nameservers=nameservers,
    )


def _days_since(value: str) -> int | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - parsed).days)
    except (ValueError, TypeError):
        return None


def _public_ips(values: list[str] | tuple[str, ...]) -> list[str]:
    """Drop addresses that must never be echoed to a client.

    A hostname can resolve to RFC1918/link-local/documentation space even when
    the literal URL looked public. The browser blocks navigation to those
    destinations; the response must not leak them either.
    """
    out: list[str] = []
    for value in dict.fromkeys(values):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if is_prohibited_address(address):
            continue
        out.append(value)
    return out


def _infrastructure_from(
    facts: DnsFacts | None, enrichment: Any
) -> UrlInfrastructureSchema:
    ips: list[str] = []
    if facts is not None:
        ips = _public_ips([*facts.a_records, *facts.aaaa_records])

    # IP network registration is collected separately from DnsFacts; promote the
    # organisation/country it provides rather than showing blanks.
    network = None
    if enrichment is not None:
        infra = getattr(enrichment, "infrastructure", ()) or ()
        if infra:
            registration = getattr(infra[0], "registration", None)
            if registration is not None and registration.status == LookupStatus.FOUND:
                network = registration.data

    country_code = (facts.country if facts else None) or getattr(
        network, "country_code", None
    )
    country_name = None
    if country_code and country_code in COUNTRY_INFO:
        country_name = COUNTRY_INFO[country_code][0]

    asn = facts.asn if facts else None
    handle = getattr(network, "handle", None)
    if not asn and isinstance(handle, str) and re.fullmatch(r"AS\d+", handle):
        asn = handle

    netblock = facts.netblock if facts else None
    if not netblock and network is not None:
        start = getattr(network, "start_address", None)
        end = getattr(network, "end_address", None)
        if start and end:
            netblock = f"{start} - {end}"

    return UrlInfrastructureSchema(
        ips=ips,
        mx_records=list(facts.mx_records) if facts else [],
        ns_records=list(facts.ns_records) if facts else [],
        spf=facts.spf if facts else None,
        dmarc=facts.dmarc if facts else None,
        asn=asn,
        asn_org=(facts.asn_org if facts else None) or getattr(network, "name", None),
        country_code=country_code,
        country_name=country_name,
        region=facts.region if facts else None,
        netblock=netblock,
        infra_role=facts.infra_role if facts else None,
        rdns=facts.rdns if facts else None,
        tls_issuer=facts.tls_issuer if facts else None,
        tls_subject=facts.tls_subject if facts else None,
        tls_not_before=facts.tls_not_before if facts else None,
        tls_not_after=facts.tls_not_after if facts else None,
        tls_fingerprint=facts.tls_fingerprint if facts else None,
    )


def _live(facts: DnsFacts | None) -> bool:
    return bool(facts is not None and facts.source == "LIVE PUBLIC")


def _build_signals(
    *,
    scheme: str,
    host: str,
    ascii_host: str,
    registrable: str,
    parts_netloc_had_userinfo: bool,
    port: int | None,
    path_query: str,
    reference_brand: str | None,
    brand_label: str | None,
    facts: DnsFacts | None,
    inspection: InspectionResultSchema,
) -> tuple[list[Signal], int | None]:
    signals: list[Signal] = []
    similarity: int | None = None

    if scheme == "http":
        signals.append(_sig(
            "insecure_http", "Unencrypted HTTP scheme", 12,
            "Submitted scheme is http", "lexical",
        ))
    if parts_netloc_had_userinfo:
        signals.append(_sig(
            "url_userinfo", "Credentials / @ obfuscation inside URL authority", 22,
            "URL contains @ userinfo before the hostname", "lexical",
        ))

    try:
        ipaddress.ip_address(host)
        is_ip_host = True
    except ValueError:
        is_ip_host = False
    if is_ip_host:
        signals.append(_sig(
            "ip_host_url", "Direct IP address used instead of a domain name", 20,
            f"Host={ascii_host}", "lexical",
        ))
    if port is not None and port not in (80, 443):
        signals.append(_sig(
            "non_standard_port", f"Non-standard web port :{port}", 10,
            f"Port {port} observed in URL", "lexical",
        ))

    label_count = len([lbl for lbl in ascii_host.split(".") if lbl])
    if label_count >= 4:
        signals.append(_sig(
            "deep_subdomain", f"Deep subdomain nesting ({label_count} labels)", 10,
            ascii_host, "lexical",
        ))
    if any(lbl.startswith("xn--") for lbl in ascii_host.split(".")) or has_mixed_script(host):
        signals.append(_sig(
            "idn_punycode", "Punycode / mixed-script internationalized domain", 18,
            ascii_host, "lexical",
        ))

    tld = tld_of(registrable)
    if tld in RISKY_TLDS or tld in TYPO_TLDS:
        signals.append(_sig(
            "risky_tld", f"Elevated-abuse or typo TLD .{tld}", 8,
            f"Registrable TLD .{tld}", "static",
        ))

    haystack = f"{ascii_host}{path_query}".lower()
    matched = [tok for tok in URL_LURE_TOKENS if tok in haystack]
    if matched:
        signals.append(_sig(
            "url_lure_tokens", "Credential or account lure keywords in URL",
            min(18, 6 + len(matched) * 4), ", ".join(matched[:4]), "lexical",
        ))
    if REDIRECT_PARAM_RE.search(path_query):
        signals.append(_sig(
            "redirect_query_param", "Open-redirect style query parameter present", 8,
            path_query[:80], "lexical",
        ))

    if reference_brand and brand_label:
        host_label = registrable.split(".")[0].lower()
        similarity = compute_domain_similarity(brand_label, host_label)
        same_domain = registrable.lower() == reference_brand.lower()
        if not same_domain:
            if skeleton(host_label) == skeleton(brand_label):
                signals.append(_sig(
                    "homoglyph_clone",
                    f"Visually identical to protected brand ({reference_brand})", 28,
                    f"{registrable} vs {reference_brand}", "lexical",
                ))
            elif brand_label in ascii_host.lower():
                signals.append(_sig(
                    "brand_embedded",
                    "Protected brand string embedded inside external host", 24,
                    f"'{brand_label}' inside '{ascii_host}'", "lexical",
                ))
            elif similarity >= 70:
                signals.append(_sig(
                    "lookalike_similarity",
                    f"High lexical similarity ({similarity}%) to {reference_brand}", 18,
                    f"{registrable} ~ {reference_brand}", "lexical",
                ))

    if _live(facts):
        assert facts is not None
        if facts.created_days_ago is not None and facts.created_days_ago < 30:
            signals.append(_sig(
                "newly_registered_30d",
                f"Newly registered domain ({facts.created_days_ago} days old)", 18,
                f"Registered {facts.created_days_ago} days ago", "observed",
            ))
        elif facts.created_days_ago is not None and facts.created_days_ago < 90:
            signals.append(_sig(
                "newly_registered_90d",
                f"Young domain registration ({facts.created_days_ago} days old)", 10,
                f"Registered {facts.created_days_ago} days ago", "observed",
            ))
        if facts.mx_records and (not facts.spf or not facts.dmarc):
            signals.append(_sig(
                "weak_mail_auth",
                "Mail-enabled host missing SPF or DMARC enforcement", 6,
                f"SPF={'present' if facts.spf else 'absent'}, "
                f"DMARC={'present' if facts.dmarc else 'absent'}",
                "observed",
            ))

    inspection_ok = not inspection.errors
    if inspection_ok:
        forms = inspection.forms
        has_payment = any(f.form_type == "payment" for f in forms)
        has_credential = any(f.form_type in ("login", "otp") for f in forms)
        has_external = any(f.external_destination for f in forms)
        if has_payment:
            signals.append(_sig(
                "payment_form", "Payment / card collection form observed in HTML", 24,
                f"{len(forms)} form(s) parsed at {inspection.final_url}", "observed",
            ))
        elif has_credential:
            signals.append(_sig(
                "credential_form", "Login / credential harvesting form observed in HTML", 16,
                f"Title: {inspection.title or 'Untitled'}", "observed",
            ))
        if has_external:
            destination = next(
                (f.destination_domain for f in forms if f.destination_domain), "External destination"
            )
            signals.append(_sig(
                "external_form_action", "Form submits data to an external domain", 14,
                destination, "observed",
            ))

        if len(inspection.redirects) >= 2:
            signals.append(_sig(
                "multi_hop_redirect",
                f"Multi-hop HTTP redirect chain ({len(inspection.redirects)} hops)", 8,
                f"{inspection.url} -> {inspection.final_url}", "observed",
            ))
        elif len(inspection.redirects) == 1:
            hop = inspection.redirects[0]
            try:
                from_h = urlsplit(hop.from_url).hostname
                to_h = urlsplit(hop.to_url).hostname
            except ValueError:
                from_h = to_h = None
            if from_h and to_h and from_h != to_h:
                signals.append(_sig(
                    "cross_domain_redirect", "Cross-domain redirect observed", 8,
                    f"{from_h} -> {to_h}", "observed",
                ))

    return signals, similarity


async def evaluate_url_risk(
    raw_url: str,
    reference_brand: str | None = None,
    *,
    browser_service: Any | None = None,
    resolver: Any | None = None,
    inspection: InspectionResultSchema | None = None,
) -> UrlRiskEvaluation:
    target_url, host, ascii_host, registrable, scheme, had_userinfo = _prepare(raw_url)

    brand_host: str | None = None
    brand_label: str | None = None
    if reference_brand and reference_brand.strip():
        brand_host = to_ascii(normalize(reference_brand.strip()))
        brand_reg = registrable_domain(brand_host) or brand_host
        brand_host = brand_reg
        brand_label = brand_reg.split(".")[0].lower()

    facts: DnsFacts | None = None
    enrichment: Any = None
    if resolver is None:
        resolver = DynamicResolver(FIXTURE_PATH, online=True)
    try:
        facts, enrichment = await asyncio.to_thread(resolver.resolve, host, registrable)
    except Exception:  # noqa: BLE001 - collection failure is missing evidence, not a crash
        facts, enrichment = None, None

    if inspection is None:
        if browser_service is not None:
            try:
                nav = await browser_service.inspect(
                    target_url, brand=brand_host or registrable
                )
                inspection = navigation_result_to_schema(
                    nav, brand=brand_host or registrable
                )
            except Exception as exc:  # noqa: BLE001 - surfaced as inspection error evidence
                inspection = _failed_inspection(host, target_url, f"Inspection failed: {exc}")
        else:
            inspection = _failed_inspection(
                host, target_url, "Website inspection service unavailable"
            )

    parts = urlsplit(target_url)
    try:
        port = parts.port
    except ValueError:
        port = None

    signals, similarity = _build_signals(
        scheme=scheme,
        host=host,
        ascii_host=ascii_host,
        registrable=registrable,
        parts_netloc_had_userinfo=had_userinfo,
        port=port,
        path_query=f"{parts.path}?{parts.query}" if parts.query else parts.path,
        reference_brand=brand_host,
        brand_label=brand_label,
        facts=facts,
        inspection=inspection,
    )

    risk_score = min(100, sum(s.points for s in signals))
    candidate = Candidate(
        domain=ascii_host,
        ascii_form=ascii_host,
        registrable=registrable,
        family="url_inspection",
        rule="url_risk_check",
        technique="url_impersonation_check" if brand_host else "url_risk_check",
        importance="Very High" if risk_score >= 75 else "High" if risk_score >= 55 else "Medium",
        weight=risk_score,
        provenance=(("source", "url_risk_framework"),),
    )
    inspection_dict = inspection.model_dump()
    confidence = calculate_confidence(candidate, facts, inspection_dict, None)
    impact = assess_business_impact(
        brand_host or registrable,
        risk_score,
        signals,
        similarity or 0,
        inspection=inspection_dict,
        threat_intel=None,
        related_domains_count=0,
    )

    return UrlRiskEvaluation(
        url=inspection.url,
        final_url=inspection.final_url,
        hostname=ascii_host,
        registrable=registrable,
        reference_brand=brand_host,
        risk_score=risk_score,
        severity=_severity(risk_score),
        confidence_score=confidence.confidence_score,
        confidence_level=confidence.confidence_level,
        confidence_factors=confidence.corroborating_factors,
        confidence_missing=confidence.missing_evidence,
        similarity_pct=similarity,
        signals=[
            UrlRiskSignalSchema(
                key=s.key,
                label=s.label,
                points=s.points,
                evidence=s.evidence,
                provenance=s.provenance,
            )
            for s in signals
        ],
        registration=_registration_from(enrichment, facts),
        infrastructure=_infrastructure_from(facts, enrichment),
        inspection=inspection,
        business_impact=asdict(impact),
        evaluated_at=datetime.now(timezone.utc),
    )
