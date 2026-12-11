"""Normalize existing provider results into EvidenceObservation records.

These adapters do not call providers. They translate the project's existing
``LookupResult``/``DnsFacts``/``DomainEnrichment`` types into the normalized
evidence model, preserving original observation timestamps and attribution.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from core.enrichment.infrastructure import project_infrastructure
from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    LookupResult,
    LookupStatus,
)
from core.models import DnsFacts
from core.verification import EvidencePolarity

from .freshness import DEFAULT_TTL_SECONDS as EVIDENCE_TTL_SECONDS
from .freshness import FreshnessState, freshness_for_evidence
from .evidence import (
    CollectionOutcome,
    CollectionStatus,
    EvidenceObservation,
    EvidenceType,
    ObservationFreshness,
    ObservationPolarity,
    Provenance,
    SourceIndependence,
    VerificationDimension,
    EntityScope,
    make_observation,
)

# Single TTL policy lives in core.intelligence.freshness; this alias preserves
# the existing public name used by adapters and tests.
EMPTY_RESULT_TTL_SECONDS = 60

# Provenance is derived from the *mechanism* that produced an observation, not
# from the presence of a source string and a timestamp. A source plus a time is
# necessary but never sufficient: an untyped or synthetic record stays untyped.
_NATIVE_DNS_SOURCES = frozenset({
    "system dns", "dns", "ptr", "ip infrastructure", "reverse dns",
})
_NATIVE_PREFIXES = ("rdap:", "rdap.org", "ct:", "tls:", "certificate transparency:")
_LOCAL_INSPECTION_SOURCES = frozenset({
    "local-inspection", "local-url-inspection", "browser", "local-visual-analysis",
})
_EXTERNAL_PROVIDERS = frozenset({
    "virustotal", "urlhaus", "ipinfo", "ipinfo:lite", "whoisjson",
    "whois freaks", "whoisxml", "dnsniffer", "reputation", "virus total",
})
_FIXTURE_MARKERS = ("fixture", "synthetic", "offline fixture", "controlled fixture")


def _mechanism_provenance(
    *, source: str | None, evidence_type: EvidenceType, status: CollectionStatus
) -> Provenance:
    """Classify how a concrete LookupResult was actually collected.

    Failures, unavailable results and untyped records never gain lineage. Only
    a recognized native collection channel, a direct local observation or an
    identified external provider is promoted; everything else is legacy unknown.
    """
    if status not in {CollectionStatus.OBSERVED, CollectionStatus.CACHE_HIT}:
        return Provenance.LEGACY_UNKNOWN
    raw = str(source or "").strip()
    if not raw or raw.lower() in {"unknown", "none", "n/a"}:
        return Provenance.LEGACY_UNKNOWN
    lowered = raw.lower()
    if any(marker in lowered for marker in _FIXTURE_MARKERS):
        return Provenance.FIXTURE
    if lowered in _NATIVE_DNS_SOURCES or lowered.startswith(_NATIVE_PREFIXES):
        return Provenance.DIRECT_OBSERVATION
    if lowered in _LOCAL_INSPECTION_SOURCES:
        return Provenance.DIRECT_OBSERVATION
    provider = lowered.split(":")[0].strip()
    if provider in _EXTERNAL_PROVIDERS or (
        evidence_type is EvidenceType.THREAT_REPORT and provider not in _NATIVE_DNS_SOURCES
    ):
        return Provenance.PROVIDER_REPORTED
    return Provenance.LEGACY_UNKNOWN


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _expires_at(observed_at: str | None, evidence_type: EvidenceType, *, empty: bool = False) -> str | None:
    if not observed_at:
        return None
    try:
        moment = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    ttl = EMPTY_RESULT_TTL_SECONDS if empty else EVIDENCE_TTL_SECONDS.get(evidence_type, 300)
    return (moment + timedelta(seconds=ttl)).isoformat()


def _status_and_polarity(result: LookupResult) -> tuple[CollectionStatus, EvidencePolarity, bool]:
    if result.status is LookupStatus.FOUND:
        return CollectionStatus.OBSERVED, EvidencePolarity.POSITIVE, False
    if result.status is LookupStatus.NO_RECORDS:
        return CollectionStatus.NO_RECORD, EvidencePolarity.NEGATIVE, True
    if result.status is LookupStatus.NOT_COLLECTED:
        return CollectionStatus.NOT_COLLECTED, EvidencePolarity.INCONCLUSIVE, True
    if result.http_status == 429 or "rate" in (result.detail or "").lower():
        return CollectionStatus.RATE_LIMITED, EvidencePolarity.INCONCLUSIVE, True
    if "timeout" in (result.detail or "").lower():
        return CollectionStatus.TIMEOUT, EvidencePolarity.INCONCLUSIVE, True
    return CollectionStatus.ERROR, EvidencePolarity.INCONCLUSIVE, True


def _lookup_observation(
    *,
    domain: str,
    evidence_type: EvidenceType,
    dimension: VerificationDimension,
    result: LookupResult | None,
    provider_id: str,
    collected_at: str,
    from_cache: bool = False,
    scan_started_at: str | None = None,
    value_formatter=None,
) -> EvidenceObservation | None:
    if result is None or result.status is LookupStatus.NOT_COLLECTED:
        return None
    status, polarity, empty = _status_and_polarity(result)
    # A cached LookupResult retains its original checked_at. If it predates
    # this scan, it was not collected fresh during this scan.
    cached = from_cache or (
        bool(scan_started_at and result.checked_at and result.checked_at < scan_started_at)
    )
    if cached and status is CollectionStatus.OBSERVED:
        status = CollectionStatus.CACHE_HIT
    raw_value = result.data
    if value_formatter and raw_value is not None:
        value = value_formatter(raw_value)
    elif raw_value is None:
        value = result.detail
    else:
        value = str(raw_value)
    expires_at = _expires_at(result.checked_at, evidence_type, empty=empty)
    freshness = freshness_for_evidence(
        evidence_type,
        observed_at=result.checked_at,
        expires_at=expires_at,
        ttl_seconds=(
            EMPTY_RESULT_TTL_SECONDS if empty
            else EVIDENCE_TTL_SECONDS.get(evidence_type)
        ),
    )
    # A failed/timed-out lookup is not a historical observation. Never label
    # it HISTORICAL just because the evidence type is CT.
    if status not in {CollectionStatus.OBSERVED, CollectionStatus.CACHE_HIT}:
        freshness = FreshnessState.UNKNOWN
    return make_observation(
        domain=domain,
        evidence_type=evidence_type,
        dimension=dimension,
        provider_id=provider_id or "unknown",
        upstream_source=result.source or provider_id or "unknown",
        observed_at=result.checked_at,
        collected_at=collected_at,
        expires_at=expires_at,
        freshness=freshness.value,
        polarity=polarity,
        value=value[:256] if value else None,
        status=status,
        error_class=result.detail if polarity is EvidencePolarity.INCONCLUSIVE else None,
        observation_identity=result.detail,
        raw_ref=None,
        # Lineage follows the trusted collection mechanism on this result. A
        # source string and a timestamp alone never upgrade unknown evidence.
        provenance=_mechanism_provenance(
            source=result.source or provider_id,
            evidence_type=evidence_type,
            status=status,
        ),
    )


def _format_records(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value[:4])
    return str(value)


_WHOISJSON_ATTRIBUTION = "WhoisJSON — attribute where feasible"
_WHOISJSON_DATA_USE_RESTRICTIONS: tuple[str, ...] = (
    "ATTRIBUTION_REQUIRED",
    "GDPR_PERSONAL_DATA",
    "NO_OEM_RESALE",
)


def _registration_value_and_metadata(
    data: Any,
    whoisjson_evidence: Mapping[str, Any] | None = None,
    whoisjson_merge: Mapping[str, Any] | None = None,
) -> tuple[str, dict[str, Any], tuple[str, ...]]:
    """Build bounded summary text + structured metadata from supported fields only."""
    wj_fields = (
        whoisjson_evidence.get("fields")
        if isinstance(whoisjson_evidence, Mapping)
        and isinstance(whoisjson_evidence.get("fields"), Mapping)
        else {}
    )
    registrar = getattr(data, "registrar", None)
    registrar_id = None
    wj_registrar = wj_fields.get("registrar")
    if isinstance(wj_registrar, Mapping):
        if not registrar and wj_registrar.get("name"):
            registrar = str(wj_registrar.get("name"))
        if wj_registrar.get("id"):
            registrar_id = str(wj_registrar.get("id"))
    created = getattr(data, "registration_date", None) or wj_fields.get("created")
    changed = wj_fields.get("changed")
    expires = getattr(data, "expiration_date", None) or wj_fields.get("expires")
    statuses = tuple(getattr(data, "domain_statuses", None) or wj_fields.get("status") or ())
    nameservers = tuple(getattr(data, "nameservers", None) or wj_fields.get("nameserver") or ())
    dnssec = wj_fields.get("dnssec")
    whoisserver = wj_fields.get("whoisserver")

    metadata: dict[str, Any] = {}
    parts: list[str] = []
    if registrar:
        reg_text = f"{registrar} (ID {registrar_id})" if registrar_id else str(registrar)
        parts.append(f"registrar={reg_text}")
        metadata["registrar"] = str(registrar)[:128]
        if registrar_id:
            metadata["registrar_id"] = registrar_id[:64]
    if created:
        parts.append(f"created={created}")
        metadata["created"] = str(created)[:64]
    if isinstance(whoisjson_evidence, Mapping) and whoisjson_evidence.get("observed_at"):
        metadata["registration_created_at"] = str(whoisjson_evidence["observed_at"])[:64]
    elif created:
        cleaned_created = _clean_time(str(created))
        if cleaned_created:
            metadata["registration_created_at"] = cleaned_created
    if changed:
        metadata["changed"] = str(changed)[:64]
    if expires:
        parts.append(f"expires={expires}")
        metadata["expires"] = str(expires)[:64]
    if statuses:
        status_preview = ", ".join(str(s) for s in statuses[:3])
        parts.append(f"status={status_preview}")
        metadata["status"] = [str(s)[:64] for s in statuses[:8]]
    if nameservers:
        ns_preview = ", ".join(str(ns) for ns in nameservers[:2])
        parts.append(f"ns={ns_preview}")
        metadata["nameserver"] = [str(ns)[:128] for ns in nameservers[:8]]
    if dnssec:
        metadata["dnssec"] = str(dnssec)[:64]
    if whoisserver:
        metadata["whoisserver"] = str(whoisserver)[:128]

    uncertainty: list[str] = []
    if isinstance(whoisjson_evidence, Mapping):
        obs_status = whoisjson_evidence.get("observed_at_status")
        if obs_status:
            metadata["observed_at_status"] = str(obs_status)[:64]
            if str(obs_status) in {"UTC_UNVERIFIED", "UNKNOWN"}:
                uncertainty.append(f"REGISTRATION_TIME_{obs_status}")
        if whoisjson_evidence.get("redaction_signal") is True:
            metadata["redaction_signal"] = True
            uncertainty.append("REDACTION_PRESERVED")
    if isinstance(whoisjson_merge, Mapping):
        conflicts = whoisjson_merge.get("conflicts") or []
        if conflicts:
            metadata["conflicts"] = [
                str(c.get("field"))[:64] for c in conflicts if isinstance(c, Mapping) and c.get("field")
            ][:8]
            uncertainty.append(f"CONFLICTS_PRESERVED:{len(conflicts)}")

    summary = "; ".join(parts)[:256] if parts else "recorded"
    return summary, metadata, tuple(dict.fromkeys(uncertainty))


def observations_from_enrichment(
    domain: str,
    *,
    enrichment: DomainEnrichment | None = None,
    facts: DnsFacts | None = None,
    threat_intel: Mapping[str, Any] | None = None,
    inspection: Mapping[str, Any] | None = None,
    collected_at: str | None = None,
    from_cache: bool = False,
    scan_started_at: str | None = None,
) -> list[EvidenceObservation]:
    """Build all available observations from one already-collected result set."""
    collected = collected_at or _now()
    out: list[EvidenceObservation] = []
    if enrichment is not None:
        dns: DnsEnrichment = enrichment.dns
        for evidence_type, result, formatter in (
            (EvidenceType.DNS_A, dns.a, _format_records),
            (EvidenceType.DNS_AAAA, dns.aaaa, _format_records),
            (EvidenceType.DNS_MX, dns.mx, _format_records),
            (EvidenceType.DNS_NS, dns.ns, _format_records),
        ):
            observation = _lookup_observation(
                domain=domain, evidence_type=evidence_type, dimension=VerificationDimension.DNS,
                result=result, provider_id=(result.source or "dns").split(":")[0],
                collected_at=collected, from_cache=from_cache,
                scan_started_at=scan_started_at, value_formatter=formatter,
            )
            if observation:
                out.append(observation)

        wj_evidence = getattr(enrichment, "whoisjson_evidence", None)
        wj_merge = getattr(enrichment, "whoisjson_registration_merge", None)
        reg_summary: str | None = None
        reg_meta: dict[str, Any] = {}
        reg_uncertainty: tuple[str, ...] = ()
        if enrichment.rdap.status is LookupStatus.FOUND and enrichment.rdap.data is not None:
            reg_summary, reg_meta, reg_uncertainty = _registration_value_and_metadata(
                enrichment.rdap.data,
                whoisjson_evidence=wj_evidence if isinstance(wj_evidence, Mapping) else None,
                whoisjson_merge=wj_merge if isinstance(wj_merge, Mapping) else None,
            )
        registration = _lookup_observation(
            domain=domain, evidence_type=EvidenceType.RDAP_REGISTRATION,
            dimension=VerificationDimension.REGISTRATION,
            result=enrichment.rdap,
            provider_id=(enrichment.rdap.source or "rdap").split(":")[0],
            collected_at=(
                str(wj_evidence.get("collection_time"))
                if isinstance(wj_evidence, Mapping) and wj_evidence.get("collection_time")
                else collected
            ),
            from_cache=from_cache,
            scan_started_at=scan_started_at,
            value_formatter=lambda data: reg_summary or getattr(data, "registrar", None) or "recorded",
        )
        if registration:
            updates: dict[str, Any] = {}
            if reg_meta:
                updates["comparison_parameters"] = reg_meta
            if reg_uncertainty:
                updates["uncertainty"] = reg_uncertainty
            if isinstance(wj_evidence, Mapping) and "whoisjson" in str(
                enrichment.rdap.source or ""
            ).lower():
                if wj_evidence.get("license_reference"):
                    updates["license_ref"] = str(wj_evidence["license_reference"])[:256]
                updates["attribution"] = _WHOISJSON_ATTRIBUTION
                updates["data_use_restrictions"] = _WHOISJSON_DATA_USE_RESTRICTIONS
                rec_id = wj_evidence.get("request_id") or (
                    str(wj_evidence.get("raw_sha256") or "")[:32] or None
                )
                if rec_id:
                    updates["provider_record_id"] = str(rec_id)[:128]
            if updates:
                registration = replace(registration, **updates)
            out.append(registration)

        certificates = _lookup_observation(
            domain=domain, evidence_type=EvidenceType.CERTIFICATE_OBSERVATION,
            dimension=VerificationDimension.CERTIFICATE,
            result=enrichment.certificates,
            provider_id=(enrichment.certificates.source or "ct").split(":")[0],
            collected_at=collected, from_cache=from_cache,
            scan_started_at=scan_started_at,
            value_formatter=lambda rows: ", ".join(
                sorted({name for cert in rows for name in cert.names})[:4]
            ) if rows else "certificate observed",
        )
        if certificates:
            out.append(certificates)

        # IP registration/PTR evidence + explicit IPinfo provider labels share
        # the single collected-only projection, avoiding duplicate observations
        # while retaining full attribution even when native IP RDAP is absent.
        projected = project_infrastructure(
            enrichment.infrastructure,
            collected_at=collected,
            provider_labels=enrichment.provider_labels or None,
        )
        out.extend(projected.observations)

    if threat_intel:
        positive = bool(
            threat_intel.get("blocklists")
            or (threat_intel.get("malicious_votes") or 0) > 0
            or threat_intel.get("tags")
        )
        status = (
            CollectionStatus.OBSERVED if positive
            else CollectionStatus.NO_RECORD
            if threat_intel.get("status") == "no_records"
            else CollectionStatus.ERROR
        )
        polarity = (
            EvidencePolarity.POSITIVE if positive
            else EvidencePolarity.NEGATIVE
            if status is CollectionStatus.NO_RECORD
            else EvidencePolarity.INCONCLUSIVE
        )
        # Prefer the provider's original analysis time when it is available.
        observed_at = (
            threat_intel.get("last_analysis_at") or threat_intel.get("checked_at")
        )
        source = str(threat_intel.get("source") or "threat-intelligence")
        report_expires = _expires_at(observed_at, EvidenceType.THREAT_REPORT)
        report_freshness = freshness_for_evidence(
            EvidenceType.THREAT_REPORT,
            observed_at=observed_at,
            expires_at=report_expires,
        )
        out.append(make_observation(
            domain=domain,
            evidence_type=EvidenceType.THREAT_REPORT,
            dimension=VerificationDimension.INTELLIGENCE,
            provider_id=source.split(":")[0],
            upstream_source=source,
            observed_at=observed_at,
            collected_at=collected,
            expires_at=report_expires,
            freshness=(
                "STALE" if threat_intel.get("stale") else report_freshness.value
            ),
            polarity=polarity,
            value="abuse reported" if positive else "no known report",
            status=status,
            error_class="stale report" if threat_intel.get("stale") else None,
            observation_identity=str(threat_intel.get("fingerprint") or ""),
            provenance=_mechanism_provenance(
                source=source, evidence_type=EvidenceType.THREAT_REPORT, status=status,
            ),
        ))

    if inspection and (inspection.get("final_url") or inspection.get("title")):
        out.append(make_observation(
            domain=domain,
            evidence_type=EvidenceType.WEBSITE_INSPECTION,
            dimension=VerificationDimension.WEBSITE,
            provider_id="browser",
            upstream_source="local-inspection",
            observed_at=inspection.get("timestamp"),
            collected_at=collected,
            expires_at=_expires_at(inspection.get("timestamp"), EvidenceType.WEBSITE_INSPECTION),
            freshness=freshness_for_evidence(
                EvidenceType.WEBSITE_INSPECTION,
                observed_at=inspection.get("timestamp"),
            ).value,
            polarity=EvidencePolarity.POSITIVE,
            value=str(inspection.get("final_url") or inspection.get("title"))[:256],
            status=CollectionStatus.OBSERVED,
            provenance=_mechanism_provenance(
                source="local-inspection",
                evidence_type=EvidenceType.WEBSITE_INSPECTION,
                status=CollectionStatus.OBSERVED,
            ),
        ))

    # Fixture-origin DNS facts carry their own source; never present them as
    # live observations.
    if enrichment is None and facts is not None and facts.source != "LIVE PUBLIC":
        out.append(make_observation(
            domain=domain,
            evidence_type=EvidenceType.DNS_A,
            dimension=VerificationDimension.DNS,
            provider_id="fixture",
            upstream_source=facts.source,
            observed_at=facts.observed_at,
            collected_at=collected,
            expires_at=_expires_at(facts.observed_at, EvidenceType.DNS_A),
            freshness=freshness_for_evidence(
                EvidenceType.DNS_A, observed_at=facts.observed_at
            ).value,
            polarity=EvidencePolarity.LEGACY,
            value=",".join(facts.a_records) if facts.a_records else "no A records",
            status=CollectionStatus.OBSERVED,
            # Controlled-test status is retained: a fixture never becomes a
            # live observation, regardless of its source or timestamp fields.
            provenance=Provenance.FIXTURE,
        ))
    return out


# ---------------------------------------------------------------------------
# DIE-08: local visual/behavioural observations
# ---------------------------------------------------------------------------

_VISUAL_TRANSFORMS: dict[str, str] = {
    "screenshot_hash": "VISUAL_SCREENSHOT_HASH",
    "structural": "VISUAL_PERCEPTUAL_HASH",
    "logo": "VISUAL_LOGO",
    "favicon": "VISUAL_FAVICON",
    "ocr": "VISUAL_OCR",
    "dom_similarity": "VISUAL_DOM",
    "behavioral": "VISUAL_BEHAVIORAL",
}

_VISUAL_RESTRICTIONS: tuple[str, ...] = (
    "NO_THREAT_VERDICT",
    "PASSIVE_OBSERVATION_ONLY",
    "NO_CREDENTIAL_ENTRY",
    "NO_EXTERNAL_ASSET_FETCH",
    "NO_SCORING_CREDIT",
)


def _visual_outcome(status: str) -> CollectionOutcome:
    normalized = str(status or "").strip().upper()
    if normalized in {"OBSERVED", "SUCCESS"}:
        return CollectionOutcome.SUCCESS_WITH_VALUE
    if normalized in {"NO_RECORD", "NOT_FOUND"}:
        return CollectionOutcome.SUCCESS_WITHOUT_VALUE
    if normalized == "FAILED":
        return CollectionOutcome.FAILED
    # BLOCKED, AMBIGUOUS, BLANK, UNAVAILABLE and unknown states all stay
    # unavailable: none of them may be promoted into a positive observation.
    return CollectionOutcome.UNAVAILABLE


def _visual_value(method: Any) -> str | None:
    """Short, bounded fact string; never raw screenshot text or credentials."""
    details = dict(getattr(method, "details", None) or {})
    if not details:
        details = dict(getattr(method, "value", None) or {})
    parts: list[str] = []
    similarity = getattr(method, "similarity", None)
    if isinstance(similarity, (int, float)):
        parts.append(f"similarity={float(similarity):.4f}")
    for key in ("exact_match", "algorithm_used", "bits", "signature", "form_count"):
        if key in details:
            parts.append(f"{key}={str(details[key])[:64]}")
    reason = str(getattr(method, "reason", "") or "").strip()
    if not parts and reason:
        parts.append(reason[:160])
    if not parts:
        parts.append(str(getattr(method, "status", "UNAVAILABLE")))
    return " ".join(parts)[:256]


def observations_from_visual(
    visual_set: Any,
    *,
    domain: str,
    collected_at: str | None = None,
    tenant_id: str | None = None,
) -> list[EvidenceObservation]:
    """Convert one visual analysis act into additive DIE-03 observations.

    Every observation is URL-scoped, inconclusive and credit-free. A shared
    ``observation_source_group`` plus explicit ``correlated_with`` references
    preserve the fact that hash/DOM/OCR/logo/favicon methods all derive from
    the same screenshot and cannot corroborate one another.
    """
    if visual_set is None or not getattr(visual_set, "enabled", False):
        return []
    collected = collected_at or _now()
    observed_at = getattr(visual_set, "observed_at", None) or collected
    canonical_url = str(getattr(visual_set, "canonical_url", "") or "")
    group = str(
        getattr(visual_set, "source_group", "")
        or f"visual:{canonical_url}:{observed_at}"
    )
    resolved_tenant = tenant_id or getattr(visual_set, "tenant_id", None)
    reference_version = getattr(visual_set, "reference_version", None)
    algorithm_version = getattr(visual_set, "algorithm_version", None)
    uncertainty = tuple(str(item)[:256] for item in getattr(visual_set, "uncertainty", ())[:8])

    screenshot_ref = getattr(visual_set, "screenshot_ref", None) or {}
    screenshot_sha = str(screenshot_ref.get("sha256") or "") if isinstance(screenshot_ref, dict) else ""

    def common_kwargs() -> dict[str, Any]:
        return {
            "domain": domain,
            "evidence_type": EvidenceType.VISUAL_ANALYSIS,
            "dimension": VerificationDimension.WEBSITE,
            "provider_id": "visual-analysis",
            "upstream_source": "local-visual-analysis",
            "observed_at": observed_at,
            "collected_at": collected,
            "expires_at": None,
            "freshness": ObservationFreshness.UNKNOWN.value,
            "polarity": EvidencePolarity.INCONCLUSIVE,
            "evidence_polarity": ObservationPolarity.INCONCLUSIVE,
            "observation_freshness": ObservationFreshness.UNKNOWN,
            "entity_scope": EntityScope.URL,
            "scope_key": canonical_url or None,
            "tenant_id": resolved_tenant,
            "raw_ref": str(screenshot_ref.get("reference_id") or group)[:256],
            "data_use_restrictions": _VISUAL_RESTRICTIONS,
            "observation_source_group": group,
            "uncertainty": uncertainty,
            "current_observation_credit": False,
            "reference_version": reference_version,
        }

    out: list[EvidenceObservation] = []
    if screenshot_sha:
        out.append(make_observation(
            **common_kwargs(),
            value=f"screenshot sha256:{screenshot_sha[:32]}",
            collection_outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
            provenance=Provenance.DIRECT_OBSERVATION,
            algorithm_version="sha256",
            transform_id="VISUAL_SCREENSHOT_HASH",
        ))

    methods = tuple(getattr(visual_set, "methods", ()) or ())
    method_observations: list[EvidenceObservation] = []
    for method in methods:
        outcome = _visual_outcome(str(getattr(method, "status", "UNAVAILABLE")))
        name = str(getattr(method, "method", "unknown"))
        transform_key = _VISUAL_TRANSFORMS.get(name, "VISUAL_ANALYSIS")
        params = dict(getattr(method, "comparison_parameters", {}) or {})
        params = {
            str(key)[:64]: str(value)[:128]
            for key, value in list(params.items())[:12]
        }
        reason_text = str(getattr(method, "reason", "") or params.get("reason", ""))[:256]
        # PIC-06: the test-only bounded fake OCR engine returns fixed text that
        # is explicitly "not a recognition result". It must never be promoted
        # to an OBSERVED/DERIVED (live-shaped) observation: fixture provenance,
        # unavailable outcome, retained parameters for traceability.
        _value_map = getattr(method, "value", None)
        _engine_name = str(params.get("engine") or (
            _value_map.get("engine") if isinstance(_value_map, Mapping) else "") or "")
        _is_fake_ocr = _engine_name == "bounded-fake-ocr"
        if _is_fake_ocr:
            outcome = CollectionOutcome.UNAVAILABLE
        method_observations.append(make_observation(
            **common_kwargs(),
            value=_visual_value(method),
            status=(
                CollectionStatus.OBSERVED
                if outcome is CollectionOutcome.SUCCESS_WITH_VALUE
                else CollectionStatus.ERROR
                if outcome is CollectionOutcome.FAILED
                else CollectionStatus.NOT_COLLECTED
            ),
            collection_outcome=outcome,
            provenance=(
                Provenance.FIXTURE
                if _is_fake_ocr
                else Provenance.DERIVED
                if outcome is CollectionOutcome.SUCCESS_WITH_VALUE
                else Provenance.LEGACY_UNKNOWN
            ),
            derived_from=(out[0].observation_id,) if out else (),
            transform_id=transform_key,
            transformation_version=getattr(method, "algorithm_version", None) or algorithm_version,
            algorithm_version=getattr(method, "algorithm_version", None) or algorithm_version,
            comparison_parameters=params,
            error_class=(
                reason_text if outcome is CollectionOutcome.UNAVAILABLE else None
            ),
            reason_code=(
                "REFERENCE_UNAVAILABLE"
                if "reference" in reason_text.lower() else None
            ),
        ))
    out.extend(method_observations)

    for favicon in getattr(visual_set, "favicon_refs", ())[:4]:
        if not isinstance(favicon, dict):
            continue
        comparison = str(favicon.get("comparison_outcome") or "unavailable")
        compared = comparison in {"exact", "approximate", "different"}
        favicon_observations = make_observation(
            **common_kwargs(),
            value=(
                f"favicon comparison={comparison} source={str(favicon.get('source'))[:24]}"
                f" format={str(favicon.get('format'))[:16]}"
            )[:256],
            observation_identity=f"{str(favicon.get('url'))[:200]}|{comparison}",
            collection_outcome=(
                CollectionOutcome.SUCCESS_WITH_VALUE if compared
                else CollectionOutcome.UNAVAILABLE
            ),
            status=(
                CollectionStatus.OBSERVED if compared
                else CollectionStatus.NOT_COLLECTED
            ),
            provenance=Provenance.DERIVED if compared else Provenance.LEGACY_UNKNOWN,
            derived_from=(out[0].observation_id,) if out else (),
            transform_id="VISUAL_FAVICON",
            transformation_version=algorithm_version,
            algorithm_version=algorithm_version,
            comparison_parameters={
                "comparison_outcome": comparison,
                "source": str(favicon.get("source"))[:32],
                "sha256": str(favicon.get("sha256") or "")[:64],
                "format": str(favicon.get("format") or "")[:16],
                "similarity": str(favicon.get("comparison_similarity", ""))[:16],
            },
            reason_code=(
                "FRAMEWORK_FALLBACK_NOT_COMPARED"
                if favicon.get("source") == "fallback" and not compared else None
            ),
        )
        out.append(favicon_observations)

    # Explicit correlation metadata: all methods of this analysis refer to
    # the same source observation and to each other.
    all_ids = tuple(obs.observation_id for obs in out)
    correlated = tuple(item for item in all_ids)
    return [
        replace(
            obs,
            correlated_with=tuple(oid for oid in correlated if oid != obs.observation_id),
            independence=(
                SourceIndependence.SHARED_UPSTREAM if len(all_ids) > 1
                else SourceIndependence.UNKNOWN
            ),
        )
        for obs in out
    ]


# ---------------------------------------------------------------------------
# DIE-09: time axes, lineage and durable-record normalization
# ---------------------------------------------------------------------------

# Keys are matched literally (case-insensitively) and only from explicit
# source-time/provenance fields. Generic values (registrar names, IP strings,
# ASN text or a provider value copied into another field) never become times.
_SOURCE_FIRST_KEYS = (
    "source_first_seen_at", "source_first_seen", "first_seen_at", "first_seen",
    "firstseen", "available_at", "dataset_first_seen_at",
)
_SOURCE_LAST_KEYS = (
    "source_last_seen_at", "source_last_seen", "last_seen_at", "last_seen",
    "lastseen", "dataset_last_seen_at",
)
_SOURCE_OBSERVED_KEYS = (
    "source_observed_at", "observed_at", "last_analysis_at", "checked_at",
)
_REGISTRATION_KEYS = (
    "registration_created_at", "registration_date", "domain_created_at",
)
_CERTIFICATE_KEYS = (
    "certificate_issuance_at", "certificate_not_before", "tls_not_before",
)
_LINEAGE_KEYS = (
    "license_ref", "attribution", "provenance", "data_use_restrictions",
)


def _read_field(record: Any, name: str) -> Any:
    if isinstance(record, Mapping):
        return record.get(name)
    return getattr(record, name, None)


def _clean_time(value: Any) -> str | None:
    """Return a valid ISO timestamp unchanged; unknown/invalid stays None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return text[:64]


def _first_time(record: Any, names: tuple[str, ...]) -> str | None:
    for name in names:
        value = _clean_time(_read_field(record, name))
        if value is not None:
            return value
    return None


def observation_temporal_view(observation: Any) -> dict[str, Any]:
    """Expose the distinct time axes of one normalized observation.

    PROTEUS collection time is never substituted for a source-reported time,
    and a registration/certificate date is never presented as a first/last seen
    value. Missing source times are reported by name as unknown.
    """
    source_times = _read_field(observation, "source_times")
    if not isinstance(source_times, Mapping):
        source_times = {}
    comparison_params = _read_field(observation, "comparison_parameters")
    if not isinstance(comparison_params, Mapping):
        comparison_params = {}
    names = (
        "source_reported_first_seen_at", "source_reported_last_seen_at",
        "source_observed_at", "registration_created_at", "certificate_issuance_at",
    )
    view: dict[str, Any] = {
        "source_reported_first_seen_at": _clean_time(
            _first_time(source_times, _SOURCE_FIRST_KEYS)
            or _read_field(observation, "source_reported_first_seen_at")
        ),
        "source_reported_last_seen_at": _clean_time(
            _first_time(source_times, _SOURCE_LAST_KEYS)
            or _read_field(observation, "source_reported_last_seen_at")
        ),
        "source_observed_at": _clean_time(
            _first_time(source_times, _SOURCE_OBSERVED_KEYS)
            or _read_field(observation, "observed_at")
        ),
        "registration_created_at": _clean_time(
            _first_time(source_times, _REGISTRATION_KEYS)
            or _first_time(comparison_params, _REGISTRATION_KEYS)
            or _read_field(observation, "registration_created_at")
        ),
        "certificate_issuance_at": _clean_time(
            _first_time(source_times, _CERTIFICATE_KEYS)
            or _read_field(observation, "certificate_issuance_at")
        ),
        "collected_at": _clean_time(_read_field(observation, "collected_at")),
    }
    view["unknown_source_times"] = [
        name for name in names if view.get(name) is None
    ]
    return view


def temporal_index(
    observations: Any, *, prior: Any = None
) -> dict[str, Any]:
    """Derive first/last PROTEUS observation times from collected records.

    Historical evidence is read, never rewritten: repeated observations only
    refresh this derived index. PROTEUS first/last observed uses collection
    times only; an absent collection time stays unknown.
    """
    records = list(observations or []) + list(prior or [])
    collected = sorted(
        value for record in records
        if (value := _clean_time(_read_field(record, "collected_at"))) is not None
    )
    views = [observation_temporal_view(record) for record in records]
    index: dict[str, Any] = {
        "proteus_first_observed_at": collected[0] if collected else None,
        "proteus_last_observed_at": collected[-1] if collected else None,
        "source_reported_first_seen_at": None,
        "source_reported_last_seen_at": None,
        "source_observed_at": None,
        "registration_created_at": None,
        "certificate_issuance_at": None,
        "collected_at": collected[-1] if collected else None,
    }
    for name in (
        "source_reported_first_seen_at", "source_reported_last_seen_at",
        "source_observed_at", "registration_created_at", "certificate_issuance_at",
    ):
        values = sorted(
            view[name] for view in views if view.get(name) is not None
        )
        if not values:
            continue
        earliest = "first" in name or name in (
            "source_observed_at", "registration_created_at", "certificate_issuance_at"
        )
        index[name] = values[0] if earliest else values[-1]
    unknown = set()
    for view in views:
        unknown.update(view.get("unknown_source_times") or ())
    index["unknown_source_times"] = sorted(unknown)
    return index


def derived_lineage(observations: Any) -> dict[str, Any]:
    """Carry source restrictions through any derived/hash/aggregate output."""
    licenses, attributions, restrictions, provenance = set(), set(), set(), set()
    for record in list(observations or []):
        for name in ("license_ref", "attribution", "provenance"):
            value = _read_field(record, name)
            if isinstance(value, str) and value.strip():
                text = value.strip()[:256]
                (licenses if name == "license_ref" else
                 attributions if name == "attribution" else provenance).add(text)
        values = _read_field(record, "data_use_restrictions") or ()
        if isinstance(values, (list, tuple, set)):
            restrictions.update(
                str(value).strip()[:128] for value in values if str(value).strip()
            )
    return {
        "provenance": sorted(provenance)[:8],
        "license_refs": sorted(licenses)[:8],
        "attribution": sorted(attributions)[:8],
        "data_use_restrictions": sorted(restrictions)[:16],
        "temporal": temporal_index(observations),
    }


def observations_from_url_evaluation(
    evaluation: Any, *, tenant_id: str | None = None
) -> list[dict[str, Any]]:
    """Normalize a URL inspection result without calling any provider.

    Source-reported registration/certificate times are preserved in an explicit
    ``source_times`` envelope; unknown times remain null. Local URL inspection
    is not a third-party provider and is never labelled as one.
    """
    if evaluation is None:
        return []
    collected = _clean_time(_read_field(evaluation, "evaluated_at")) or _now()
    host = str(_read_field(evaluation, "hostname") or "").strip()[:253]
    if not host:
        return []
    inspection = _read_field(evaluation, "inspection")
    inspection_payload = (
        inspection.model_dump(mode="json")
        if inspection is not None and hasattr(inspection, "model_dump")
        else dict(inspection) if isinstance(inspection, Mapping) else {}
    )
    registration = _read_field(evaluation, "registration")
    registration_payload = (
        registration.model_dump(mode="json")
        if registration is not None and hasattr(registration, "model_dump")
        else dict(registration) if isinstance(registration, Mapping) else {}
    )
    infrastructure = _read_field(evaluation, "infrastructure")
    infra_payload = (
        infrastructure.model_dump(mode="json")
        if infrastructure is not None and hasattr(infrastructure, "model_dump")
        else dict(infrastructure) if isinstance(infrastructure, Mapping) else {}
    )
    collected_at = _clean_time(inspection_payload.get("timestamp")) or collected
    out: list[dict[str, Any]] = []

    if inspection_payload.get("final_url") or inspection_payload.get("title"):
        obs = make_observation(
            domain=host,
            evidence_type=EvidenceType.WEBSITE_INSPECTION,
            dimension=VerificationDimension.WEBSITE,
            provider_id="local-url-inspection",
            upstream_source="local-url-inspection",
            observed_at=collected_at,
            collected_at=collected,
            freshness=ObservationFreshness.UNKNOWN.value,
            polarity=EvidencePolarity.INCONCLUSIVE,
            value=str(
                inspection_payload.get("final_url") or inspection_payload.get("title")
            )[:256],
            status=CollectionStatus.OBSERVED,
            tenant_id=tenant_id,
            current_observation_credit=False,
            provenance=Provenance.DIRECT_OBSERVATION,
        )
        out.append(obs.to_dict())

    if any(registration_payload.get(key) for key in (
        "registrar", "registration_date", "nameservers", "statuses"
    )):
        source_times = {
            "registration_created_at": registration_payload.get("registration_date"),
        }
        obs = make_observation(
            domain=host,
            evidence_type=EvidenceType.RDAP_REGISTRATION,
            dimension=VerificationDimension.REGISTRATION,
            provider_id="local-url-inspection",
            upstream_source="local-url-inspection",
            observed_at=None,
            collected_at=collected,
            freshness=ObservationFreshness.UNKNOWN.value,
            polarity=EvidencePolarity.INCONCLUSIVE,
            value=str(registration_payload.get("registrar") or "recorded")[:256],
            status=CollectionStatus.OBSERVED,
            tenant_id=tenant_id,
            current_observation_credit=False,
            provenance=Provenance.DIRECT_OBSERVATION,
        )
        record = obs.to_dict()
        record["source_times"] = source_times
        out.append(record)

    cert_fields = (
        "tls_not_before", "tls_not_after", "tls_issuer", "tls_fingerprint"
    )
    if any(infra_payload.get(key) for key in cert_fields):
        obs = make_observation(
            domain=host,
            evidence_type=EvidenceType.CERTIFICATE_OBSERVATION,
            dimension=VerificationDimension.CERTIFICATE,
            provider_id="local-url-inspection",
            upstream_source="local-url-inspection",
            observed_at=None,
            collected_at=collected,
            freshness=ObservationFreshness.UNKNOWN.value,
            polarity=EvidencePolarity.INCONCLUSIVE,
            value=str(infra_payload.get("tls_issuer") or "certificate recorded")[:256],
            status=CollectionStatus.OBSERVED,
            tenant_id=tenant_id,
            current_observation_credit=False,
            provenance=Provenance.DIRECT_OBSERVATION,
        )
        record = obs.to_dict()
        record["source_times"] = {
            "certificate_issuance_at": infra_payload.get("tls_not_before"),
        }
        out.append(record)
    return out[:10]
