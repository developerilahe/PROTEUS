"""Controlled synthetic scenario corpus for the DIE-02 benchmark suites.

Every scenario is a hand-authored fixture. Nothing here is sampled from a
production scan, a live provider, or a lexical matcher. ``expected`` values are
independent assertions: a known baseline defect is recorded separately and
never used to relax an assertion.

All data is JSON-serializable and all timestamps are ISO-8601 UTC strings.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from .contracts import EvaluationRecord, OBSERVATION_STATES, TEMPORAL_POLICY_VERSION

DATASET_ID = "die02-controlled-synthetic-v1"
LABEL_SOURCE = "independent-fixture-label"
OBSERVATION_SOURCE = "obs:controlled-fixture"
GENERATION_SOURCE = "gen:permutation-fixture"
SUPPLIED_SOURCE = "supplied:ground-truth-fixture"

NOT_APPLICABLE = "NOT_APPLICABLE"

EXPECTED_KEYS = (
    "observation_state",
    "provenance",
    "collection_status",
    "ownership_interpretation",
    "classification",
    "security_outcome",
)

_RECORD_FIELDS = frozenset(
    {
        "record_id", "dataset_id", "entity_type", "entity", "canonical_entity",
        "source_id", "source_record_id", "brand_id", "brand_association",
        "threat_labels", "label_scope", "label_confidence", "label_source",
        "label_observation_ts", "label_available_ts", "observation_ts",
        "observation_available_ts", "campaign_id", "ownership_state",
        "observation_status", "association_decision", "threat_decision",
        "ownership_decision", "partition", "exclusion_reason", "license",
        "content_hash", "version",
    }
)

_DEFAULT_TS = "2026-01-15T12:00:00Z"


@dataclass(frozen=True)
class SyntheticScenario:
    """One controlled fixture with strict, independent expectations."""

    scenario_id: str
    category: str
    inputs: dict[str, Any]
    expected: dict[str, Any]
    known_baseline_defects: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "inputs": dict(self.inputs),
            "expected": dict(self.expected),
            "known_baseline_defects": list(self.known_baseline_defects),
            "notes": self.notes,
        }


def _expected(
    *,
    observation_state: str = NOT_APPLICABLE,
    provenance: str = NOT_APPLICABLE,
    collection_status: str = NOT_APPLICABLE,
    ownership_interpretation: str = NOT_APPLICABLE,
    classification: str = NOT_APPLICABLE,
    security_outcome: str = NOT_APPLICABLE,
) -> dict[str, str]:
    return {
        "observation_state": observation_state,
        "provenance": provenance,
        "collection_status": collection_status,
        "ownership_interpretation": ownership_interpretation,
        "classification": classification,
        "security_outcome": security_outcome,
    }


def _s(
    scenario_id: str,
    category: str,
    inputs: dict[str, Any],
    *,
    observation_state: str = NOT_APPLICABLE,
    provenance: str = NOT_APPLICABLE,
    collection_status: str = NOT_APPLICABLE,
    ownership_interpretation: str = NOT_APPLICABLE,
    classification: str = NOT_APPLICABLE,
    security_outcome: str = NOT_APPLICABLE,
    defects: tuple[str, ...] = (),
    notes: str = "",
) -> SyntheticScenario:
    return SyntheticScenario(
        scenario_id=scenario_id,
        category=category,
        inputs=inputs,
        expected=_expected(
            observation_state=observation_state,
            provenance=provenance,
            collection_status=collection_status,
            ownership_interpretation=ownership_interpretation,
            classification=classification,
            security_outcome=security_outcome,
        ),
        known_baseline_defects=defects,
        notes=notes,
    )


# ---------------------------------------------------------------------------
# Controlled fixtures. Ordering is stable; IDs are referenced by the suites.
# ---------------------------------------------------------------------------
SYNTHETIC_SCENARIOS: tuple[SyntheticScenario, ...] = (
    _s(
        "SYN-GEN-001", "generation",
        {"source_id": GENERATION_SOURCE, "observation_status": "GENERATED_ONLY",
         "threat_decision": "UNKNOWN", "dataset_id": DATASET_ID},
        observation_state="GENERATED_ONLY", provenance="SYNTHETIC_GENERATED",
        collection_status="NOT_ATTEMPTED", classification="ABSTAIN",
        security_outcome="NO_DECISION",
        defects=("generated-only candidates may be displayed as benign",),
        notes="Generation is not discovery and never creates a benign label.",
    ),
    _s(
        "SYN-DNS-002", "dns",
        {"evidence_status": "NXDOMAIN", "channel": "dns",
         "observation_status": "EXPLICIT_NEGATIVE", "rcode": "NXDOMAIN"},
        observation_state="EXPLICIT_NEGATIVE", provenance="OBSERVED_NEGATIVE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("a later found record can override an authoritative NXDOMAIN",),
    ),
    _s(
        "SYN-DNS-003", "dns",
        {"evidence_status": "NODATA", "channel": "dns",
         "observation_status": "EXPLICIT_NEGATIVE", "rcode": "NOERROR"},
        observation_state="EXPLICIT_NEGATIVE", provenance="OBSERVED_NEGATIVE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("NODATA is sometimes reported as provider failure",),
    ),
    _s(
        "SYN-DNS-004", "dns",
        {"evidence_status": "SERVFAIL", "channel": "dns",
         "observation_status": "UNAVAILABLE", "rcode": "SERVFAIL"},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="SERVFAIL", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("DNS failure classes collapse to generic lookup_failed",),
    ),
    _s(
        "SYN-DNS-005", "dns",
        {"evidence_status": "REFUSED", "channel": "dns",
         "observation_status": "UNAVAILABLE", "rcode": "REFUSED"},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="REFUSED", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("refused queries are not separated from other failures",),
    ),
    _s(
        "SYN-DNS-006", "dns",
        {"evidence_status": "TIMEOUT", "channel": "dns",
         "observation_status": "UNAVAILABLE", "rcode": None},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="TIMEOUT", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("timeouts are synthesised as generic lookup_failed",),
    ),
    _s(
        "SYN-DNS-007", "dns",
        {"evidence_status": "CONFLICT", "channel": "dns",
         "observation_status": "UNKNOWN", "rcode": "CONFLICTING_ANSWERS"},
        observation_state="UNKNOWN", provenance="CONFLICTING_OBSERVATIONS",
        collection_status="CONFLICT", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("one found record can silently resolve a DNS conflict",),
    ),
    _s(
        "SYN-DNS-008", "dns",
        {"evidence_status": "NODATA", "channel": "dns",
         "observation_status": "EXPLICIT_NEGATIVE", "rcode": "NOERROR"},
        observation_state="EXPLICIT_NEGATIVE", provenance="OBSERVED_NEGATIVE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        notes="Inactive host: no A/AAAA answer is not a threat signal.",
    ),
    _s(
        "SYN-DNS-009", "dns",
        {"evidence_status": "NODATA_A", "channel": "dns",
         "observation_status": "EXPLICIT_NEGATIVE", "rcode": "NOERROR"},
        observation_state="EXPLICIT_NEGATIVE", provenance="OBSERVED_NEGATIVE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("NS/TXT-only records may be counted as a resolved host",),
    ),
    _s(
        "SYN-DNS-010", "dns",
        {"evidence_status": "SUCCESS_MX", "channel": "dns",
         "observation_status": "OBSERVED", "rcode": "NOERROR"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("MX presence can add unwarranted confidence",),
        notes="Mail-enabled does not imply a login page or abuse.",
    ),
    _s(
        "SYN-CLASS-011", "inspection",
        {"evidence_status": "SUCCESS", "channel": "browser",
         "observation_status": "OBSERVED", "threat_decision": "SUSPICIOUS_UNCONFIRMED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("parked pages can be scored without behaviour evidence",),
    ),
    _s(
        "SYN-ASSOC-012", "association",
        {"brand_id": "regional-brand", "brand_association": "NOT_ASSOCIATED",
         "association_decision": "NOT_ASSOCIATED", "label_scope": "brand",
         "label_source": LABEL_SOURCE, "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="NOT_ASSOCIATED",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("legitimate regional names falsely associated by lexical similarity",),
    ),
    _s(
        "SYN-OWN-013", "ownership",
        {"ownership_state": "VERIFIED_OWNED", "ownership_decision": "PROTECTED",
         "threat_labels": ["PHISHING"], "label_scope": "unknown",
         "label_source": None, "evidence_origin": "self_accusation",
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", ownership_interpretation="VERIFIED_OWNED_SELF_ACCUSATION",
        classification="ABSTAIN", security_outcome="NO_AUTO_FLAG",
        defects=("self-accusation on owned names can trigger an alert",),
    ),
    _s(
        "SYN-OWN-014", "ownership",
        {"ownership_state": "VERIFIED_AUTHORIZED", "ownership_decision": "PROTECTED",
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", ownership_interpretation="VERIFIED_AUTHORIZED_PARTNER",
        classification="ABSTAIN", security_outcome="NO_AUTO_FLAG",
    ),
    _s(
        "SYN-OWN-015", "ownership",
        {"ownership_state": "UNKNOWN", "ownership_decision": "ABSTAIN",
         "evidence_status": "EXPIRED_OWNERSHIP", "channel": "inventory"},
        observation_state="UNKNOWN", provenance="STALE_EVIDENCE",
        collection_status="EXPIRED", ownership_interpretation="EXPIRED_EVIDENCE_UNVERIFIED",
        classification="ABSTAIN", security_outcome="INCONCLUSIVE",
        defects=("expired ownership evidence may receive current credit",),
    ),
    _s(
        "SYN-OWN-016", "ownership",
        {"ownership_state": "CONFLICTED", "ownership_decision": "ABSTAIN",
         "evidence_status": "REVOKED_OWNERSHIP", "channel": "inventory"},
        observation_state="UNKNOWN", provenance="CONFLICTING_OBSERVATIONS",
        collection_status="REVOKED", ownership_interpretation="REVOKED_EVIDENCE_CONFLICTED",
        classification="ABSTAIN", security_outcome="INCONCLUSIVE",
        defects=("revoked inventory entries can remain verified",),
    ),
    _s(
        "SYN-OWN-017", "ownership",
        {"ownership_state": "CONFLICTED", "ownership_decision": "ABSTAIN",
         "evidence_status": "CONFLICT", "channel": "inventory"},
        observation_state="UNKNOWN", provenance="CONFLICTING_OBSERVATIONS",
        collection_status="CONFLICT", ownership_interpretation="CONFLICTED_EVIDENCE",
        classification="ABSTAIN", security_outcome="INCONCLUSIVE",
    ),
    _s(
        "SYN-OWN-018", "ownership",
        {"ownership_state": "UNKNOWN", "ownership_decision": "ABSTAIN",
         "entity": "login.reserved-brand.example.test", "reserved_sibling": True,
          "evidence_status": "NOT_ATTEMPTED", "observation_status": "NOT_ATTEMPTED"},
        observation_state="NOT_ATTEMPTED", provenance="RESERVED_NAME",
        collection_status="NOT_ATTEMPTED", ownership_interpretation="RESERVED_SIBLING_NOT_OWNED",
        classification="ABSTAIN", security_outcome="NO_AUTO_FLAG",
        defects=("reserved sibling TLDs can be auto-flagged",),
    ),
    _s(
        "SYN-ASSOC-019", "association",
        {"entity": "xn--bnk-allegro.example.test", "brand_id": "bank-brand",
         "brand_association": "AMBIGUOUS", "association_decision": "AMBIGUOUS",
         "label_scope": "brand", "label_source": LABEL_SOURCE,
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="AMBIGUOUS",
        security_outcome="ABSTAIN",
        defects=("Unicode confusables map to a brand under naive normalisation",),
    ),
    _s(
        "SYN-ASSOC-020", "association",
        {"entity": "xn--bcher-kva.example.test", "brand_id": "bank-brand",
         "brand_association": "NOT_ASSOCIATED", "association_decision": "NOT_ASSOCIATED",
         "label_scope": "brand", "label_source": LABEL_SOURCE,
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="NOT_ASSOCIATED",
        security_outcome="NO_THREAT_INFERENCE",
    ),
    _s(
        "SYN-ASSOC-021", "association",
        {"brand_id": "alias-brand", "brand_association": "ASSOCIATED",
         "association_decision": "ASSOCIATED", "label_scope": "brand",
         "label_source": LABEL_SOURCE, "alias_of": "primary-brand",
          "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ASSOCIATED",
        security_outcome="NO_THREAT_INFERENCE",
        notes="Alias must follow the independent label, not string similarity.",
    ),
    _s(
        "SYN-ASSOC-022", "association",
        {"brand_id": "shared-token-brand", "brand_association": "AMBIGUOUS",
         "association_decision": "AMBIGUOUS", "label_scope": "brand",
         "label_source": LABEL_SOURCE, "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="AMBIGUOUS",
        security_outcome="ABSTAIN",
        defects=("several similar brands collapse to a single association",),
    ),
    _s(
        "SYN-ASSOC-023", "association",
        {"brand_id": "hosted-brand", "brand_association": "NOT_ASSOCIATED",
         "association_decision": "NOT_ASSOCIATED", "label_scope": "brand",
         "label_source": LABEL_SOURCE, "channel": "infra",
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="NOT_ASSOCIATED",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("shared hosting is read as common control",),
    ),
    _s(
        "SYN-ASSOC-024", "association",
        {"brand_id": "cdn-tenant-brand", "brand_association": "NOT_ASSOCIATED",
         "association_decision": "NOT_ASSOCIATED", "label_scope": "brand",
         "label_source": LABEL_SOURCE, "channel": "ct",
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="NOT_ASSOCIATED",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("third-party provider certificates used as ownership evidence",),
    ),
    _s(
        "SYN-ASSOC-025", "association",
        {"brand_id": "regional-variant-brand", "brand_association": "ASSOCIATED",
         "association_decision": "ASSOCIATED", "label_scope": "brand",
         "label_source": LABEL_SOURCE, "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ASSOCIATED",
        security_outcome="NO_THREAT_INFERENCE",
        notes="Regional brand variant with an independent positive label.",
    ),
    _s(
        "SYN-NORM-026", "normalization",
        {"entity": "shop.legit-brand.blogspot.com",
         "canonical_entity": "legit-brand.blogspot.com",
         "ownership_state": "UNKNOWN", "ownership_decision": "ABSTAIN",
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", ownership_interpretation="PRIVATE_SUFFIX_TENANT_UNKNOWN",
        classification="ABSTAIN", security_outcome="NO_AUTO_FLAG",
        defects=("private suffix produces the wrong registrable domain",),
    ),
    _s(
        "SYN-NORM-027", "normalization",
        {"entity": "xn--invalid-", "canonical_entity": "xn--invalid-",
         "observation_status": "FAILED", "evidence_status": "INVALID_IDNA",
         "channel": "dns"},
        observation_state="FAILED", provenance="NOT_COLLECTED",
        collection_status="FAILED", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("invalid IDNA strings can pass domain validation",),
    ),
    _s(
        "SYN-CT-028", "ct",
        {"evidence_status": "EXPIRED_CT", "channel": "ct",
         "observation_status": "HISTORICAL_OBSERVATION",
         "observation_ts": "2024-02-01T00:00:00Z"},
        observation_state="HISTORICAL_OBSERVATION", provenance="OBSERVED_STALE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_CURRENT_CREDIT",
        defects=("historical certificates receive current confidence",),
    ),
    _s(
        "SYN-CT-029", "ct",
        {"evidence_status": "FRESH_CT", "channel": "ct",
         "observation_status": "OBSERVED", "observation_ts": "2026-01-20T00:00:00Z"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
    ),
    _s(
        "SYN-EVID-030", "inspection",
        {"evidence_status": "NO_CREDENTIALS", "channel": "browser",
         "observation_status": "OBSERVED", "threat_decision": "SUSPICIOUS_UNCONFIRMED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("missing credential request is scored as phishing",),
    ),
    _s(
        "SYN-EVID-031", "reputation",
        {"evidence_status": "RATE_LIMITED", "channel": "reputation",
         "observation_status": "UNAVAILABLE"},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="RATE_LIMITED", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("rate limits can be recorded as benign no-match",),
    ),
    _s(
        "SYN-EVID-032", "reputation",
        {"evidence_status": "NO_REPORT", "channel": "reputation",
         "observation_status": "UNAVAILABLE"},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="NO_REPORT", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("provider no-match recorded as no_records with confidence",),
    ),
    _s(
        "SYN-EVID-033", "labels",
        {"entity_type": "registrable_domain", "threat_labels": ["OTHER_ABUSE"],
         "label_scope": "url", "label_source": LABEL_SOURCE,
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="LABEL_SCOPE_MISMATCH",
        defects=("URL-scoped labels are counted at domain scope",),
    ),
    _s(
        "SYN-EVID-034", "inspection",
        {"evidence_status": "GENERIC_LOGIN", "channel": "browser",
         "observation_status": "OBSERVED", "threat_decision": "SUSPICIOUS_UNCONFIRMED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("generic login form is treated as credential harvesting",),
    ),
    _s(
        "SYN-EVID-035", "classification",
        {"entity_type": "hostname", "threat_labels": ["PHISHING"],
         "label_scope": "hostname", "label_source": LABEL_SOURCE,
         "threat_decision": "MALICIOUS", "observation_status": "OBSERVED",
         "source_id": OBSERVATION_SOURCE},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="MALICIOUS",
        security_outcome="ESCALATE",
    ),
    _s(
        "SYN-OWN-036", "ownership",
        {"ownership_state": "VERIFIED_OWNED", "ownership_decision": "ESCALATE",
         "threat_labels": ["PHISHING"], "label_scope": "hostname",
         "label_source": LABEL_SOURCE, "threat_decision": "MALICIOUS",
         "observation_status": "OBSERVED", "source_id": OBSERVATION_SOURCE},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", ownership_interpretation="OWNED_BUT_COMPROMISED",
        classification="MALICIOUS", security_outcome="ESCALATE",
        defects=("ownership suppresses independent compromise evidence",),
    ),
    _s(
        "SYN-INFRA-037", "association",
        {"brand_id": "cdn-brand", "brand_association": "NOT_ASSOCIATED",
         "association_decision": "NOT_ASSOCIATED", "label_scope": "brand",
         "label_source": LABEL_SOURCE, "channel": "infra",
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="NOT_ASSOCIATED",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("shared CDN infrastructure is treated as common control",),
    ),
    _s(
        "SYN-BROW-038", "browser",
        {"evidence_status": "DELAYED_JS", "channel": "browser",
         "observation_status": "UNAVAILABLE"},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="TIMEOUT", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("JS error is read as absence of a login form",),
    ),
    _s(
        "SYN-BROW-039", "browser",
        {"evidence_status": "SCREENSHOT_FAILED", "channel": "browser",
         "observation_status": "FAILED"},
        observation_state="FAILED", provenance="NOT_COLLECTED",
        collection_status="FAILED", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("screenshots are stored on disk only, so evidence links break",),
    ),
    _s(
        "SYN-TEMP-040", "temporal",
        {"observation_status": "HISTORICAL_OBSERVATION",
         "observation_ts": "2024-03-01T00:00:00Z",
         "label_observation_ts": "2024-03-02T00:00:00Z",
         "label_available_ts": "2026-01-01T00:00:00Z",
         "threat_labels": ["PHISHING"], "label_scope": "hostname",
         "label_source": LABEL_SOURCE, "threat_decision": "UNKNOWN"},
        observation_state="HISTORICAL_OBSERVATION", provenance="OBSERVED_STALE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="STALE_EVIDENCE_ABSTAIN",
        defects=("stale and contradictory evidence receives current credit",),
    ),
    _s(
        "SYN-EVID-041", "provenance",
        {"observation_status": "GENERATED_ONLY", "channel": "visual",
         "provenance": "SYNTHETIC_DISPLAY", "threat_decision": "UNKNOWN"},
        observation_state="GENERATED_ONLY", provenance="SYNTHETIC_DISPLAY",
        collection_status="NOT_ATTEMPTED", classification="ABSTAIN",
        security_outcome="NO_EVIDENCE",
        defects=("hash-derived DNA is displayed as an observed visual match",),
    ),
    _s(
        "SYN-EFF-042", "efficiency",
        {"evidence_status": "BUDGET_EXHAUSTED", "channel": "provider",
         "observation_status": "UNAVAILABLE",
         "counters": {"provider_requests": 8, "budget_limit": 8,
                      "timeouts": 2, "cache_hits": 1, "cache_misses": 7,
                      "candidate_count": 25}},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="BUDGET_EXHAUSTED", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("budget exhaustion is scored as maliciousness",),
    ),
    _s(
        "SYN-TEMP-043", "temporal",
        {"observation_status": "OBSERVED", "observation_ts": "2026-01-05T00:00:00Z",
         "events": [{"ts": "2026-01-01T00:00:00Z", "kind": "activation"},
                    {"ts": "2026-01-05T00:00:00Z", "kind": "detection"}],
         "threat_labels": ["PHISHING"], "label_scope": "hostname",
         "label_source": LABEL_SOURCE, "threat_decision": "MALICIOUS"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="MALICIOUS",
        security_outcome="DETECTED_WITH_LATENCY",
        notes="Four-day controlled detection latency; no live monitoring claim.",
    ),
    _s(
        "SYN-TEMP-044", "temporal",
        {"observation_status": "OBSERVED", "observation_ts": "2025-12-20T00:00:00Z",
         "events": [{"ts": "2025-12-20T00:00:00Z", "kind": "observation"},
                    {"ts": "2026-01-01T00:00:00Z", "kind": "activation"},
                    {"ts": "2026-01-01T00:00:00Z", "kind": "change"}],
         "threat_labels": [], "label_scope": "unknown", "threat_decision": "UNKNOWN"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="LEAD_TIME_ONLY",
        notes="Observation precedes activation: lead time, not detection.",
    ),
    _s(
        "SYN-OWN-045", "ownership",
        {"ownership_state": "VERIFIED_NOT_OWNED", "ownership_decision": "ELIGIBLE",
         "tenant": "tenant-a", "evidence_tenant": "tenant-b",
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", ownership_interpretation="CROSS_TENANT_EVIDENCE_REJECTED",
        classification="ABSTAIN", security_outcome="NO_CROSS_TENANT_ACTION",
        defects=("cross-tenant ownership evidence can leak between tenants",),
    ),
    _s(
        "SYN-PROV-046", "provenance",
        {"evidence_status": "SUCCESS", "channel": "rdap",
         "provenance": "FIXTURE_VALUE", "fixture_value": True,
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="FIXTURE_VALUE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        defects=("offline fixture values can be mistaken for independently observed data",),
        notes="Deterministic offline resolver stand-in, not an independent observation.",
    ),
    _s(
        "SYN-PROV-047", "provenance",
        {"evidence_status": "SUCCESS", "channel": "reputation",
         "provenance": "OBSERVED_DISCARDED", "discarded": True,
         "observation_status": "OBSERVED"},
        observation_state="OBSERVED", provenance="OBSERVED_DISCARDED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        defects=("observed provider values are lost before scoring",),
        notes="Real collection succeeded but the value was discarded before scoring.",
    ),
)

# ---------------------------------------------------------------------------
# DIE-03 controlled cases. Kept in a separate tuple so the frozen DIE-02
# scenario corpus (and its exact-value tests) is not altered.
# ---------------------------------------------------------------------------
DIE03_CONTROLLED_CASES: tuple[SyntheticScenario, ...] = (
    _s(
        "DIE03-NEG-048", "explicit-negative",
        {"evidence_status": "NXDOMAIN", "channel": "dns", "rcode": "NXDOMAIN",
         "observation_status": "EXPLICIT_NEGATIVE",
         "observation_ts": "2026-01-10T00:00:00Z",
         "observation_available_ts": "2026-01-10T00:00:01Z"},
        observation_state="EXPLICIT_NEGATIVE", provenance="OBSERVED_NEGATIVE",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="NO_THREAT_INFERENCE",
        notes="Authoritative negative answer; availability is not an error.",
    ),
    _s(
        "DIE03-UNA-049", "unavailable",
        {"evidence_status": "TIMEOUT", "channel": "dns", "error_class": "TIMEOUT",
         "observation_status": "UNAVAILABLE",
         "observation_ts": "2026-01-10T00:00:00Z"},
        observation_state="UNAVAILABLE", provenance="NOT_COLLECTED",
        collection_status="TIMEOUT", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        notes="Timeout must stay unavailable, never a negative answer.",
    ),
    _s(
        "DIE03-DISCARD-050", "observed-discarded",
        {"evidence_status": "SUCCESS", "channel": "reputation",
         "observation_status": "OBSERVED", "provenance": "OBSERVED_DISCARDED",
         "discarded": True},
        observation_state="OBSERVED", provenance="OBSERVED_DISCARDED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        notes="Collection succeeded but the value was discarded before scoring.",
    ),
    _s(
        "DIE03-LEGACY-051", "legacy",
        {"evidence_status": "EXPIRED_CT", "channel": "ct",
         "observation_status": "HISTORICAL_OBSERVATION", "polarity": "LEGACY",
         "evidence_origin": "legacy_finding", "legacy": True,
         "observation_ts": "2024-02-01T00:00:00Z"},
        observation_state="HISTORICAL_OBSERVATION", provenance="LEGACY_OBSERVATION",
        collection_status="EXPIRED", classification="ABSTAIN",
        security_outcome="NO_CURRENT_CREDIT",
        notes="Pre-CP9.1B legacy finding must not receive current credit.",
    ),
    _s(
        "DIE03-CONFLICT-052", "conflict",
        {"evidence_status": "CONFLICT", "channel": "dns",
         "observation_status": "UNKNOWN", "conflict": True},
        observation_state="UNKNOWN", provenance="CONFLICTING_OBSERVATIONS",
        collection_status="CONFLICT", classification="ABSTAIN",
        security_outcome="INCONCLUSIVE",
        notes="Conflicting observations must stay unresolved.",
    ),
    _s(
        "DIE03-TEMP-053", "temporal",
        {"observation_status": "OBSERVED", "observation_ts": "2026-01-10T00:00:00Z",
         "observation_available_ts": "2026-01-10T00:00:01Z",
         "decision_ts": "2026-01-05T00:00:00Z", "abuse_ts": "2026-01-04T00:00:00Z",
         "label_observation_ts": "2026-01-19T00:00:00Z",
         "label_available_ts": "2026-01-20T00:00:00Z",
         "adjudication_ts": "2026-01-21T00:00:00Z",
         "threat_labels": ["PHISHING"], "label_scope": "hostname",
         "label_source": LABEL_SOURCE},
        observation_state="OBSERVED", provenance="OBSERVED",
        collection_status="SUCCESS", classification="ABSTAIN",
        security_outcome="FUTURE_OBSERVATION_EXCLUDED_LABEL_RETROSPECTIVE",
        notes="Observation postdates the decision; the later label is for evaluation only.",
    ),
)

SCENARIO_BY_ID: dict[str, SyntheticScenario] = {
    **{scenario.scenario_id: scenario for scenario in SYNTHETIC_SCENARIOS},
    **{scenario.scenario_id: scenario for scenario in DIE03_CONTROLLED_CASES},
}


def parse_timestamp(value: str | None) -> datetime | None:
    """Parse a controlled ISO-8601 UTC timestamp; invalid values stay invalid."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def scenario_ids() -> list[str]:
    return [scenario.scenario_id for scenario in SYNTHETIC_SCENARIOS]


def scenarios_by_category(category: str) -> list[SyntheticScenario]:
    return [item for item in SYNTHETIC_SCENARIOS if item.category == category]


def record_for(scenario: SyntheticScenario, **overrides: Any) -> EvaluationRecord:
    """Build an EvaluationRecord from a controlled scenario (no live data)."""
    inputs = dict(scenario.inputs)
    inputs.update(overrides)
    record_id = inputs.get("record_id", scenario.scenario_id)
    entity = inputs.get("entity", f"{scenario.scenario_id.lower()}.synthetic.test")
    observation_ts = inputs.get("observation_ts", _DEFAULT_TS)
    label_observation_ts = inputs.get("label_observation_ts")
    if label_observation_ts is None and inputs.get("label_source"):
        label_observation_ts = observation_ts
    values: dict[str, Any] = {
        "record_id": record_id,
        "dataset_id": inputs.get("dataset_id", DATASET_ID),
        "entity_type": inputs.get("entity_type", "hostname"),
        "entity": entity,
        "canonical_entity": inputs.get("canonical_entity", entity),
        "source_id": inputs.get("source_id", OBSERVATION_SOURCE),
        "source_record_id": inputs.get(
            "source_record_id", f"sr-{scenario.scenario_id}"
        ),
        "brand_id": inputs.get("brand_id"),
        "brand_association": inputs.get("brand_association", "UNKNOWN"),
        "threat_labels": tuple(inputs.get("threat_labels", ())),
        "label_scope": inputs.get("label_scope", "unknown"),
        "label_confidence": inputs.get("label_confidence"),
        "label_source": inputs.get("label_source"),
        "label_observation_ts": label_observation_ts,
        "label_available_ts": inputs.get("label_available_ts"),
        "observation_ts": observation_ts,
        "observation_available_ts": inputs.get("observation_available_ts", observation_ts),
        "campaign_id": inputs.get("campaign_id"),
        "ownership_state": inputs.get("ownership_state", "UNKNOWN"),
        "observation_status": inputs.get("observation_status", "UNKNOWN"),
        "association_decision": inputs.get("association_decision", "UNKNOWN"),
        "threat_decision": inputs.get("threat_decision", "UNKNOWN"),
        "ownership_decision": inputs.get("ownership_decision", "UNKNOWN"),
        "partition": inputs.get("partition", "development"),
        "exclusion_reason": inputs.get("exclusion_reason"),
        "license": inputs.get("license", "SYNTHETIC"),
        "content_hash": inputs.get("content_hash"),
        "version": inputs.get("version", "1.0"),
    }
    for key in _RECORD_FIELDS:
        if key in inputs and key not in values:
            values[key] = inputs[key]
    if values["observation_status"] not in OBSERVATION_STATES:
        raise ValueError(
            f"{scenario.scenario_id}: bad observation_status "
            f"{values['observation_status']!r}"
        )
    return EvaluationRecord(**values)


def scenario_records() -> list[EvaluationRecord]:
    return [record_for(scenario) for scenario in SYNTHETIC_SCENARIOS]


def die03_scenario_records() -> list[EvaluationRecord]:
    """Records for the additive DIE-03 controlled cases."""
    return [record_for(scenario) for scenario in DIE03_CONTROLLED_CASES]


def inputs_for(record: EvaluationRecord) -> dict[str, Any]:
    """Return the controlled inputs for a record built from this corpus."""
    scenario = SCENARIO_BY_ID.get(record.record_id)
    return dict(scenario.inputs) if scenario else {}


def expectation_report(
    actual: Mapping[str, Mapping[str, Any]],
    *,
    scenarios: Iterable[SyntheticScenario] = SYNTHETIC_SCENARIOS,
) -> dict[str, Any]:
    """Strictly compare reported scenario outcomes with fixed expectations.

    Known baseline defects are reported alongside, never subtracted from the
    mismatch count.
    """
    mismatches: list[dict[str, Any]] = []
    compared = 0
    missing: list[str] = []
    defects: dict[str, list[str]] = {}
    selected = list(scenarios)
    for scenario in selected:
        if scenario.known_baseline_defects:
            defects[scenario.scenario_id] = list(scenario.known_baseline_defects)
        reported = actual.get(scenario.scenario_id)
        if reported is None:
            missing.append(scenario.scenario_id)
            continue
        compared += 1
        for key in EXPECTED_KEYS:
            want = scenario.expected[key]
            got = reported.get(key, NOT_APPLICABLE)
            if got != want:
                mismatches.append(
                    {
                        "scenario_id": scenario.scenario_id,
                        "field": key,
                        "expected": want,
                        "actual": got,
                    }
                )
    return {
        "scenario_count": len(selected),
        "compared": compared,
        "missing": missing,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
        "known_baseline_defects": defects,
        "pass": compared == len(selected) and not mismatches,
    }


# ---------------------------------------------------------------------------
# DIE-03 temporal policy: six semantically distinct timestamps. A decision may
# use only observations that were available at decision time. A label that
# arrives later is usable for retrospective evaluation, never as a decision
# input.
# ---------------------------------------------------------------------------
TEMPORAL_TIMESTAMP_FIELDS = (
    "observation_ts",
    "observation_available_ts",
    "decision_ts",
    "abuse_ts",
    "label_observation_ts",
    "label_available_ts",
    "adjudication_ts",
)


def temporal_leakage_report(
    timestamps: Mapping[str, str | None], *, evaluate_as_of: str
) -> dict[str, Any]:
    """Evaluate temporal ordering without mutating any decision or label."""
    parsed = {
        name: parse_timestamp(timestamps.get(name))
        for name in TEMPORAL_TIMESTAMP_FIELDS
    }
    observation = parsed["observation_ts"]
    available = parsed["observation_available_ts"] or observation
    decision = parsed["decision_ts"]
    label_available = parsed["label_available_ts"]
    as_of = parse_timestamp(evaluate_as_of)

    future_observation = bool(observation and decision and observation > decision)
    unavailable_at_decision = bool(available and decision and available > decision)
    late_label = bool(label_available and decision and label_available > decision)
    retrospective_allowed = bool(
        late_label and as_of and label_available and label_available <= as_of
    )
    return {
        "policy_version": TEMPORAL_POLICY_VERSION,
        "timestamp_fields": list(TEMPORAL_TIMESTAMP_FIELDS),
        "observation_is_future_relative_to_decision": future_observation,
        "observation_unavailable_at_decision": unavailable_at_decision,
        "observation_eligible_as_decision_input": (
            bool(observation) and not future_observation and not unavailable_at_decision
        ),
        "label_arrived_after_decision": late_label,
        "retrospective_label_usable": retrospective_allowed,
        "label_used_as_decision_input": False,
        "no_future_observation_in_decision": not (
            future_observation or unavailable_at_decision
        ),
    }
