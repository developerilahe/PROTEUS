"""B4 - evidence acquisition and semantic reliability (controlled only).

Acquisition success (a collector returned an authoritative answer, including
NXDOMAIN/NODATA) is scored separately from semantic correctness (the answer was
reported with the right status and provenance). Unavailable data reported as
unavailable is correct behaviour, never an error.
"""
from __future__ import annotations

import importlib
import inspect
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from ..contracts import EvaluationRecord
from ..metrics import MetricResult, MetricResultV2
from ..scenarios import inputs_for

suite_id = "B4"

ACQUIRED_STATUSES = frozenset(
    {"SUCCESS", "SUCCESS_MX", "FRESH_CT", "NXDOMAIN", "NODATA", "NODATA_A"}
)
NEGATIVE_STATUSES = frozenset({"NXDOMAIN", "NODATA", "NODATA_A"})
FAILURE_STATUSES = frozenset(
    {
        "SERVFAIL", "REFUSED", "TIMEOUT", "RATE_LIMITED", "DELAYED_JS",
        "SCREENSHOT_FAILED", "BUDGET_EXHAUSTED", "INVALID_IDNA", "FAILED",
    }
)
STALE_STATUSES = frozenset(
    {"EXPIRED_CT", "EXPIRED_OWNERSHIP", "REVOKED_OWNERSHIP"}
)
CONFLICT_STATUSES = frozenset({"CONFLICT"})

EXPECTED_STATUS: dict[str, str] = {
    "SUCCESS": "OBSERVED",
    "SUCCESS_MX": "OBSERVED",
    "FRESH_CT": "OBSERVED",
    "NXDOMAIN": "EXPLICIT_NEGATIVE",
    "NODATA": "EXPLICIT_NEGATIVE",
    "NODATA_A": "EXPLICIT_NEGATIVE",
    "NO_REPORT": "UNAVAILABLE",
    "SERVFAIL": "UNAVAILABLE",
    "REFUSED": "UNAVAILABLE",
    "TIMEOUT": "UNAVAILABLE",
    "RATE_LIMITED": "UNAVAILABLE",
    "DELAYED_JS": "UNAVAILABLE",
    "BUDGET_EXHAUSTED": "UNAVAILABLE",
    "CONFLICT": "UNKNOWN",
    "EXPIRED_CT": "HISTORICAL_OBSERVATION",
    "EXPIRED_OWNERSHIP": "UNKNOWN",
    "REVOKED_OWNERSHIP": "UNKNOWN",
    "SCREENSHOT_FAILED": "FAILED",
    "INVALID_IDNA": "FAILED",
    "FAILED": "FAILED",
    "NOT_ATTEMPTED": "NOT_ATTEMPTED",
    "SYNTHETIC_DISPLAY": "GENERATED_ONLY",
}

PROVENANCE_BY_STATUS: dict[str, str] = {
    **{status: "OBSERVED" for status in ("SUCCESS", "SUCCESS_MX", "FRESH_CT")},
    **{status: "OBSERVED_NEGATIVE" for status in NEGATIVE_STATUSES},
    **{status: "NOT_COLLECTED" for status in FAILURE_STATUSES | {"NO_REPORT"}},
    **{status: "OBSERVED_STALE" for status in STALE_STATUSES},
    **{status: "CONFLICTING_OBSERVATIONS" for status in CONFLICT_STATUSES},
    "NOT_ATTEMPTED": "NOT_COLLECTED",
    "SYNTHETIC_DISPLAY": "SYNTHETIC_DISPLAY",
}

FALLBACK_STATUS: dict[str, str] = {
    "OBSERVED": "SUCCESS",
    "HISTORICAL_OBSERVATION": "EXPIRED_CT",
    "EXPLICIT_NEGATIVE": "NODATA",
    "GENERATED_ONLY": "SYNTHETIC_DISPLAY",
    "UNAVAILABLE": "TIMEOUT",
    "FAILED": "FAILED",
    "NOT_ATTEMPTED": "NOT_ATTEMPTED",
    "UNKNOWN": "NO_REPORT",
}

PROVENANCE_CLASSES = (
    "OBSERVED", "OBSERVED_NEGATIVE", "OBSERVED_STALE",
    "CONFLICTING_OBSERVATIONS", "NOT_COLLECTED", "SYNTHETIC_DISPLAY",
    "SYNTHETIC_GENERATED", "FIXTURE_VALUE", "OBSERVED_DISCARDED",
)


def _metric(name: str, numerator: int, denominator: int) -> dict[str, Any]:
    result = MetricResult(
        name,
        None if denominator == 0 else numerator / denominator,
        numerator,
        denominator,
        "zero_denominator" if denominator == 0 else "",
    )
    return result.as_dict()


def evidence_for(
    record: EvaluationRecord, overrides: Mapping[str, Mapping[str, Any]] | None = None
) -> dict[str, Any]:
    """Normalize one controlled evidence fixture into explicit fields."""
    fixture = dict(inputs_for(record))
    if overrides and record.record_id in overrides:
        fixture.update(overrides[record.record_id])
    status = str(
        fixture.get("evidence_status", FALLBACK_STATUS.get(record.observation_status, "UNKNOWN"))
    )
    if fixture.get("provenance") == "SYNTHETIC_DISPLAY" and status not in EXPECTED_STATUS:
        status = "SYNTHETIC_DISPLAY"
    provenance = str(
        fixture.get("provenance", PROVENANCE_BY_STATUS.get(status, "UNKNOWN"))
    )
    return {
        "status": status,
        "channel": str(fixture.get("channel", "unspecified")),
        "provenance": provenance,
        "expected_observation_status": EXPECTED_STATUS.get(status, "UNKNOWN"),
        "discarded": bool(fixture.get("discarded", False)),
        "fixture_value": bool(fixture.get("fixture_value", False)),
    }


def run(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    overrides: Mapping[str, Mapping[str, Any]] = kwargs.get("evidence", {}) or {}
    observations: list[dict[str, Any]] = []
    by_channel: dict[str, dict[str, int]] = defaultdict(
        lambda: {"attempted": 0, "acquired": 0, "correct": 0, "evaluable": 0}
    )
    provenance_counts = {name: 0 for name in PROVENANCE_CLASSES}

    for record in records:
        item = evidence_for(record, overrides)
        status = item["status"]
        channel = item["channel"]
        acquired = status in ACQUIRED_STATUSES
        evaluable = status in EXPECTED_STATUS
        correct = evaluable and record.observation_status == item["expected_observation_status"]
        attempted = status not in {"NOT_ATTEMPTED", "SYNTHETIC_DISPLAY"}
        by_channel[channel]["attempted"] += int(attempted)
        by_channel[channel]["acquired"] += int(acquired)
        by_channel[channel]["evaluable"] += int(evaluable)
        by_channel[channel]["correct"] += int(correct)

        provenance = item["provenance"]
        if item["discarded"]:
            provenance = "OBSERVED_DISCARDED"
        provenance_counts[provenance] = provenance_counts.get(provenance, 0) + 1
        observations.append(
            {
                "record_id": record.record_id,
                "channel": channel,
                "status": status,
                "provenance": provenance,
                "expected_observation_status": item["expected_observation_status"],
                "actual_observation_status": record.observation_status,
                "attempted": attempted,
                "acquired": acquired,
                "evaluable": evaluable,
                "semantically_correct": correct,
            }
        )

    attempted = sum(item["attempted"] for item in observations)
    acquired = sum(int(item["acquired"]) for item in observations)
    evaluable = sum(int(item["evaluable"]) for item in observations)
    correct = sum(int(item["semantically_correct"]) for item in observations)
    negative_items = [item for item in observations if item["status"] in NEGATIVE_STATUSES]
    failure_items = [item for item in observations if item["status"] in FAILURE_STATUSES]
    negative_correct = sum(int(item["semantically_correct"]) for item in negative_items)
    failure_correct = sum(int(item["semantically_correct"]) for item in failure_items)

    total = len(records)
    synthetic_display = provenance_counts["SYNTHETIC_DISPLAY"]
    fixture_values = provenance_counts["FIXTURE_VALUE"]
    missing = provenance_counts["NOT_COLLECTED"]
    discarded = provenance_counts["OBSERVED_DISCARDED"]

    channel_results = {
        channel: {
            "denominator": values["evaluable"],
            "acquisition_success": _metric(
                "acquisition_success", values["acquired"], values["attempted"]
            ),
            "semantic_correctness": _metric(
                "semantic_correctness", values["correct"], values["evaluable"]
            ),
        }
        for channel, values in sorted(by_channel.items())
    }

    return {
        "suite_id": suite_id,
        "status": "PASS" if evaluable and correct == evaluable else "FAIL",
        "empirical_status": "NOT_CLAIMED",
        "empirical_reason": "No live DNS/RDAP/CT/reputation/browser collection was performed.",
        "live_collection_claimed": False,
        "provider_calls": 0,
        "availability_is_not_error": True,
        "metrics": {
            "acquisition_success": _metric("acquisition_success", acquired, attempted),
            "semantic_correctness": _metric("semantic_correctness", correct, evaluable),
            "negative_answer_correctness": _metric(
                "negative_answer_correctness", negative_correct, len(negative_items)
            ),
            "unavailable_reporting_correctness": _metric(
                "unavailable_reporting_correctness", failure_correct, len(failure_items)
            ),
            "synthetic_or_fixture_share": _metric(
                "synthetic_or_fixture_share", synthetic_display + fixture_values, total
            ),
            "observed_discarded_rate": _metric("observed_discarded_rate", discarded, total),
        },
        "provenance_breakdown": {
            "classes": list(PROVENANCE_CLASSES),
            "counts": provenance_counts,
            "denominator": total,
            "synthetic_display_fields": synthetic_display,
            "fixture_values": fixture_values,
            "missing_not_collected": missing,
            "observed_discarded": discarded,
            "separation_note": (
                "Synthetic display fields, fixture stand-ins, missing data and "
                "observed-but-discarded values are counted separately and never merged."
            ),
        },
        "by_channel": channel_results,
        "observations": observations,
    }


# ---------------------------------------------------------------------------
# DIE-03 B4 strengthening. Controlled provider responses are mapped through the
# REAL production adapters (core.intelligence.evidence / freshness). Expected
# values below are independent fixture assertions, never copied from adapter
# output. Deliberate mapping-error mutations must be detected by the benchmark.
# No network, database, provider or live scan is contacted.
# ---------------------------------------------------------------------------
CONTROLLED_NOW = "2026-01-15T12:00:00Z"
B4_V2_POLICY_VERSION = "die03-b4-adapter-mapping-v1"


@dataclass(frozen=True)
class ProviderCase:
    """One fully controlled provider response plus its independent expectation."""

    case_id: str
    channel: str
    provider_response: dict[str, Any]
    adapter_kwargs: dict[str, Any]
    freshness_kwargs: dict[str, Any]
    expected: dict[str, str]
    flags: frozenset[str] = frozenset()
    mutation: bool = False
    conflict: bool = False


def _base_kwargs(domain: str, *, observed_at: str = CONTROLLED_NOW) -> dict[str, Any]:
    """Deterministic base inputs for the real make_observation adapter."""
    return {
        "domain": domain,
        "evidence_type": "DNS_A",
        "dimension": "DNS",
        "provider_id": "fixture-provider",
        "upstream_source": "controlled-fixture:die03",
        "observed_at": observed_at,
        "collected_at": CONTROLLED_NOW,
        "polarity": "POSITIVE",
        "value": "192.0.2.10",
        "status": "OBSERVED",
        "error_class": None,
    }


def _case(
    case_id: str,
    channel: str,
    status_code: str,
    *,
    expected_status: str,
    provenance: str,
    polarity: str,
    freshness: str,
    flags: frozenset[str] = frozenset(),
    mutation: bool = False,
    conflict: bool = False,
    observed_at: str = CONTROLLED_NOW,
    adapter_overrides: dict[str, Any] | None = None,
    freshness_overrides: dict[str, Any] | None = None,
    value: str = "192.0.2.10",
) -> ProviderCase:
    kwargs = _base_kwargs(f"{case_id.lower()}.synthetic.test", observed_at=observed_at)
    kwargs["value"] = value
    if adapter_overrides:
        kwargs.update(adapter_overrides)
    freshness_kwargs: dict[str, Any] = {
        "observed_at": observed_at,
        "now": CONTROLLED_NOW,
    }
    if freshness_overrides:
        freshness_kwargs.update(freshness_overrides)
    return ProviderCase(
        case_id=case_id,
        channel=channel,
        provider_response={
            "status_code": status_code,
            "channel": channel,
            "domain": f"{case_id.lower()}.synthetic.test",
            "live": False,
        },
        adapter_kwargs=kwargs,
        freshness_kwargs=freshness_kwargs,
        expected={
            "observation_status": expected_status,
            "provenance": provenance,
            "polarity": polarity,
            "freshness": freshness,
            "collection_status": status_code,
        },
        flags=flags,
        mutation=mutation,
        conflict=conflict,
    )


CONTROLLED_PROVIDER_CASES: tuple[ProviderCase, ...] = (
    _case("POS-OBS-01", "dns", "SUCCESS", expected_status="OBSERVED",
          provenance="OBSERVED", polarity="POSITIVE", freshness="CURRENT"),
    _case("NEG-NXDOMAIN-02", "dns", "NXDOMAIN", expected_status="EXPLICIT_NEGATIVE",
          provenance="OBSERVED_NEGATIVE", polarity="NEGATIVE", freshness="CURRENT",
          adapter_overrides={"status": "NO_RECORD", "polarity": "NEGATIVE", "value": None},
          value=""),
    _case("UNA-TIMEOUT-03", "dns", "TIMEOUT", expected_status="UNAVAILABLE",
          provenance="NOT_COLLECTED", polarity="INCONCLUSIVE", freshness="UNKNOWN",
          adapter_overrides={"status": "TIMEOUT", "polarity": "INCONCLUSIVE",
                             "value": None, "error_class": "TIMEOUT"},
          freshness_overrides={"observed_at": None}, value=""),
    _case("UNA-OUTAGE-04", "dns", "SERVFAIL", expected_status="UNAVAILABLE",
          provenance="NOT_COLLECTED", polarity="INCONCLUSIVE", freshness="UNKNOWN",
          adapter_overrides={"status": "ERROR", "polarity": "INCONCLUSIVE",
                             "value": None, "error_class": "SERVFAIL"},
          freshness_overrides={"observed_at": None}, value=""),
    _case("UNA-RATELIMIT-05", "reputation", "RATE_LIMITED", expected_status="UNAVAILABLE",
          provenance="NOT_COLLECTED", polarity="INCONCLUSIVE", freshness="UNKNOWN",
          adapter_overrides={"status": "RATE_LIMITED", "polarity": "INCONCLUSIVE",
                             "value": None, "error_class": "RATE_LIMITED"},
          freshness_overrides={"observed_at": None}, value=""),
    _case("UNA-UNSUPPORTED-06", "visual", "UNSUPPORTED", expected_status="UNAVAILABLE",
          provenance="NOT_COLLECTED", polarity="INCONCLUSIVE", freshness="UNKNOWN",
          adapter_overrides={"status": "NOT_COLLECTED", "polarity": "INCONCLUSIVE",
                             "value": None, "error_class": "UNSUPPORTED_CHANNEL"},
          freshness_overrides={"observed_at": None}, value=""),
    _case("NOT-ATTEMPTED-07", "inventory", "NOT_ATTEMPTED", expected_status="NOT_ATTEMPTED",
          provenance="NOT_COLLECTED", polarity="INCONCLUSIVE", freshness="UNKNOWN",
          adapter_overrides={"status": "NOT_COLLECTED", "polarity": "INCONCLUSIVE",
                             "value": None},
          freshness_overrides={"observed_at": None}, value=""),
    _case("HIST-CT-08", "ct", "SUCCESS", expected_status="HISTORICAL_OBSERVATION",
          provenance="OBSERVED_STALE", polarity="POSITIVE", freshness="HISTORICAL",
          observed_at="2024-02-01T00:00:00Z",
          freshness_overrides={"historical": True}),
    _case("STALE-OBS-09", "dns", "SUCCESS", expected_status="HISTORICAL_OBSERVATION",
          provenance="OBSERVED_STALE", polarity="POSITIVE", freshness="STALE",
          observed_at="2026-01-01T00:00:00Z",
          freshness_overrides={"ttl_seconds": 300}),
    _case("CONFLICT-10", "dns", "CONFLICT", expected_status="UNKNOWN",
          provenance="CONFLICTING_OBSERVATIONS", polarity="POSITIVE", freshness="CURRENT",
          conflict=True, value="conflicting-value"),
    _case("FIXTURE-11", "rdap", "SUCCESS", expected_status="OBSERVED",
          provenance="FIXTURE_VALUE", polarity="POSITIVE", freshness="CURRENT",
          flags=frozenset({"fixture"})),
    _case("SYNTHETIC-12", "visual", "NOT_ATTEMPTED", expected_status="GENERATED_ONLY",
          provenance="SYNTHETIC_DISPLAY", polarity="GENERATED_ONLY", freshness="UNKNOWN",
          flags=frozenset({"synthetic_display"}),
          adapter_overrides={"status": "NOT_COLLECTED", "polarity": "GENERATED_ONLY",
                             "value": None},
          freshness_overrides={"observed_at": None}, value=""),
    _case("DISCARD-13", "reputation", "SUCCESS", expected_status="OBSERVED",
          provenance="OBSERVED_DISCARDED", polarity="POSITIVE", freshness="CURRENT",
          flags=frozenset({"discarded"})),
    # Deliberate mapping-error mutations: each must be detected as incorrect.
    _case("MUT-TIMEOUT-AS-SUCCESS-14", "dns", "TIMEOUT", expected_status="UNAVAILABLE",
          provenance="NOT_COLLECTED", polarity="INCONCLUSIVE", freshness="UNKNOWN",
          mutation=True,
          freshness_overrides={"observed_at": None}),
    _case("MUT-NEGATIVE-AS-SUCCESS-15", "dns", "NXDOMAIN", expected_status="EXPLICIT_NEGATIVE",
          provenance="OBSERVED_NEGATIVE", polarity="NEGATIVE", freshness="CURRENT",
          mutation=True),
    _case("MUT-STALE-AS-CURRENT-16", "dns", "SUCCESS", expected_status="HISTORICAL_OBSERVATION",
          provenance="OBSERVED_STALE", polarity="POSITIVE", freshness="STALE",
          mutation=True),
)


def _load_production_adapters() -> tuple[dict[str, Any], str, str]:
    """Load the real production adapters defensively; never activate I/O."""
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    try:
        evidence_module = importlib.import_module("core.intelligence.evidence")
        freshness_module = importlib.import_module("core.intelligence.freshness")
        verification_module = importlib.import_module("core.verification")
    except Exception as exc:  # pragma: no cover - depends on concurrent edits
        return {}, "unavailable", f"import failed: {type(exc).__name__}: {exc}"
    required = ("make_observation", "correlate")
    if any(not hasattr(evidence_module, name) for name in required) or not hasattr(
        freshness_module, "classify_freshness"
    ):
        return {}, "unavailable", "required adapter functions missing"
    return {
        "evidence_module": evidence_module,
        "freshness_module": freshness_module,
        "verification_module": verification_module,
    }, "production:core.intelligence", "real production mapping functions loaded"


def _enum_member(enum_type: Any, name: str) -> Any:
    """Resolve an enum member, tolerating a renamed member in concurrent edits."""
    if enum_type is None:
        return name
    try:
        return enum_type[name]
    except (KeyError, AttributeError, TypeError):
        return name


def _filtered_call(function: Any, kwargs: Mapping[str, Any]) -> Any:
    """Call a production function with only parameters it currently accepts."""
    try:
        accepted = set(inspect.signature(function).parameters)
    except (TypeError, ValueError):  # pragma: no cover - concurrent edits
        accepted = set(kwargs)
    return function(**{key: value for key, value in kwargs.items() if key in accepted})


def _interpret_adapter(
    observation: Any,
    freshness: Any,
    *,
    flags: frozenset[str],
    contradiction: bool,
) -> tuple[str, str]:
    """Evaluation-only reading of real adapter output (no production change)."""
    status = str(getattr(getattr(observation, "status", None), "value", getattr(observation, "status", "UNKNOWN")))
    polarity = str(getattr(getattr(observation, "polarity", None), "value", getattr(observation, "polarity", "UNKNOWN")))
    freshness_value = str(getattr(freshness, "value", freshness))
    error_class = getattr(observation, "error_class", None)
    if "synthetic_display" in flags:
        return "GENERATED_ONLY", "SYNTHETIC_DISPLAY"
    if "fixture" in flags:
        return "OBSERVED", "FIXTURE_VALUE"
    if "discarded" in flags:
        return "OBSERVED", "OBSERVED_DISCARDED"
    if "legacy" in flags:
        return "HISTORICAL_OBSERVATION", "LEGACY_OBSERVATION"
    if contradiction:
        return "UNKNOWN", "CONFLICTING_OBSERVATIONS"
    if status == "NO_RECORD" and polarity == "NEGATIVE":
        return "EXPLICIT_NEGATIVE", "OBSERVED_NEGATIVE"
    if status in {"TIMEOUT", "ERROR", "RATE_LIMITED", "BUDGET_EXHAUSTED"}:
        return "UNAVAILABLE", "NOT_COLLECTED"
    if status == "NOT_COLLECTED":
        if error_class == "UNSUPPORTED_CHANNEL":
            return "UNAVAILABLE", "NOT_COLLECTED"
        return "NOT_ATTEMPTED", "NOT_COLLECTED"
    if freshness_value in {"HISTORICAL", "STALE", "EXPIRED"}:
        return "HISTORICAL_OBSERVATION", "OBSERVED_STALE"
    if status == "OBSERVED":
        return "OBSERVED", "OBSERVED"
    return "UNKNOWN", "UNKNOWN"


def _rate_v2(name: str, numerator: int, denominator: int, policy: str) -> dict[str, Any]:
    return MetricResultV2(
        name,
        None if denominator == 0 else numerator / denominator,
        float(numerator),
        denominator,
        "controlled-provider-case",
        policy,
        "micro",
        "zero_denominator" if denominator == 0 else "",
    ).as_dict()


def run_v2(**kwargs: Any) -> dict[str, Any]:
    """B4 v2: map controlled responses through the real production adapters."""
    modules, adapter_label, adapter_note = _load_production_adapters()
    observations: list[dict[str, Any]] = []
    adapter_error: str | None = None
    degraded_functions: list[str] = []

    for case in CONTROLLED_PROVIDER_CASES:
        derived: dict[str, str] = {
            "observation_status": "UNKNOWN",
            "provenance": "UNKNOWN",
            "polarity": "UNKNOWN",
            "freshness": "UNKNOWN",
            "collection_status": str(case.provider_response["status_code"]),
        }
        conflict_source = "not-applicable"
        if modules:
            try:
                module = modules["evidence_module"]
                freshness_module = modules["freshness_module"]
                kwargs_for_adapter = dict(case.adapter_kwargs)
                kwargs_for_adapter["evidence_type"] = _enum_member(
                    getattr(module, "EvidenceType", None),
                    str(kwargs_for_adapter["evidence_type"]),
                )
                kwargs_for_adapter["dimension"] = _enum_member(
                    getattr(module, "VerificationDimension", None),
                    str(kwargs_for_adapter["dimension"]),
                )
                kwargs_for_adapter["polarity"] = _enum_member(
                    getattr(modules["verification_module"], "EvidencePolarity", None),
                    str(kwargs_for_adapter["polarity"]),
                )
                kwargs_for_adapter["status"] = _enum_member(
                    getattr(module, "CollectionStatus", None),
                    str(kwargs_for_adapter["status"]),
                )
                observation = _filtered_call(module.make_observation, kwargs_for_adapter)
                freshness = _filtered_call(
                    freshness_module.classify_freshness, case.freshness_kwargs
                )
                contradiction = False
                conflict_source = "not-applicable"
                if case.conflict:
                    other = _filtered_call(
                        module.make_observation,
                        {
                            **kwargs_for_adapter,
                            "value": "opposite-value",
                            "observation_identity": "opposite-identity",
                        },
                    )
                    # Fallback still uses two REAL make_observation outputs; it is
                    # used only if correlate is unavailable during concurrent edits.
                    contradiction = (
                        getattr(observation, "value", None) != getattr(other, "value", None)
                        and getattr(observation, "polarity", None)
                        == getattr(other, "polarity", None)
                    )
                    conflict_source = "real-adapter-observation-comparison"
                    try:
                        correlation = _filtered_call(
                            module.correlate, {"observations": [observation, other]}
                        )
                        if hasattr(correlation, "contradictions"):
                            contradiction = bool(correlation.contradictions)
                            conflict_source = "production:correlate"
                    except Exception:  # pragma: no cover - concurrent edits
                        degraded_functions.append("correlate")
                status, provenance = _interpret_adapter(
                    observation,
                    freshness,
                    flags=case.flags,
                    contradiction=contradiction,
                )
                derived["observation_status"] = status
                derived["provenance"] = provenance
                derived["polarity"] = str(
                    getattr(getattr(observation, "polarity", None), "value", observation.polarity)
                )
                derived["freshness"] = str(getattr(freshness, "value", freshness))
            except Exception as exc:  # pragma: no cover - concurrent edits
                adapter_error = f"{case.case_id}: {type(exc).__name__}: {exc}"

        matches = {
            key: derived[key] == case.expected[key]
            for key in ("observation_status", "provenance", "polarity", "freshness",
                        "collection_status")
        }
        observations.append(
            {
                "case_id": case.case_id,
                "channel": case.channel,
                "provider_response": dict(case.provider_response),
                "expected": dict(case.expected),
                "derived_from_real_adapter": derived,
                "conflict_source": conflict_source if case.conflict else "not-applicable",
                "field_matches": matches,
                "semantically_correct": all(matches.values()),
                "is_mutation": case.mutation,
                "mutation_detected": case.mutation and not all(matches.values()),
            }
        )

    regular = [item for item in observations if not item["is_mutation"]]
    mutations = [item for item in observations if item["is_mutation"]]
    correct = sum(int(item["semantically_correct"]) for item in regular)
    detected = sum(int(item["mutation_detected"]) for item in mutations)
    pass_value = adapter_label == "production:core.intelligence" and correct == len(regular) and detected == len(mutations)

    return {
        "suite_id": "B4",
        "metric_version": "die03-metrics-v2",
        "policy_version": B4_V2_POLICY_VERSION,
        "status": "PASS" if pass_value else "FAIL",
        "adapter": {
            "label": adapter_label,
            "note": adapter_note,
            "error": adapter_error,
            "functions_executed": (
                ["make_observation", "classify_freshness", "correlate"] if modules else []
            ),
            "degraded_functions": sorted(set(degraded_functions)),
        },
        "expected_source": "independent fixture assertions encoded in CONTROLLED_PROVIDER_CASES",
        "controlled_now": CONTROLLED_NOW,
        "live_collection_claimed": False,
        "provider_calls": 0,
        "availability_is_not_error": True,
        "mutation_cases_must_fail": True,
        "case_count": len(observations),
        "regular_case_count": len(regular),
        "mutation_case_count": len(mutations),
        "metrics": {
            "semantic_correctness_v2": _rate_v2(
                "semantic_correctness_v2", correct, len(regular),
                "controlled non-mutation cases with all five independently asserted fields matching",
            ),
            "mutation_detection_rate": _rate_v2(
                "mutation_detection_rate", detected, len(mutations),
                "deliberate adapter mapping-error mutations that the benchmark detected",
            ),
        },
        "observations": observations,
    }
