"""B4 - evidence acquisition and semantic reliability (controlled only).

Acquisition success (a collector returned an authoritative answer, including
NXDOMAIN/NODATA) is scored separately from semantic correctness (the answer was
reported with the right status and provenance). Unavailable data reported as
unavailable is correct behaviour, never an error.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping

from ..contracts import EvaluationRecord
from ..metrics import MetricResult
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
