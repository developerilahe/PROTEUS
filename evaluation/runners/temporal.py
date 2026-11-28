"""B10 - temporal intelligence over timestamp-controlled fixtures.

First/last observation, changes, activation, detection latency, lead time and
stale evidence are computed from explicit event fixtures. The suite explicitly
does not claim production continuous monitoring.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Mapping

from ..contracts import EvaluationRecord
from ..metrics import MetricResult
from ..scenarios import inputs_for, parse_timestamp

suite_id = "B10"

DEFAULT_STALE_AFTER_SECONDS = 30 * 24 * 60 * 60
CONTINUOUS_MONITORING_STATEMENT = (
    "Production continuous monitoring is NOT claimed. All observations, "
    "activations and detections come from frozen controlled fixtures; there is "
    "no watchlist, scheduler, alerting or live diff in this benchmark."
)


def _iso(value: Any) -> str | None:
    """Render a parsed UTC timestamp back to the fixture's Z-suffixed form."""
    if value is None:
        return None
    return value.isoformat().replace("+00:00", "Z")


def _metric(name: str, numerator: int, denominator: int) -> dict[str, Any]:
    return MetricResult(
        name,
        None if denominator == 0 else numerator / denominator,
        numerator,
        denominator,
        "zero_denominator" if denominator == 0 else "",
    ).as_dict()


def _events(record: EvaluationRecord, overrides: Mapping[str, Any]) -> list[dict[str, Any]]:
    if record.record_id in overrides:
        raw = overrides[record.record_id]
    else:
        raw = inputs_for(record).get("events", [])
    result: list[dict[str, Any]] = []
    for item in raw or []:
        parsed = parse_timestamp(item.get("ts"))
        if parsed is not None:
            result.append({"ts": item["ts"], "kind": str(item.get("kind", "unknown")), "_dt": parsed})
    return result


def run(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    overrides: Mapping[str, Any] = kwargs.get("events", {}) or {}
    as_of_text = kwargs.get("as_of", "2026-01-31T00:00:00Z")
    as_of = parse_timestamp(as_of_text)
    stale_after = int(kwargs.get("stale_after_seconds", DEFAULT_STALE_AFTER_SECONDS))
    cutoff = as_of - timedelta(seconds=stale_after) if as_of else None

    per_record: list[dict[str, Any]] = []
    all_times: list[Any] = []
    detection_latencies: list[int] = []
    lead_times: list[int] = []
    changes = 0
    stale = 0
    violations = 0
    complete = 0

    for record in records:
        events = _events(record, overrides)
        observed = parse_timestamp(record.observation_ts)
        times = [event["_dt"] for event in events if event["kind"] == "observation"]
        if observed is not None:
            times.append(observed)
        first = min(times) if times else None
        last = max(times) if times else None
        if observed is not None:
            complete += 1
            all_times.append(observed)
        if first is not None and last is not None:
            all_times.extend((first, last))

        activation = next(
            (event["_dt"] for event in events if event["kind"] == "activation"), None
        )
        detection = next(
            (event["_dt"] for event in events if event["kind"] == "detection"), None
        )
        changes += sum(1 for event in events if event["kind"] == "change")
        is_stale = bool(
            observed is not None and cutoff is not None and observed < cutoff
        )
        stale += int(is_stale)

        available = parse_timestamp(record.observation_available_ts)
        label_observed = parse_timestamp(record.label_observation_ts)
        label_available = parse_timestamp(record.label_available_ts)
        record_violations: list[str] = []
        if available is not None and observed is not None and available < observed:
            record_violations.append("observation_available_before_observation")
        if label_available is not None and label_observed is not None and label_available < label_observed:
            record_violations.append("label_available_before_label_observation")
        violations += int(bool(record_violations))

        latency: int | None = None
        if activation is not None and detection is not None and detection >= activation:
            latency = int((detection - activation).total_seconds())
            detection_latencies.append(latency)
        lead: int | None = None
        if activation is not None and first is not None and first <= activation:
            lead = int((activation - first).total_seconds())
            lead_times.append(lead)

        per_record.append(
            {
                "record_id": record.record_id,
                "first_observation": _iso(first),
                "last_observation": _iso(last),
                "activation": _iso(activation),
                "detection": _iso(detection),
                "change_count": sum(1 for event in events if event["kind"] == "change"),
                "detection_latency_seconds": latency,
                "lead_time_seconds": lead,
                "stale": is_stale,
                "ordering_violations": record_violations,
            }
        )

    observed_count = sum(int(bool(parse_timestamp(r.observation_ts))) for r in records)
    metrics = {
        "timestamp_completeness": _metric("timestamp_completeness", complete, len(records)),
        "stale_evidence_rate": _metric("stale_evidence_rate", stale, observed_count),
        "ordering_violation_rate": _metric("ordering_violation_rate", violations, len(records)),
        "mean_detection_latency_seconds": _metric(
            "mean_detection_latency_seconds", sum(detection_latencies), len(detection_latencies)
        ),
        "mean_lead_time_seconds": _metric(
            "mean_lead_time_seconds", sum(lead_times), len(lead_times)
        ),
    }
    return {
        "suite_id": suite_id,
        "status": "MEASURED_SYNTHETIC",
        "empirical_status": "NOT_CLAIMED",
        "continuous_monitoring_claimed": False,
        "continuous_monitoring_statement": CONTINUOUS_MONITORING_STATEMENT,
        "as_of": as_of_text,
        "stale_after_seconds": stale_after,
        "first_observation": _iso(min(all_times)) if all_times else None,
        "last_observation": _iso(max(all_times)) if all_times else None,
        "changes": changes,
        "metrics": metrics,
        "latencies_seconds": detection_latencies,
        "lead_times_seconds": lead_times,
        "per_record": per_record,
        "live_collection_claimed": False,
    }
