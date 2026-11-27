"""CP9.2F offline safety and provider-capability benchmark."""
from __future__ import annotations

import argparse
import json
import socket
import statistics
import time
import tracemalloc
from pathlib import Path
from typing import Any

from tests.cp92e import brand, hybrid, models

from . import association, capability, cost, fixtures, ownership, zonefile

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
SCHEMA_VERSION = "cp92f-benchmark-1"


class OfflineViolation(RuntimeError):
    pass


def _blocked_connect(*args: Any, **kwargs: Any) -> None:
    raise OfflineViolation("CP9.2F benchmark must not open network connections")


def evidence_set() -> tuple[ownership.OwnershipEvidence, ...]:
    stamp = fixtures.COLLECTED_AT
    return (
        ownership.OwnershipEvidence(
            "acmecorp.com", "OWNER_INVENTORY", ownership.VERIFIED_OWNED,
            "owner-inventory", stamp),
        ownership.OwnershipEvidence(
            "acmecorp-partner.example", "AUTHORIZED_CONFIRMATION",
            ownership.VERIFIED_AUTHORIZED, "customer-confirmation", stamp),
        ownership.OwnershipEvidence(
            "acmecorp-login.com", "OWNER_EXCLUSION",
            ownership.VERIFIED_NOT_OWNED, "owner-inventory", stamp),
        ownership.OwnershipEvidence(
            "acmecorp-conflict.example", "OWNER_INVENTORY", ownership.VERIFIED_OWNED,
            "owner-inventory", stamp),
        ownership.OwnershipEvidence(
            "acmecorp-conflict.example", "OWNER_EXCLUSION", ownership.VERIFIED_NOT_OWNED,
            "customer-report", stamp),
        ownership.OwnershipEvidence(
            "acmecorp-stale.example", "OWNER_INVENTORY", ownership.VERIFIED_OWNED,
            "old-inventory", fixtures.STALE_DATE),
        ownership.OwnershipEvidence(
            "example.net", "CERTIFICATE_SAN", ownership.VERIFIED_OWNED,
            "sslmate-ct", stamp),
    )


def _safety_rows(observations: tuple[models.CandidateObservation, ...],
                 *, protected: str = "acmecorp.com",
                 suspicious: frozenset[str] = frozenset()) -> list[dict]:
    evidence = evidence_set()
    rows = []
    for item in observations:
        lexical = brand.associate(item, protected)
        state = ownership.classify(item.domain, evidence, now=fixtures.COLLECTED_AT)
        decision = association.assess(
            item, protected, ownership_result=state,
            independent_suspicious_evidence=item.domain in suspicious,
        )
        rows.append({
            "domain": item.domain,
            "lexical_before": lexical,
            "ownership_state": state["state"],
            "reserved_name": state["reserved_name"],
            "before_eligible": lexical in association.INVESTIGABLE_ASSOCIATION,
            "after_eligible": decision.investigation_eligible,
            "conflict_flagged": decision.conflict_flagged,
            "threat_points": decision.threat_points,
            "reasons": list(decision.reasons),
        })
    return rows


def run_offline() -> dict:
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked_connect  # type: ignore[assignment]
    socket.create_connection = _blocked_connect  # type: ignore[assignment]
    started = time.perf_counter()
    tracemalloc.start()
    try:
        general = tuple(
            fixtures.observed(domain) for domain in (
                "acmecorp-login.com", "acmecorp-secure.com",
                "acmecorp-partner.example", "acmecorp.com",
                "acmecorp-conflict.example", "acmecorp-stale.example",
                "example.net", "random-hosting.blogspot.com", "unrelated.com",
            )
        )
        general_rows = _safety_rows(general)

        reserved = tuple(
            models.CandidateObservation(
                domain=name, protected_domain="example.com",
                discovery_source="sslmate-ct-search",
                discovery_method="certificate_transparency",
                provider_id="sslmate", upstream_id="api.certspotter.com",
                observed_at="2025-12-02T00:00:00Z",
                collected_at=fixtures.COLLECTED_AT,
                source_record_id="12937142056",
                discovery_reason="CT SAN observation recorded in CP9.2E",
                brand_association="STRONG", source_confidence="MEDIUM",
                source_independence="UNKNOWN", freshness="HISTORICAL",
                safe_metadata_ref="ct:issuance-id",
                provenance={"source": "cp92e-live-record"},
            ) for name in fixtures.CP92E_LIVE_RESERVED_NAMES
        )
        reserved_rows = _safety_rows(reserved, protected="example.com")

        suppressed = _safety_rows(
            (fixtures.observed("unknown-owner.example"),),
            suspicious=frozenset({"unknown-owner.example"}),
        )

        zone = zonefile.ingest_zone(
            fixtures.ZONE_LINES, "acmecorp.com",
            snapshot_date=fixtures.SNAPSHOT_DATE,
            collected_at=fixtures.COLLECTED_AT,
            ownership_evidence=evidence_set(),
        )

        budget_observations = tuple(
            fixtures.observed(f"acmecorp-{index}.com") for index in range(20)
        )
        merged = hybrid.merge([], budget_observations,
                              official_domain="acmecorp.com")
        ordered = hybrid.prioritize(merged, "D_quality_aware", "acmecorp.com")
        budget = hybrid.schedule(ordered, max_requests=8)
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]
    elapsed = round((time.perf_counter() - started) * 1000, 3)

    def count(rows: list[dict], key: str) -> int:
        return sum(1 for row in rows if row[key])

    unjustified = count(general_rows, "before_eligible") - count(
        general_rows, "after_eligible"
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.2F",
        "mode": "offline-synthetic-ownership-safety",
        "capabilities": capability.category_report(),
        "recommendation": capability.RECOMMENDATION,
        "cost_model": cost.model(),
        "before_after": {
            "observations": len(general_rows),
            "strong_lexical_before": count(general_rows, "before_eligible"),
            "investigation_eligible_after": count(general_rows, "after_eligible"),
            "unjustified_automatic_triggers_removed": unjustified,
            "conflict_flagged": count(general_rows, "conflict_flagged"),
            "any_threat_points": count(general_rows, "threat_points"),
            "rows": general_rows,
        },
        "cp92e_reserved_regression": {
            "recorded_live_names": list(fixtures.CP92E_LIVE_RESERVED_NAMES),
            "strong_lexical_before": count(reserved_rows, "before_eligible"),
            "eligible_after": count(reserved_rows, "after_eligible"),
            "threat_points": count(reserved_rows, "threat_points"),
            "rows": reserved_rows,
        },
        "false_suppression_control": {
            "rows": suppressed,
            "eligible_with_independent_evidence": count(suppressed, "after_eligible"),
        },
        "zone_file_experiment": zone,
        "verification_budget": budget,
        "performance": {
            "wall_ms": elapsed,
            "peak_memory_kib": round(peak / 1024, 1),
            "note": "local offline measurement; not production latency",
        },
        "incremental_real_discovery_coverage": "NOT MEASURABLE",
        "claims": {
            "production_code_changed": False,
            "owner_action_taken": False,
            "provider_account_created": False,
            "restricted_data_downloaded": False,
            "synthetic_results_are_not_real_world": True,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run_offline()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "before_after": {
            key: value for key, value in payload["before_after"].items()
            if key != "rows"
        },
        "reserved_regression": {
            key: value for key, value in payload["cp92e_reserved_regression"].items()
            if key != "rows"
        },
        "zone_file": {
            "accepted": payload["zone_file_experiment"]["accepted_records"],
            "investigations": payload["zone_file_experiment"]["calls_for_investigation"],
            "threat_points": payload["zone_file_experiment"]["automatic_threat_points"],
        },
        "budget": {
            "requests": payload["verification_budget"]["requests"],
            "selected": payload["verification_budget"]["selected"],
        },
        "incremental_real_discovery_coverage": payload["incremental_real_discovery_coverage"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
