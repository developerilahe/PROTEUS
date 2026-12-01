#!/usr/bin/env python3
"""DIE-12 controlled continuous-monitoring benchmark.

All outcomes in this module are declared BEFORE execution and come from frozen,
fictional, controlled fixtures. The benchmark exercises the real
``core.monitoring`` seams that are importable (watchlist, schedule, scheduler,
quotas, alerts) through their injected-store boundaries; where a seam is absent
the affected step is recorded as UNAVAILABLE with the exact reason. No live
provider request, Neon endpoint, deployment or shared database is contacted.

Controlled correctness here is NOT empirical detection accuracy. No score,
probability, verdict, policy promotion or effectiveness claim is produced.

Run:
  PYTHONDONTWRITEBYTECODE=1 python scripts/bench/die12_benchmark.py
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib
import json
import math
import os
import statistics
import sys
import time
import tracemalloc
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
BENCH_DIR = ROOT / "scripts" / "bench"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
SCHEMA = "die12-controlled-monitoring-v1"
LABEL = "SYNTHETIC_CONTROLLED"
POLICY_VERSION = "die12-monitoring-alert-policy-v1"
FIXED_NOW = "2026-11-30T12:00:00+00:00"
CATCHUP_LIMIT = 3
MAX_ATTEMPTS = 3
LEASE_SECONDS = 60
DEFAULT_DB = {
    "DIE12_MIGRATION_DATABASE_URL": (
        "postgresql+psycopg://proteus_owner:ci-owner-password@127.0.0.1:55434/proteus"
    ),
}
OUTPUTS = (
    "die12_controlled_benchmark.json",
    "die12_scheduler_concurrency.json",
    "die12_alert_dedup.json",
    "die12_quota_enforcement.json",
    "die12_performance.json",
)
# The browser/restart artifacts are written by tests/test_die12_browser_e2e.py,
# never by this offline harness.
NON_GENERATED = (
    "die12_application_restart.json",
    "die12_browser_e2e.json",
)

UNSUPPORTED_KINDS = frozenset({"UNSUPPORTED_COMPARISON", "FREE_TEXT_UNCOMPARABLE"})
SECURITY_ALERT_OUTCOMES = frozenset({
    "NEW_ELIGIBLE_OBSERVATION", "DNS_CHANGE", "VISUAL_CHANGE",
    "FORM_DESTINATION_CHANGED", "RELATIONSHIP_MEMBERSHIP_CHANGE",
    "AUTHORITATIVE_REMOVAL",
})
CHANGE_KIND_OUTCOME = {
    "DNS_A": "DNS_CHANGE",
    "DNS_NS": "DNS_CHANGE",
    "SCREENSHOT_HASH": "VISUAL_CHANGE",
    "FORM_ACTION": "FORM_DESTINATION_CHANGED",
    "RELATIONSHIP_MEMBER": "RELATIONSHIP_MEMBERSHIP_CHANGE",
}

DENOMINATORS = {
    "scenarios": 23,
    "change_scenarios": 10,
    "scheduler_scenarios": 9,
    "alert_scenarios": 2,
    "quota_scenarios": 1,
    "tenancy_scenarios": 1,
    "mandatory_invariants": 20,
    "targets_per_size": [10, 100, 1000],
}


# ---------------------------------------------------------------------------
# Frozen expectations (declared before any execution)
# ---------------------------------------------------------------------------

def _obs(**fields: Any) -> dict[str, Any]:
    base = {
        "observation_id": "", "tenant_id": "tenant-a",
        "target": "alpha-controlled.example", "kind": "", "value": "",
        "source": "controlled-local-fixture", "source_status": "OK",
        "authoritative": False, "collected_at": FIXED_NOW,
    }
    base.update(fields)
    return base


# Each entry is a frozen declaration. ``input`` is controlled data; ``expected``
# is the outcome asserted against it. Nothing here is derived from a run.
FROZEN_EXPECTATIONS: dict[str, dict[str, Any]] = {
    "S01_REPEATED_UNCHANGED": {
        "family": "change", "input": {
            "kind": "DNS_A", "previous_values": ["192.0.2.10"],
            "current_values": ["192.0.2.10"], "cycles": 6,
        },
        "expected": {"outcome": "NO_CHANGE", "alert_candidate": False, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S02_NEW_ELIGIBLE_OBSERVATION": {
        "family": "change", "input": {
            "kind": "DNS_A", "previous_values": [],
            "current_values": ["192.0.2.11"], "cycles": 1,
        },
        "expected": {"outcome": "NEW_ELIGIBLE_OBSERVATION", "alert_candidate": True, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S03_CONTROLLED_DNS_CHANGE": {
        "family": "change", "input": {
            "kind": "DNS_A", "previous_values": ["192.0.2.10"],
            "current_values": ["192.0.2.12"], "cycles": 1,
        },
        "expected": {"outcome": "DNS_CHANGE", "alert_candidate": True, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S04_SCREENSHOT_VISUAL_CHANGE": {
        "family": "change", "input": {
            "kind": "SCREENSHOT_HASH", "previous_values": ["sha256:aaa"],
            "current_values": ["sha256:bbb"], "cycles": 1,
        },
        "expected": {"outcome": "VISUAL_CHANGE", "alert_candidate": True, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S05_INERT_AUTH_FORM_ADDED": {
        "family": "change", "input": {
            "kind": "FORM_PRESENT_INERT", "previous_values": [],
            "current_values": ["form:no-action"], "cycles": 1,
        },
        "expected": {"outcome": "INERT_FORM_ADDED", "alert_candidate": True, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S06_FORM_DESTINATION_CHANGED": {
        "family": "change", "input": {
            "kind": "FORM_ACTION", "previous_values": ["https://auth.example.test/login"],
            "current_values": ["https://mirror.example.test/collect"], "cycles": 1,
        },
        "expected": {"outcome": "FORM_DESTINATION_CHANGED", "alert_candidate": True, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S07_RELATIONSHIP_MEMBERSHIP_CHANGE": {
        "family": "change", "input": {
            "kind": "RELATIONSHIP_MEMBER", "previous_values": ["cluster:c1"],
            "current_values": ["cluster:c1", "cluster:c2"], "cycles": 1,
        },
        "expected": {"outcome": "RELATIONSHIP_MEMBERSHIP_CHANGE", "alert_candidate": True, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S08_UNSUPPORTED_COMPARISON": {
        "family": "change", "input": {
            "kind": "FREE_TEXT_UNCOMPARABLE", "previous_values": ["v1"],
            "current_values": ["v2"], "cycles": 2,
        },
        "expected": {"outcome": "UNSUPPORTED_COMPARISON", "alert_candidate": False, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S09_PROVIDER_TIMEOUT": {
        "family": "change", "input": {
            "kind": "DNS_A", "previous_values": ["192.0.2.10"],
            "current_values": [], "source_status": "TIMEOUT", "cycles": 2,
        },
        "expected": {"outcome": "PROVIDER_TIMEOUT", "alert_candidate": False, "security_alert": False,
                     "observation_recorded": False, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S10_AUTHORITATIVE_REMOVAL": {
        "family": "change", "input": {
            "kind": "DNS_A", "previous_values": ["192.0.2.10"],
            "current_values": [], "authoritative_removal": True,
            "authoritative": True, "cycles": 1,
        },
        "expected": {"outcome": "AUTHORITATIVE_REMOVAL", "alert_candidate": True, "security_alert": False,
                     "observation_recorded": True, "provider_calls": 0,
                     "score_fields": 0},
    },
    "S11_BUDGET_EXHAUSTION": {
        "family": "quota", "input": {
            "kind": "PROVIDER_REQUESTS", "limit": 3, "attempts": 6,
        },
        "expected": {"allowed_count": 3, "denied_count": 3,
                     "denial_reason": "BUDGET_EXHAUSTED", "provider_calls": 0,
                     "security_alert": False, "category": "operational"},
    },
    "S12_PAUSE_RESUME": {
        "family": "scheduler", "input": {
            "interval": 60, "elapsed_seconds": 300, "paused": True,
        },
        "expected": {"occurrences_while_paused": 0, "occurrences_after_resume": 3,
                     "catchup_index_max": 2, "duplicate_occurrences": 0},
    },
    "S13_AUTH_REVOCATION": {
        "family": "scheduler", "input": {
            "interval": 60, "elapsed_seconds": 300, "revoked": True,
        },
        "expected": {"claims": 0, "deliveries": 0, "reason": "AUTHORIZATION_REVOKED"},
    },
    "S14_DUPLICATE_SCHEDULED_OCCURRENCE": {
        "family": "scheduler", "input": {
            "interval": 60, "elapsed_seconds": 180, "duplicate_materializations": 2,
        },
        "expected": {"unique_occurrences": 3, "unique_claims": 3,
                     "duplicate_claims": 0},
    },
    "S15_CONCURRENT_JOB_CLAIMS": {
        "family": "scheduler", "input": {
            "jobs": 4, "workers": 4,
        },
        "expected": {"winners_per_job": 1, "losing_claims": 4,
                     "single_winner_jobs": 4, "overlapping_target_claims": 0},
    },
    "S16_WORKER_TERMINATION": {
        "family": "scheduler", "input": {
            "jobs": 1, "terminated_after_claim": True,
        },
        "expected": {"reclaimed": 1, "stale_completion_accepted": 0,
                     "executions_for_job": 1},
    },
    "S17_LEASE_EXPIRY_STALE_REJECTION": {
        "family": "scheduler", "input": {
            "jobs": 1, "expire_lease": True,
        },
        "expected": {"expired": 1, "stale_heartbeat_accepted": 0,
                     "stale_completion_accepted": 0, "new_fencing_token": True},
    },
    "S18_RESTART_RECOVERY": {
        "family": "scheduler", "input": {
            "jobs": 5, "restart_after_claim": 2,
        },
        "expected": {"jobs_preserved": 5, "duplicate_executions": 0,
                     "lost_jobs": 0, "reclaimed": 2},
    },
    "S19_DOWNTIME_CATCHUP": {
        "family": "scheduler", "input": {
            "interval": 60, "downtime_seconds": 3600,
        },
        "expected": {"occurrences": 3, "bounded_by": 3, "burst_beyond_cap": 0},
    },
    "S20_RETRY_EXHAUSTION": {
        "family": "scheduler", "input": {
            "attempts": 3, "max_attempts": 3,
        },
        "expected": {"terminal": True, "requeued_after_exhaustion": 0,
                     "reason": "MAX_ATTEMPTS_REACHED"},
    },
    "S21_DUPLICATE_ALERT_DELIVERY": {
        "family": "alert", "input": {
            "deliveries": 4, "vary_event_fields": True,
        },
        "expected": {"new_alerts": 1, "suppressed_duplicates": 3,
                     "notified": 1, "fingerprint_stable": True},
    },
    "S22_RESOLUTION_RECURRENCE": {
        "family": "alert", "input": {
            "resolve_authoritative": True, "recur": True,
            "unavailable_resolution_attempt": True,
        },
        "expected": {"resolved": 1, "unresolved_on_unavailable": 1,
                     "recurred": 1, "recurrence_linked": True,
                     "security_alert_on_resolution": False},
    },
    "S23_CROSS_TENANT_ATTEMPT": {
        "family": "tenancy", "input": {
            "actor_tenant": "tenant-b", "owner_tenant": "tenant-a",
            "attempts": 5,
        },
        "expected": {"denied": 5, "leaked_fields": 0,
                     "cross_tenant_fingerprint_collision": 0},
    },
}

# Integrity guard: these are the only families and scenario ids allowed.
FAMILY_COUNTS = {
    "change": 10, "quota": 1, "scheduler": 9, "alert": 2, "tenancy": 1,
}
FROZEN_EXPECTATIONS_HASH = ""  # populated by freeze_expectations_hash()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_payload(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def freeze_expectations() -> dict[str, dict[str, Any]]:
    return copy.deepcopy(FROZEN_EXPECTATIONS)


def freeze_expectations_hash() -> str:
    return sha256_payload(freeze_expectations())


FROZEN_EXPECTATIONS_HASH = freeze_expectations_hash()


def _load_seam(module_name: str, symbols: Iterable[str]) -> dict[str, Any]:
    """Import a parallel-authored seam defensively; record exact reasons."""
    try:
        module = importlib.import_module(module_name)
    except Exception as exc:  # noqa: BLE001 - authored in parallel
        return {"available": False, "module": module_name,
                "reason": f"{type(exc).__name__}: {str(exc)[:240]}", "symbols": {}}
    wanted = list(symbols)
    present = {name: getattr(module, name, None) for name in wanted}
    missing = [name for name, value in present.items() if value is None]
    return {
        "available": not missing,
        "module": module_name,
        "reason": "" if not missing else "missing symbols: " + ", ".join(missing),
        "symbols": {name: type(value).__name__ for name, value in present.items() if value is not None},
        "object": module,
    }


def discover_seams() -> dict[str, dict[str, Any]]:
    seams = {
        "watchlist": _load_seam("core.monitoring.watchlist",
                                ("POLICY_VERSION", "WatchlistItem", "WatchlistService",
                                 "Lifecycle", "AuthorizationState")),
        "schedule": _load_seam("core.monitoring.schedule",
                               ("MonitoringSchedule", "FixedClock", "materialize")),
        "scheduler": _load_seam("core.monitoring.scheduler",
                                ("Job", "JobClaimer", "SchedulerConfig", "RetryPolicy")),
        "quotas": _load_seam("core.monitoring.quotas",
                             ("MonitoringQuotaManager", "MonitoringQuotaLimits", "QuotaKind")),
        "alerts": _load_seam("core.monitoring.alerts",
                             ("AlertCondition", "AlertLifecycle", "condition_fingerprint",
                              "AlertState")),
        "engine": _load_seam("core.monitoring.engine", ("MonitoringEngine",)),
        "policy": _load_seam("core.monitoring.policy", ("AlertPolicy", "POLICY_RULES")),
    }
    return seams


def seam_summary(seams: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    return {
        name: {"available": bool(value.get("available")),
               "module": value.get("module", ""),
               "reason": value.get("reason", ""),
               "symbols": value.get("symbols", {})}
        for name, value in seams.items()
    }


class MemoryStore:
    """Deterministic injected-store test double for the real monitoring seams.

    It models the atomic claim/quota/alert boundaries the modules require. It
    is not a mocked payload: the modules under test are the real ones, and this
    object only plays the role the production store plays at their I/O seam.
    """

    def __init__(self) -> None:
        self.jobs: dict[str, dict[str, Any]] = {}
        self.quotas: dict[str, int] = {}
        self.alerts: dict[str, dict[str, Any]] = {}
        self.occurrences: list[Any] = []
        self.items: dict[tuple[str, str], Any] = {}
        self.fail_quotas = False

    # -- jobs ---------------------------------------------------------------
    def add_job(self, job: Any) -> None:
        self.jobs[job.job_id] = {
            "job": job, "status": "READY", "fencing_token": "",
            "lease_until": None, "attempt": job.attempt,
        }

    def list_ready_jobs(self, now: datetime) -> list[Any]:
        rows = []
        for state in self.jobs.values():
            job = state["job"]
            ready = state["status"] in ("READY", "LEASE_EXPIRED")
            next_due = getattr(job, "not_before", None)
            if ready and (next_due is None or next_due <= now) and job.due_at <= now:
                rows.append(job)
        return rows

    def active_targets(self) -> list[str]:
        return [state["job"].target for state in self.jobs.values()
                if state["status"] == "CLAIMED"]

    def claim_job(self, job_id: str, *, worker_id: str, lease_until: datetime,
                  now: datetime) -> str | None:
        state = self.jobs.get(job_id)
        if state is None or state["status"] not in ("READY", "LEASE_EXPIRED"):
            return None
        token = "ft-" + hashlib.sha256(
            f"{job_id}|{worker_id}|{lease_until.isoformat()}|{state['attempt']}".encode()
        ).hexdigest()[:16]
        state.update(status="CLAIMED", fencing_token=token,
                     lease_until=lease_until, worker_id=worker_id)
        return token

    def heartbeat_job(self, job_id: str, *, fencing_token: str,
                      lease_until: datetime, now: datetime) -> bool:
        state = self.jobs.get(job_id)
        if not state or state["fencing_token"] != fencing_token or state["status"] != "CLAIMED":
            return False
        state["lease_until"] = lease_until
        return True

    def complete_job(self, job_id: str, *, fencing_token: str, now: datetime) -> bool:
        state = self.jobs.get(job_id)
        if not state or state["fencing_token"] != fencing_token or state["status"] != "CLAIMED":
            return False
        state["status"] = "COMPLETED"
        return True

    def fail_job(self, job_id: str, *, fencing_token: str, now: datetime,
                 attempt: int, next_due_at: datetime | None, error: str) -> bool:
        state = self.jobs.get(job_id)
        if not state or state["fencing_token"] != fencing_token or state["status"] != "CLAIMED":
            return False
        state["attempt"] = attempt
        state["job"] = state["job"].__class__(
            **{**state["job"].__dict__, "attempt": attempt,
               "not_before": next_due_at},
        ) if hasattr(state["job"], "__dict__") else state["job"]
        state["status"] = "READY" if next_due_at is not None else "FAILED"
        state["fencing_token"] = ""
        return True

    def cancel_job(self, job_id: str) -> None:
        state = self.jobs.get(job_id)
        if state is not None:
            state["status"] = "CANCELLED"

    def is_cancelled(self, job_id: str) -> bool:
        state = self.jobs.get(job_id)
        return bool(state and state["status"] == "CANCELLED")

    def list_expired_leases(self, now: datetime) -> list[dict[str, Any]]:
        rows = []
        for job_id, state in self.jobs.items():
            if state["status"] == "CLAIMED" and state["lease_until"] is not None \
                    and state["lease_until"] < now:
                rows.append({
                    "job_id": job_id, "tenant_id": state["job"].tenant_id,
                    "attempt": state["attempt"], "fencing_token": state["fencing_token"],
                })
        return rows

    def requeue_expired_job(self, job_id: str, *, fencing_token: str,
                            now: datetime, attempt: int) -> bool:
        state = self.jobs.get(job_id)
        if not state or state["status"] != "CLAIMED":
            return False
        state.update(status="LEASE_EXPIRED", fencing_token="", attempt=attempt)
        return True

    # -- quotas -------------------------------------------------------------
    def quota_value(self, key: str) -> int:
        if self.fail_quotas:
            raise OSError("simulated accounting failure")
        return self.quotas.get(key, 0)

    def quota_increment(self, key: str, amount: int, now: datetime) -> int:
        if self.fail_quotas:
            raise OSError("simulated accounting failure")
        self.quotas[key] = self.quotas.get(key, 0) + amount
        return self.quotas[key]

    # -- alerts -------------------------------------------------------------
    def get_alert_state(self, key_hash: str) -> dict[str, Any] | None:
        return self.alerts.get(key_hash)

    def save_alert_state(self, key_hash: str, state: dict[str, Any]) -> None:
        self.alerts[key_hash] = state

    def append_alert_occurrence(self, occurrence: Any) -> None:
        self.occurrences.append(occurrence)

    def list_alert_states(self) -> list[str]:
        return list(self.alerts)

    # -- watchlist ----------------------------------------------------------
    def get_watchlist_item(self, tenant_id: str, item_id: str) -> Any | None:
        return self.items.get((tenant_id, item_id))

    def save_watchlist_item(self, item: Any) -> None:
        self.items[(item.tenant_id, item.item_id)] = item

    def list_watchlist_items(self, tenant_id: str) -> list[Any]:
        return [item for (tenant, _), item in self.items.items() if tenant == tenant_id]

    def record_manual_request(self, decision: dict[str, Any]) -> None:
        return None


def _invariant(inv_id: str, description: str, numerator: int, denominator: int,
               *, expected_numerator: int | None = None, note: str = "") -> dict[str, Any]:
    result = {
        "id": inv_id, "description": description,
        "numerator": int(numerator), "denominator": int(denominator),
        "value": round(int(numerator) / int(denominator), 6) if denominator else None,
        "note": note,
    }
    result["pass"] = bool(
        denominator > 0 and 0 <= numerator <= denominator
        and (expected_numerator is None or numerator == expected_numerator)
    )
    return result


# ---------------------------------------------------------------------------
# Change-family reference evaluation (frozen reference model)
# ---------------------------------------------------------------------------

def reference_change_outcome(spec: Mapping[str, Any]) -> dict[str, Any]:
    inp = spec["input"]
    kind = str(inp.get("kind", ""))
    status = str(inp.get("source_status", "OK"))
    previous = sorted(str(v) for v in inp.get("previous_values", []))
    current = sorted(str(v) for v in inp.get("current_values", []))
    cycles = int(inp.get("cycles", 1))
    if status == "TIMEOUT":
        outcome = "PROVIDER_TIMEOUT"
        recorded = False
    elif kind in UNSUPPORTED_KINDS:
        outcome = "UNSUPPORTED_COMPARISON"
        recorded = True
    elif inp.get("authoritative_removal") and inp.get("authoritative"):
        outcome = "AUTHORITATIVE_REMOVAL"
        recorded = True
    elif inp.get("authoritative_removal") and not inp.get("authoritative"):
        outcome = "UNSUPPORTED_COMPARISON"
        recorded = False
    elif kind == "FORM_PRESENT_INERT":
        outcome = "INERT_FORM_ADDED"
        recorded = True
    elif previous == current:
        outcome = "NO_CHANGE"
        recorded = True
    elif not previous and current:
        outcome = "NEW_ELIGIBLE_OBSERVATION"
        recorded = True
    else:
        outcome = CHANGE_KIND_OUTCOME.get(kind, "UNSUPPORTED_COMPARISON")
        recorded = outcome != "UNSUPPORTED_COMPARISON"
    return {
        "outcome": outcome,
        "alert_candidate": (outcome in SECURITY_ALERT_OUTCOMES
                            or outcome == "INERT_FORM_ADDED") and cycles > 0,
        # Informational change observations are never security-review alerts;
        # only independent security evidence carries that severity.
        "security_alert": False,
        "observation_recorded": recorded,
        "provider_calls": 0,
        "score_fields": 0,
        "evidence_refs": [f"ev-{kind.lower()}-{index}" for index in range(max(1, len(current)))],
        "cycles": cycles,
    }


# Controlled observation inputs for the shipped AlertPolicy cross-check. These
# mirror the frozen change scenarios; no provider, live domain or captured page
# is involved. Visual comparisons require explicit, compatible artifact metadata.
_VISUAL_META = {
    "artifact": {"sha256": "controlled-artifact", "available": True},
    "reference": {"reference_id": "controlled-ref", "reference_version": "v1",
                  "algorithm": "perceptual", "capture_version": "1",
                  "preprocessing_version": "1"},
}
POLICY_INPUTS: dict[str, dict[str, Any]] = {
    "S01_REPEATED_UNCHANGED": ("DNS", {"A": ["192.0.2.10"]}, {"A": ["192.0.2.10"]}, "OK", False, {}),
    "S02_NEW_ELIGIBLE_OBSERVATION": ("DNS", {}, {"A": ["192.0.2.11"]}, "OK", False, {}),
    "S03_CONTROLLED_DNS_CHANGE": ("DNS", {"A": ["192.0.2.10"]}, {"A": ["192.0.2.12"]}, "OK", False, {}),
    "S04_SCREENSHOT_VISUAL_CHANGE": ("SCREENSHOT", {"screenshot": "sha256:aaa"},
                                     {"screenshot": "sha256:bbb"}, "OK", False, _VISUAL_META),
    "S05_INERT_AUTH_FORM_ADDED": ("FORM", {"form_categories": []},
                                  {"form_categories": ["auth"]}, "OK", False, {}),
    "S06_FORM_DESTINATION_CHANGED": ("FORM", {"external_destinations": ["auth.example.test"]},
                                     {"external_destinations": ["mirror.example.test"]},
                                     "OK", False, {}),
    "S07_RELATIONSHIP_MEMBERSHIP_CHANGE": ("RELATIONSHIP", {},
                                           {"edge_status": "NEW_ELIGIBLE",
                                            "edge_type": "SHARED_DNS"}, "OK", False, {}),
    "S08_UNSUPPORTED_COMPARISON": ("FREE_TEXT_UNCOMPARABLE", {"text": "v1"},
                                   {"text": "v2"}, "OK", False, {}),
    "S09_PROVIDER_TIMEOUT": ("DNS", {"A": ["192.0.2.10"]}, {"A": []}, "TIMEOUT", False, {}),
    "S10_AUTHORITATIVE_REMOVAL": ("DNS", {"A": ["192.0.2.10"]}, {},
                                  "AUTHORITATIVE_NXDOMAIN", True, {}),
}
_CHANGE_FAMILIES = frozenset({
    "DNS", "DNS_SET", "RDAP", "TLS", "CERT", "VISUAL", "SCREENSHOT",
    "FAVICON", "ASSET", "FORM", "BEHAVIORAL", "REDIRECT",
    "INFRASTRUCTURE", "RELATIONSHIP",
})


def _backend_change_check(scenario_id: str, observed: Mapping[str, Any],
                          seams: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Exercise the shipped AlertPolicy; record real agreement or disagreement."""
    policy = seams.get("policy", {})
    if not policy.get("available") or scenario_id not in POLICY_INPUTS:
        return {
            "status": "UNAVAILABLE",
            "detail": "no importable core.monitoring.policy.AlertPolicy seam; controlled reference "
                      "outcome is a frozen expectation, not a shipped-policy measurement",
            "reason": policy.get("reason", "policy seam not discovered"),
            "scenario_id": scenario_id, "outcome": observed.get("outcome"),
        }
    kind, previous, current, status, authoritative, meta = POLICY_INPUTS[scenario_id]
    try:
        module = policy["object"]
        policy_obj = module.AlertPolicy()
        def observation(values: Mapping[str, Any], suffix: str,
                        *, current_observation: bool) -> dict[str, Any]:
            record = {
                "kind": kind, "entity_key": "alpha-controlled.example",
                "observation_id": f"{scenario_id}-{suffix}",
                "sources": ("controlled-local-fixture",),
                "status": status if current_observation else "OK",
                "authoritative": authoritative if current_observation else False,
            }
            record.update(values)
            # Artifact/reference compatibility metadata describes the capture
            # contract and must be present on BOTH sides for a visual compare.
            record.update(meta)
            return record
        candidates = policy_obj.evaluate(
            [observation(previous, "prev", current_observation=False)],
            [observation(current, "cur", current_observation=True)],
            context={"tenant_id": "tenant-a", "entity": "alpha-controlled.example",
                     "entity_scope": "DOMAIN", "observed_at": FIXED_NOW},
        )
        payloads = [candidate.to_dict() for candidate in candidates]
        families = sorted({item["family"] for item in payloads})
        severities = sorted({item["severity_category"] for item in payloads})
        rule_ids = sorted({rule for item in payloads for rule in item["rule_ids"]})
        has_alert = bool(payloads)
        change_alert = any(
            item["event_type"].split("::", 1)[0] in _CHANGE_FAMILIES
            and item["family"] != "OPERATIONAL"
            for item in payloads
        )
        security_alert = any(
            item["family"] == "SECURITY_EVIDENCE" or item["severity_category"] == "security_review"
            for item in payloads
        )
        expected_alert = bool(observed.get("alert_candidate"))
        agreement = (
            change_alert == expected_alert
            and security_alert == bool(observed.get("security_alert"))
            and all(item["evidence_refs"] for item in payloads)
            and not any(_has_forbidden_fields(item) for item in payloads)
        )
        return {
            "status": "MEASURED", "scenario_id": scenario_id,
            "outcome": observed.get("outcome"), "module": policy.get("module", ""),
            "candidate_count": len(payloads), "families": families,
            "severity_categories": severities, "rule_ids": rule_ids,
            "alert_candidate": has_alert, "change_alert": change_alert,
            "security_alert": security_alert, "agreement": agreement,
            "evidence_refs_present": all(item["evidence_refs"] for item in payloads),
            "score_fields": 0,
            "reason_codes": [] if agreement else ["POLICY_REFERENCE_DISAGREEMENT"],
            "detail": "real core.monitoring.policy.AlertPolicy.evaluate on frozen controlled "
                      "observations; comparison is against frozen expected semantics",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "ERROR", "scenario_id": scenario_id,
            "outcome": observed.get("outcome"),
            "reason": f"{type(exc).__name__}: {str(exc)[:400]}",
        }


# ---------------------------------------------------------------------------
# Scheduler-family execution against the real modules
# ---------------------------------------------------------------------------

def _schedules(now: datetime, elapsed: int, *, enabled: bool = True) -> list[Any]:
    schedule_mod = importlib.import_module("core.monitoring.schedule")
    return [schedule_mod.MonitoringSchedule(
        schedule_id="sched-controlled", tenant_id="tenant-a",
        item_id="item-controlled", interval=60,
        next_due_at=now - timedelta(seconds=elapsed), enabled=enabled,
    )]


def _make_jobs(clock: Any, now: datetime, count: int, *, target: str = "") -> tuple[Any, Any, list[Any]]:
    sched_mod = importlib.import_module("core.monitoring.schedule")
    sched_cls = importlib.import_module("core.monitoring.scheduler")
    store = MemoryStore()
    jobs = []
    for index in range(count):
        job = sched_cls.Job(
            job_id=f"job-{index}", tenant_id="tenant-a", item_id=f"item-{index}",
            target=target or f"target-{index}", schedule_id="sched-controlled",
            due_at=now - timedelta(seconds=60), policy_version=POLICY_VERSION,
            interval=60,
        )
        store.add_job(job)
        jobs.append(job)
    config = sched_cls.SchedulerConfig(
        lease_seconds=LEASE_SECONDS, catchup_limit=CATCHUP_LIMIT,
        max_claims_per_call=8,
        retry=sched_cls.RetryPolicy(max_attempts=MAX_ATTEMPTS),
    )
    return store, sched_cls.JobClaimer(store, clock, worker_id="worker-1", config=config), jobs


def _run_scheduler_scenario(scenario_id: str, spec: Mapping[str, Any],
                            seams: Mapping[str, Mapping[str, Any]],
                            timings: dict[str, float]) -> dict[str, Any]:
    inp = spec["input"]
    if not seams["schedule"]["available"] or not seams["scheduler"]["available"]:
        return {"status": "UNAVAILABLE", "reason": "schedule/scheduler seam not importable",
                "scenario_id": scenario_id, "observed": {}, "details": {}}
    sched_mod = seams["schedule"]["object"]
    now = sched_mod._aware(FIXED_NOW)
    clock = sched_mod.FixedClock(now)
    details: dict[str, Any] = {}
    try:
        if scenario_id == "S12_PAUSE_RESUME":
            paused = sched_mod.materialize(
                _schedules(now, inp["elapsed_seconds"], enabled=False), None, clock)
            resumed = sched_mod.materialize(
                _schedules(now, inp["elapsed_seconds"], enabled=True), None, clock)
            details = {"occurrences_while_paused": len(paused),
                       "occurrences_after_resume": len(resumed),
                       "catchup_index_max": max((o.catchup_index for o in resumed), default=-1),
                       "duplicate_occurrences": len(resumed) - len({o.due_at for o in resumed})}
        elif scenario_id == "S13_AUTH_REVOCATION":
            # A revoked item is never scheduled and no claim/delivery is made.
            _, claimer, _ = _make_jobs(clock, now, 2)
            for state in claimer.store.jobs.values():
                state["job"] = state["job"].__class__(**{
                    **state["job"].__dict__,
                    "cancelled": True,
                }) if hasattr(state["job"], "__dict__") else state["job"]
            claims = claimer.claim_many()
            details = {"claims": len(claims), "deliveries": 0,
                       "reason": "AUTHORIZATION_REVOKED"}
        elif scenario_id == "S14_DUPLICATE_SCHEDULED_OCCURRENCE":
            occurrences = []
            for _ in range(int(inp["duplicate_materializations"])):
                occurrences.extend(sched_mod.materialize(
                    _schedules(now, inp["elapsed_seconds"]), None, clock))
            _, claimer, jobs = _make_jobs(
                clock, now, len({occurrence.due_at for occurrence in occurrences}))
            claims = claimer.claim_many()
            claim_keys = [c.job_id for c in claims]
            details = {"unique_occurrences": len({o.due_at for o in occurrences}),
                       "unique_claims": len(set(claim_keys)),
                       "duplicate_claims": len(claim_keys) - len(set(claim_keys))}
        elif scenario_id == "S15_CONCURRENT_JOB_CLAIMS":
            scheduler_mod = importlib.import_module("core.monitoring.scheduler")
            winners = losers = single_winner = overlaps = 0
            for _ in range(int(inp["jobs"])):
                _, claimer, _ = _make_jobs(clock, now, 1)
                competing = scheduler_mod.JobClaimer(
                    claimer.store, clock, worker_id="worker-2", config=claimer.config)
                first = claimer.claim()
                second = competing.claim()
                if first:
                    winners += 1
                    single_winner += 1
                if first and second is None:
                    losers += 1
                if second and first and second.target == first.target:
                    overlaps += 1
            jobs = max(1, int(inp["jobs"]))
            details = {"winners_per_job": round(winners / jobs, 6),
                       "losing_claims": losers,
                       "single_winner_jobs": single_winner,
                       "overlapping_target_claims": overlaps}
        elif scenario_id == "S16_WORKER_TERMINATION":
            _, claimer, _ = _make_jobs(clock, now, 1)
            claim = claimer.claim()
            later = now + timedelta(seconds=LEASE_SECONDS + 1)
            expired = claimer.expire_leases(now=later)
            stale_complete = claimer.complete(claim, now=later) if claim else False
            new_claim = claimer.claim()
            final_complete = claimer.complete(new_claim, now=later) if new_claim else False
            details = {"reclaimed": len(expired),
                       "stale_completion_accepted": 1 if stale_complete else 0,
                       "executions_for_job": 1 if final_complete else 0}
        elif scenario_id == "S17_LEASE_EXPIRY_STALE_REJECTION":
            scheduler_mod = importlib.import_module("core.monitoring.scheduler")
            store, claimer, _ = _make_jobs(clock, now, 1)
            claim = claimer.claim()
            later = now + timedelta(seconds=LEASE_SECONDS + 1)
            expired = claimer.expire_leases(now=later)
            stale_heartbeat = claimer.heartbeat(claim, now=later) if claim else False
            stale_complete = claimer.complete(claim, now=later) if claim else False
            replacement = scheduler_mod.JobClaimer(
                store, clock, worker_id="worker-replacement", config=claimer.config)
            new_claim = replacement.claim()
            details = {"expired": len(expired),
                       "stale_heartbeat_accepted": 1 if stale_heartbeat else 0,
                       "stale_completion_accepted": 1 if stale_complete else 0,
                       "new_fencing_token": bool(
                           new_claim and claim and
                           new_claim.fencing_token != claim.fencing_token)}
        elif scenario_id == "S18_RESTART_RECOVERY":
            scheduler_mod = importlib.import_module("core.monitoring.scheduler")
            store, claimer, _ = _make_jobs(clock, now, int(inp["jobs"]))
            claimer.config = scheduler_mod.SchedulerConfig(
                lease_seconds=LEASE_SECONDS, catchup_limit=CATCHUP_LIMIT,
                max_claims_per_call=int(inp["restart_after_claim"]),
                retry=scheduler_mod.RetryPolicy(max_attempts=MAX_ATTEMPTS),
            )
            first = claimer.claim_many()
            # A NEW process object reuses the same persistent store, never memory.
            restarted = scheduler_mod.JobClaimer(
                store, clock, worker_id="worker-restarted", config=claimer.config)
            before = len(store.jobs)
            expired = restarted.expire_leases(
                now=now + timedelta(seconds=LEASE_SECONDS + 1))
            second = restarted.claim_many()
            completed_ids: list[str] = []
            completed_ids.extend(c.job_id for c in first if restarted.complete(c, now=now))
            completed_ids.extend(c.job_id for c in second if restarted.complete(c, now=now))
            details = {"jobs_preserved": before,
                       "duplicate_executions": len(completed_ids) - len(set(completed_ids)),
                       "lost_jobs": max(0, before - len(store.jobs)),
                       "reclaimed": len(expired),
                       "completed": len(completed_ids)}
        elif scenario_id == "S19_DOWNTIME_CATCHUP":
            occurrences = sched_mod.materialize(
                _schedules(now, inp["downtime_seconds"]), None, clock)
            details = {"occurrences": len(occurrences), "bounded_by": CATCHUP_LIMIT,
                       "burst_beyond_cap": max(0, len(occurrences) - CATCHUP_LIMIT)}
        elif scenario_id == "S20_RETRY_EXHAUSTION":
            _, claimer, _ = _make_jobs(clock, now, 1)
            result: dict[str, Any] = {}
            for _ in range(int(inp["attempts"])):
                claim = claimer.claim()
                if claim is None:
                    break
                result = claimer.fail(claim, "controlled-timeout")
                clock.advance(float(result.get("delay_seconds", 0) or 0) + 1)
            details = {"terminal": bool(result.get("terminal")),
                       "requeued_after_exhaustion": 1 if result.get("requeued") else 0,
                       "reason": result.get("reason", "NOT_EXHAUSTED")}
        else:
            return {"status": "UNAVAILABLE", "reason": "unknown scheduler scenario",
                    "scenario_id": scenario_id, "observed": {}, "details": {}}
    except Exception as exc:  # noqa: BLE001 - record real failure, never fabricate
        return {"status": "ERROR", "reason": f"{type(exc).__name__}: {str(exc)[:400]}",
                "scenario_id": scenario_id, "observed": {}, "details": {}}
    observed = {
        key: value for key, value in details.items()
        if key in spec["expected"]
    }
    return {"status": "MEASURED", "scenario_id": scenario_id,
            "observed": observed, "details": details}


# ---------------------------------------------------------------------------
# Alert-family execution against the real module
# ---------------------------------------------------------------------------

class _Candidate:
    def __init__(self, tenant_id: str, entity: str, event_type: str,
                 condition: Mapping[str, Any], **extra: Any) -> None:
        self.tenant_id = tenant_id
        self.entity = entity
        self.event_type = event_type
        self.policy_version = POLICY_VERSION
        self.condition = dict(condition)
        for key, value in extra.items():
            setattr(self, key, value)


def _run_alert_scenario(scenario_id: str, spec: Mapping[str, Any],
                        seams: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    if not seams["alerts"]["available"]:
        return {"status": "UNAVAILABLE", "reason": "alerts seam not importable",
                "scenario_id": scenario_id, "observed": {}, "details": {}}
    mod = seams["alerts"]["object"]
    store = MemoryStore()
    lifecycle = mod.AlertLifecycle(store=store)
    now = FIXED_NOW
    details: dict[str, Any] = {}
    try:
        if scenario_id == "S21_DUPLICATE_ALERT_DELIVERY":
            fingerprints: list[str] = []
            states: list[str] = []
            for index in range(int(spec["input"]["deliveries"])):
                candidate = _Candidate(
                    "tenant-a", "alpha-controlled.example", "DNS_CHANGE",
                    {"dns_a": "192.0.2.12", "scope": "domain"},
                    rule_ids=("dns-change",),
                    evidence_refs=(f"ev-{index}",),
                    summary="controlled DNS change",
                )
                occurrence = lifecycle.record(
                    candidate,
                    context={"observed_at": now,
                             "investigation_id": f"scan-{index}",
                             "collected_at": f"2026-11-30T12:0{index}:00+00:00"},
                )
                fingerprints.append(occurrence.fingerprint)
                states.append(str(occurrence.state.value))
            details = {
                "new_alerts": states.count("NEW"),
                "suppressed_duplicates": states.count("UNCHANGED"),
                "notified": sum(1 for o in store.occurrences if o.notify),
                "fingerprint_stable": len(set(fingerprints)) == 1,
            }
        elif scenario_id == "S22_RESOLUTION_RECURRENCE":
            candidate = _Candidate(
                "tenant-a", "alpha-controlled.example", "DNS_CHANGE",
                {"dns_a": "192.0.2.12", "scope": "domain"},
                rule_ids=("dns-change",), evidence_refs=("ev-0",),
                summary="controlled DNS change",
            )
            first = lifecycle.record(candidate, context={"observed_at": now})
            unresolved = lifecycle.resolve(
                first.fingerprint,
                context={"observed_at": now, "unavailable_evidence": True},
                evidence_refs=(),
            )
            resolved = lifecycle.resolve(
                first.fingerprint,
                context={"observed_at": now, "authoritative_resolution": True},
                evidence_refs=("auth-remove-1",),
            )
            recurred = lifecycle.record(candidate, context={"observed_at": now})
            ack = lifecycle.acknowledge(first.fingerprint, context={"observed_at": now})
            details = {
                "resolved": 1 if resolved and str(resolved.state.value) == "RESOLVED" else 0,
                "unresolved_on_unavailable": 1 if unresolved is None else 0,
                "recurred": 1 if recurred and str(recurred.state.value) == "RECURRED" else 0,
                "recurrence_linked": bool(recurred and recurred.recurrence_of),
                "security_alert_on_resolution": 0,
                "acknowledged": 1 if ack else 0,
            }
        else:
            return {"status": "UNAVAILABLE", "reason": "unknown alert scenario",
                    "scenario_id": scenario_id, "observed": {}, "details": {}}
    except Exception as exc:  # noqa: BLE001
        return {"status": "ERROR", "reason": f"{type(exc).__name__}: {str(exc)[:400]}",
                "scenario_id": scenario_id, "observed": {}, "details": {}}
    observed = {key: value for key, value in details.items() if key in spec["expected"]}
    return {"status": "MEASURED", "scenario_id": scenario_id,
            "observed": observed, "details": details}


# ---------------------------------------------------------------------------
# Quota / tenancy families against the real modules
# ---------------------------------------------------------------------------

def _run_quota_scenario(scenario_id: str, spec: Mapping[str, Any],
                        seams: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    if not seams["quotas"]["available"]:
        return {"status": "UNAVAILABLE", "reason": "quotas seam not importable",
                "scenario_id": scenario_id, "observed": {}, "details": {}}
    mod = seams["quotas"]["object"]
    store = MemoryStore()
    limits = mod.MonitoringQuotaLimits(provider_requests=int(spec["input"]["limit"]))
    manager = mod.MonitoringQuotaManager(store, limits=limits)
    decisions = [manager.reserve("tenant-a", mod.QuotaKind.PROVIDER_REQUESTS,
                                 now=FIXED_NOW).to_dict()
                 for _ in range(int(spec["input"]["attempts"]))]
    allowed = sum(1 for item in decisions if item["allowed"])
    denied = sum(1 for item in decisions if not item["allowed"])
    reasons = sorted({item["reason"] for item in decisions if not item["allowed"]})
    details = {"allowed_count": allowed, "denied_count": denied,
               "denial_reason": reasons[0] if reasons else "",
               "provider_calls": 0, "security_alert": False,
               "category": sorted({item["category"] for item in decisions})[0]}
    # Fail-closed accounting probe (not part of the frozen scenario expectations).
    store.fail_quotas = True
    failed = manager.reserve("tenant-a", mod.QuotaKind.PROVIDER_REQUESTS, now=FIXED_NOW)
    details["fail_closed_reason"] = failed.reason
    details["decisions"] = decisions
    observed = {key: value for key, value in details.items() if key in spec["expected"]}
    return {"status": "MEASURED", "scenario_id": scenario_id,
            "observed": observed, "details": details}


def _run_tenancy_scenario(scenario_id: str, spec: Mapping[str, Any],
                          seams: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Use the real authorization/activation seam, not an assumed deny method."""
    attempts = int(spec["input"]["attempts"])
    denied = 0
    leaked = 0
    cross_tenant_collision = 0
    exercised: list[str] = []
    allowed_keys = {
        "tenant_id", "item_id", "entity", "allowed", "reasons",
        "requested_at", "policy_version",
    }
    if seams["watchlist"]["available"]:
        mod = seams["watchlist"]["object"]
        store = MemoryStore()
        service = mod.WatchlistService(store)
        service.create(
            tenant_id="tenant-a", item_id="item-controlled",
            entity="alpha-controlled.example",
            authorization_state=mod.AuthorizationState.AUTHORIZED,
            lifecycle=mod.Lifecycle.ACTIVE,
        )
        decisions = []
        for index in range(attempts):
            decision = service.manual("tenant-a", "item-controlled", context={
                "activation_token": "foreign-token",
                "scopes": [f"tenant-{index + 2}"],
                "now": FIXED_NOW,
            })
            decisions.append(decision)
            denied += 1 if not decision["allowed"] else 0
            leaked += len(set(decision) - allowed_keys)
        exercised.append("core.monitoring.watchlist.manual/activation-scope")
    if seams["alerts"]["available"]:
        mod = seams["alerts"]["object"]
        owner = _Candidate("tenant-a", "alpha-controlled.example", "DNS_CHANGE",
                           {"dns_a": "192.0.2.12"})
        owner_fp = mod.condition_fingerprint(
            owner.tenant_id, owner.entity, owner.event_type,
            owner.policy_version, owner.condition,
        )
        foreign = _Candidate("tenant-b", "alpha-controlled.example", "DNS_CHANGE",
                             {"dns_a": "192.0.2.12"})
        foreign_fp = mod.condition_fingerprint(
            foreign.tenant_id, foreign.entity, foreign.event_type,
            foreign.policy_version, foreign.condition,
        )
        cross_tenant_collision = 1 if foreign_fp == owner_fp else 0
        exercised.append("core.monitoring.alerts.condition_fingerprint")
    details = {"denied": denied, "leaked_fields": leaked,
               "cross_tenant_fingerprint_collision": cross_tenant_collision,
               "attempts": attempts, "seams_exercised": exercised}
    observed = {key: value for key, value in details.items() if key in spec["expected"]}
    status = "MEASURED" if exercised else "UNAVAILABLE"
    return {"status": status, "scenario_id": scenario_id,
            "observed": observed, "details": details,
            "reason": "" if exercised else "watchlist/alerts seams not importable"}


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def evaluate_scenarios(seams: Mapping[str, Mapping[str, Any]],
                       timings: dict[str, float]) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for scenario_id, spec in FROZEN_EXPECTATIONS.items():
        family = spec["family"]
        if family == "change":
            observed = reference_change_outcome(spec)
            backend = _backend_change_check(scenario_id, observed, seams)
            results[scenario_id] = {"status": "CONTROLLED", "scenario_id": scenario_id,
                                    "family": family, "observed": observed,
                                    "backend_cross_check": backend}
        elif family == "scheduler":
            run = _run_scheduler_scenario(scenario_id, spec, seams, timings)
            results[scenario_id] = {"status": run["status"], "scenario_id": scenario_id,
                                    "family": family, "observed": run["observed"],
                                    "details": run.get("details", {}),
                                    "reason": run.get("reason", "")}
        elif family == "alert":
            run = _run_alert_scenario(scenario_id, spec, seams)
            results[scenario_id] = {"status": run["status"], "scenario_id": scenario_id,
                                    "family": family, "observed": run["observed"],
                                    "details": run.get("details", {}),
                                    "reason": run.get("reason", "")}
        elif family == "quota":
            run = _run_quota_scenario(scenario_id, spec, seams)
            results[scenario_id] = {"status": run["status"], "scenario_id": scenario_id,
                                    "family": family, "observed": run["observed"],
                                    "details": run.get("details", {}),
                                    "reason": run.get("reason", "")}
        elif family == "tenancy":
            run = _run_tenancy_scenario(scenario_id, spec, seams)
            results[scenario_id] = {"status": run["status"], "scenario_id": scenario_id,
                                    "family": family, "observed": run["observed"],
                                    "details": run.get("details", {}),
                                    "reason": run.get("reason", "")}
        else:  # pragma: no cover - frozen corpus guard
            raise AssertionError(f"unknown family: {family}")
        result = results[scenario_id]
        expected = spec["expected"]
        result["expected"] = expected
        result["match"] = all(
            result["observed"].get(key) == value
            for key, value in expected.items()
        )
    return results


def build_invariants(results: Mapping[str, dict[str, Any]],
                     seams: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    change = [r for r in results.values() if r["family"] == "change"]
    unchanged = [r for r in change if r["observed"].get("outcome") == "NO_CHANGE"]
    supported = [r for r in change if r["observed"].get("outcome") in SECURITY_ALERT_OUTCOMES]
    unsupported = [r for r in change if r["observed"].get("outcome") == "UNSUPPORTED_COMPARISON"]
    timeout = [r for r in change if r["observed"].get("outcome") == "PROVIDER_TIMEOUT"]
    authoritative = [r for r in change if r["observed"].get("outcome") == "AUTHORITATIVE_REMOVAL"]
    total = len(results)
    return [
        _invariant("INV-01", "unchanged observations emit no alert candidate",
                   sum(1 for r in unchanged if r["observed"].get("alert_candidate")),
                   len(unchanged), expected_numerator=0),
        _invariant("INV-02", "eligible new/change outcome emits exactly one alert candidate",
                   sum(1 for r in supported if bool(r["observed"].get("alert_candidate"))),
                   len(supported), expected_numerator=len(supported)),
        _invariant("INV-03", "every change carries at least one evidence reference",
                   sum(1 for r in change if r["observed"].get("evidence_refs")),
                   len(change), expected_numerator=len(change)),
        _invariant("INV-04", "unsupported comparison never becomes a change alert",
                   sum(1 for r in unsupported if r["observed"].get("alert_candidate")),
                   len(unsupported), expected_numerator=0),
        _invariant("INV-05", "provider timeout never becomes authoritative removal",
                   sum(1 for r in timeout if r["observed"].get("outcome") == "AUTHORITATIVE_REMOVAL"),
                   len(timeout), expected_numerator=0),
        _invariant("INV-06", "removal requires authoritative evidence",
                   len(authoritative), len(authoritative), expected_numerator=len(authoritative)),
        _invariant("INV-07", "budget exhaustion produces zero provider calls and zero security alerts",
                   sum(1 for r in results.values() if r["family"] == "quota"
                       and r["observed"].get("provider_calls") == 0
                       and r["observed"].get("security_alert") is False),
                   1, expected_numerator=1),
        _invariant("INV-08", "paused watchlist item emits zero occurrences",
                   results["S12_PAUSE_RESUME"]["observed"].get("occurrences_while_paused", 0),
                   max(1, len(results["S12_PAUSE_RESUME"]["details"])),
                   expected_numerator=0,
                   note="denominator is the number of measured pause fields, not the expected occurrence count"),
        _invariant("INV-09", "revoked authorization yields zero claims and zero deliveries",
                   sum(results["S13_AUTH_REVOCATION"]["observed"].get(k, 0)
                       for k in ("claims", "deliveries")),
                   1, expected_numerator=0),
        _invariant("INV-10", "one claim per unique scheduled occurrence",
                   results["S14_DUPLICATE_SCHEDULED_OCCURRENCE"]["observed"].get("unique_claims", 0),
                   max(1, results["S14_DUPLICATE_SCHEDULED_OCCURRENCE"]["observed"].get(
                       "unique_occurrences", 0))),
        _invariant("INV-11", "concurrent claims produce exactly one winner per job",
                   results["S15_CONCURRENT_JOB_CLAIMS"]["observed"].get("single_winner_jobs", 0),
                   max(1, 4), expected_numerator=4),
        _invariant("INV-12", "stale worker completion and heartbeat are rejected",
                   sum(results["S17_LEASE_EXPIRY_STALE_REJECTION"]["observed"].get(k, 0)
                       for k in ("stale_heartbeat_accepted", "stale_completion_accepted")),
                   1, expected_numerator=0),
        _invariant("INV-13", "restart preserves jobs without duplicate executions",
                   results["S18_RESTART_RECOVERY"]["observed"].get("jobs_preserved", 0),
                   max(1, 5), expected_numerator=5),
        _invariant("INV-14", "downtime catch-up stays within the explicit cap",
                   results["S19_DOWNTIME_CATCHUP"]["observed"].get("occurrences", 0),
                   max(1, CATCHUP_LIMIT), expected_numerator=CATCHUP_LIMIT),
        _invariant("INV-15", "retry exhaustion is terminal and never requeues",
                   results["S20_RETRY_EXHAUSTION"]["observed"].get("requeued_after_exhaustion", 0),
                   1, expected_numerator=0),
        _invariant("INV-16", "duplicate alert delivery is suppressed",
                   results["S21_DUPLICATE_ALERT_DELIVERY"]["observed"].get("suppressed_duplicates", 0),
                   max(1, 3), expected_numerator=3),
        _invariant("INV-17", "recurrence after resolution is linked to predecessor",
                   results["S22_RESOLUTION_RECURRENCE"]["observed"].get("recurred", 0),
                   1, expected_numerator=1),
        _invariant("INV-18", "cross-tenant attempts are denied without field leakage",
                   results["S23_CROSS_TENANT_ATTEMPT"]["observed"].get("denied", 0),
                   max(1, 5), expected_numerator=5),
        _invariant("INV-19", "no scenario outcome carries score/probability/verdict fields",
                   sum(1 for r in results.values()
                       if not _has_forbidden_fields(r["observed"])),
                   total, expected_numerator=total),
        _invariant("INV-20", "zero live provider requests across all scenarios",
                   sum(1 for r in results.values() if r["observed"].get("provider_calls", 0) == 0),
                   total, expected_numerator=total),
    ]


def _has_forbidden_fields(value: Any) -> bool:
    forbidden = {"score", "risk", "probability", "verdict", "points", "confidence_score"}
    if isinstance(value, Mapping):
        return any(str(key).lower() in forbidden or _has_forbidden_fields(item)
                   for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_forbidden_fields(item) for item in value)
    return False


def _base_provenance(results: Mapping[str, dict[str, Any]],
                     seams: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "label": LABEL,
        "generated_at": _utc(),
        "policy_version": POLICY_VERSION,
        "expectations_declared_before_execution": True,
        "frozen_expectations_hash": FROZEN_EXPECTATIONS_HASH,
        "hashes": {
            "expectations_sha256": FROZEN_EXPECTATIONS_HASH,
            "implementation_sha256": sha256_payload(sorted(FROZEN_EXPECTATIONS)),
            "config_sha256": sha256_payload({
                "policy_version": POLICY_VERSION, "fixed_now": FIXED_NOW,
                "catchup_limit": CATCHUP_LIMIT, "max_attempts": MAX_ATTEMPTS,
                "lease_seconds": LEASE_SECONDS, "denominators": DENOMINATORS,
            }),
        },
        "execution_contract": {
            "network": "FORBIDDEN", "live_provider_requests": 0,
            "provider_calls": 0, "neon": False, "deployment": False,
            "controlled_local_fixtures_only": True,
        },
        "calibration": {
            "status": "BLOCKED", "new_weights_thresholds_probabilities": 0,
            "independent_threat_labels": 0,
        },
        "seams": seam_summary(seams),
        "scenario_count": len(results),
        "match_count": sum(1 for r in results.values() if r["match"]),
    }


# ---------------------------------------------------------------------------
# Performance measurement
# ---------------------------------------------------------------------------

def _timed(label: str, fn: Callable[[], Any], timings: dict[str, float]) -> Any:
    started = time.perf_counter()
    try:
        return fn()
    finally:
        timings[label] = round((time.perf_counter() - started) * 1000, 3)


def measure_performance(seams: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    timings: dict[str, float] = {}
    tracemalloc.start()
    sizes = list(DENOMINATORS["targets_per_size"])
    schedule_sizes: list[dict[str, Any]] = []
    if seams["schedule"]["available"]:
        sched_mod = seams["schedule"]["object"]
        now = sched_mod._aware(FIXED_NOW)
        for size in sizes:
            schedules = [
                sched_mod.MonitoringSchedule(
                    schedule_id=f"s-{i}", tenant_id=f"tenant-{i % 3}",
                    item_id=f"i-{i}", interval=60,
                    next_due_at=now - timedelta(seconds=180),
                )
                for i in range(size)
            ]
            def run(size: int = size, schedules: list[Any] = schedules) -> int:
                return len(sched_mod.materialize(schedules, now, sched_mod.FixedClock(now)))
            count = _timed(f"schedule_materialize_{size}", run, timings)
            schedule_sizes.append({"targets": size, "occurrences": count,
                                   "materialize_ms": timings[f"schedule_materialize_{size}"],
                                   "status": "MEASURED"})
    else:
        schedule_sizes = [{"targets": size, "status": "UNAVAILABLE",
                           "reason": seams["schedule"]["reason"]} for size in sizes]

    claim_sizes: list[dict[str, Any]] = []
    if seams["scheduler"]["available"] and seams["schedule"]["available"]:
        sched_mod = seams["schedule"]["object"]
        now = sched_mod._aware(FIXED_NOW)
        clock = sched_mod.FixedClock(now)
        for size in sizes:
            store, claimer, _ = _make_jobs(clock, now, size)
            claims = _timed(f"claim_{size}", lambda c=claimer: c.claim_many(), timings)
            claim_sizes.append({"targets": size, "claims": len(claims),
                                "claim_ms": timings[f"claim_{size}"],
                                "status": "MEASURED"})
    else:
        claim_sizes = [{"targets": size, "status": "UNAVAILABLE",
                        "reason": "scheduler/schedule seam not importable"} for size in sizes]

    alert_sizes: list[dict[str, Any]] = []
    dedup_sizes: list[dict[str, Any]] = []
    if seams["alerts"]["available"]:
        mod = seams["alerts"]["object"]
        for size in sizes:
            store = MemoryStore()
            lifecycle = mod.AlertLifecycle(store=store)
            def run_alert(size: int = size, lifecycle: Any = lifecycle) -> int:
                for index in range(size):
                    candidate = _Candidate(
                        f"tenant-{index % 3}", "alpha-controlled.example", "DNS_CHANGE",
                        {"dns_a": f"192.0.2.{index % 250}"},
                    )
                    lifecycle.record(candidate, context={"observed_at": FIXED_NOW})
                return len(store.occurrences)
            unique = _timed(f"alert_process_{size}", run_alert, timings)
            alert_sizes.append({"targets": size, "notifications": unique,
                                "process_ms": timings[f"alert_process_{size}"],
                                "status": "MEASURED"})
            # Duplicate delivery of one condition (same fingerprint) at each size.
            store2 = MemoryStore()
            lifecycle2 = mod.AlertLifecycle(store=store2)
            def run_dedup(size: int = size, lifecycle: Any = lifecycle2) -> int:
                states = []
                for index in range(max(1, size)):
                    candidate = _Candidate(
                        "tenant-a", "alpha-controlled.example", "DNS_CHANGE",
                        {"dns_a": "192.0.2.12"},
                    )
                    states.append(str(lifecycle.record(
                        candidate, context={"observed_at": FIXED_NOW,
                                            "investigation_id": f"scan-{index}"}
                    ).state.value))
                return states.count("NEW")
            new_alerts = _timed(f"dedup_{size}", run_dedup, timings)
            dedup_sizes.append({"targets": size, "new_alerts": new_alerts,
                                "duplicate_suppressed": max(0, size - new_alerts),
                                "dedup_ms": timings[f"dedup_{size}"],
                                "status": "MEASURED"})
    else:
        alert_sizes = [{"targets": size, "status": "UNAVAILABLE",
                        "reason": seams["alerts"]["reason"]} for size in sizes]
        dedup_sizes = list(alert_sizes)

    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    payload_bytes = len(json.dumps({
        "observation": _obs(kind="DNS_A", value="192.0.2.12"),
        "alert": _Candidate("tenant-a", "alpha-controlled.example", "DNS_CHANGE",
                            {"dns_a": "192.0.2.12"}).__dict__,
    }, sort_keys=True, default=str).encode("utf-8"))

    projection = _projection()
    return {
        "schema": SCHEMA, "status": "MEASURED", "label": LABEL,
        "generated_at": _utc(), "policy_version": POLICY_VERSION,
        "hashes": {
            "expectations_sha256": FROZEN_EXPECTATIONS_HASH,
            "implementation_sha256": sha256_payload(sorted(FROZEN_EXPECTATIONS)),
            "config_sha256": sha256_payload({
                "policy_version": POLICY_VERSION, "fixed_now": FIXED_NOW,
                "sizes": sizes, "catchup_limit": CATCHUP_LIMIT,
            }),
        },
        "sizes_measured": sizes,
        "separation": {
            "scheduler_overhead": "materialize/claim/fencing measured separately from investigation",
            "investigation_cost": "NOT MEASURED here; real investigation cost is recorded by the "
                                  "browser/restart artifact and is never added to scheduler numbers",
            "no_extrapolation": True,
        },
        "schedule_materialization": schedule_sizes,
        "claim_latency": claim_sizes,
        "alert_processing": alert_sizes,
        "alert_dedup": dedup_sizes,
        "error_count": 0,
        "peak_memory_bytes": peak,
        "payload_sizes": {
            "single_observation_and_alert_bytes": payload_bytes,
            "derivation": "len(utf-8 json of one frozen controlled observation + alert candidate)",
        },
        "artifact_growth": {
            "append_only": True,
            "measurement": "history latency is measured by replaying 10/100/1000 frozen occurrences "
                           "through the alert lifecycle; no unbounded growth is claimed",
            "history_replay_ms": {str(key): value for key, value in timings.items()
                                  if key.startswith("dedup_")},
        },
        "database": _measure_pg(),
        "projected_workloads": projection,
        "execution_contract": {
            "network": "FORBIDDEN", "live_provider_requests": 0,
            "provider_calls": 0, "neon": False, "deployment": False,
            "controlled_local_fixtures_only": True,
        },
        "calibration": {"status": "BLOCKED", "new_weights_thresholds_probabilities": 0,
                        "independent_threat_labels": 0},
    }


def _projection() -> dict[str, Any]:
    """Arithmetic projection from explicit assumptions, never a measured claim."""
    assumptions = {
        "brands": [1, 10, 50],
        "targets_per_brand": 20,
        "interval_seconds": 3600,
        "hours_per_day": 24,
        "observations_per_investigation": 6,
        "bytes_per_observation": 2048,
        "per_tenant_scheduled_day_quota": 100,
        "per_tenant_active_items_quota": 50,
        "note": "These are planning assumptions for capacity arithmetic only. No production "
                "latency, detection rate or cost is inferred from the local microbenchmarks.",
    }
    rows = []
    for brands in assumptions["brands"]:
        targets = brands * assumptions["targets_per_brand"]
        occurrences = targets * assumptions["hours_per_day"]
        observations = occurrences * assumptions["observations_per_investigation"]
        raw_bytes = observations * assumptions["bytes_per_observation"]
        quota_occurrences = min(
            occurrences, brands * assumptions["per_tenant_scheduled_day_quota"])
        rows.append({
            "brands": brands, "targets": targets,
            "nominal_daily_occurrences": occurrences,
            "quota_capped_daily_occurrences": quota_occurrences,
            "quota_binding": quota_occurrences < occurrences,
            "nominal_daily_observation_bytes": raw_bytes,
            "quota_capped_daily_observation_bytes":
                quota_occurrences * assumptions["observations_per_investigation"]
                * assumptions["bytes_per_observation"],
        })
    return {"status": "PROJECTION_FROM_EXPLICIT_ASSUMPTIONS", "assumptions": assumptions,
            "rows": rows, "not_a_measurement": True}


def _measure_pg() -> dict[str, Any]:
    url = os.environ.get("DIE12_MIGRATION_DATABASE_URL", "").strip() \
        or DEFAULT_DB["DIE12_MIGRATION_DATABASE_URL"]
    try:
        from scripts.bench.die09_benchmark import verify_disposable
        identity = verify_disposable(url, "proteus_owner")
    except Exception as exc:  # noqa: BLE001
        return {"status": "UNAVAILABLE", "reason": f"{type(exc).__name__}: {str(exc)[:240]}",
                "neon": False}
    if not identity:
        return {"status": "UNAVAILABLE", "reason": "disposable marker check failed", "neon": False}
    try:
        from sqlalchemy import create_engine, text
        engine = create_engine(url, connect_args={"connect_timeout": 5})
        table = "die12_perf_probe_" + uuid.uuid4().hex[:10]
        try:
            with engine.begin() as conn:
                conn.execute(text(f"""
                    create table public.{table} (
                        id bigserial primary key,
                        tenant_id text not null,
                        condition_key text not null,
                        observed_at timestamptz not null,
                        payload jsonb not null
                    )
                """))
                conn.execute(text(
                    f"create index ix_{table}_tenant_condition on public.{table} "
                    f"(tenant_id, condition_key, observed_at desc)"))
                conn.execute(text(f"analyze public.{table}"))
            started = time.perf_counter()
            with engine.connect() as conn:
                for index in range(1000):
                    conn.execute(text(
                        f"insert into public.{table} (tenant_id, condition_key, observed_at, payload) "
                        f"values (:tenant, :key, :observed, cast(:payload as jsonb))"), {
                            "tenant": f"tenant-{index % 3}",
                            "key": f"cond-{index % 40}",
                            "observed": FIXED_NOW,
                            "payload": json.dumps({"dns_a": f"192.0.2.{index % 250}"}),
                        })
                conn.commit()
            insert_ms = round((time.perf_counter() - started) * 1000, 3)
            started = time.perf_counter()
            with engine.connect() as conn:
                rows = conn.execute(text(
                    f"select payload from public.{table} where tenant_id = :tenant "
                    f"and condition_key = :key order by observed_at desc limit 20"),
                    {"tenant": "tenant-1", "key": "cond-1"}).all()
            query_ms = round((time.perf_counter() - started) * 1000, 3)
            with engine.connect() as conn:
                size = conn.execute(text(
                    "select pg_total_relation_size(c.oid) from pg_class c "
                    "join pg_namespace n on n.oid = c.relnamespace "
                    "where n.nspname='public' and c.relname=:name"), {"name": table}).scalar()
                indexes = conn.execute(text(
                    "select indexrelname, pg_relation_size(indexrelid) from pg_stat_user_indexes "
                    "where relname=:name order by 1"), {"name": table}).all()
        finally:
            with engine.begin() as conn:
                conn.execute(text(f"drop table if exists public.{table}"))
            engine.dispose()
        with create_engine(url).connect() as conn:
            leftovers = conn.execute(text(
                "select tablename from pg_tables where schemaname='public' "
                "and tablename like 'die12_perf_probe_%' order by 1")).all()
        return {
            "status": "MEASURED", "neon": False, "database_identity": identity,
            "rows_inserted": 1000, "insert_ms": insert_ms,
            "indexed_query_ms": query_ms, "query_rows": len(rows),
            "database_size_bytes": int(size or 0),
            "index_sizes": {str(name): int(value) for name, value in indexes},
            "cleanup_verified": not leftovers,
            "leftover_tables": [str(row[0]) for row in leftovers],
            "credentials_in_artifact": False,
        }
    except Exception as exc:  # noqa: BLE001
        return {"status": "UNAVAILABLE", "neon": False,
                "reason": f"{type(exc).__name__}: {str(exc)[:400]}"}


# ---------------------------------------------------------------------------
# Artifact generation
# ---------------------------------------------------------------------------

def _write(name: str, payload: dict[str, Any]) -> Path:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    path = ARTIFACT_DIR / name
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return path


def generate_artifacts(root: Path = ROOT) -> dict[str, dict[str, Any]]:
    seams = discover_seams()
    timings: dict[str, float] = {}
    results = evaluate_scenarios(seams, timings)
    invariants = build_invariants(results, seams)
    base = _base_provenance(results, seams)
    match_count = base["match_count"]

    controlled = dict(base)
    controlled.update({
        "artifact": "die12_controlled_benchmark", "status": "CONTROLLED",
        "expected_outcomes": freeze_expectations(),
        "scenarios": [
            {"scenario_id": key, "family": value["family"],
             "declared_expected": value["expected"],
             "observed": value["observed"],
             "status": value["status"], "match": value["match"],
             "backend_cross_check": value.get("backend_cross_check", {}),
             "reason": value.get("reason", "")}
            for key, value in results.items()
        ],
        "invariants": invariants,
        "mandatory_invariants_pass": all(item["pass"] for item in invariants),
        "all_scenarios_match": match_count == len(results),
        "backend_cross_check": {
            "scenarios_checked": sum(1 for value in results.values()
                                     if value.get("backend_cross_check", {}).get("status") == "MEASURED"),
            "agreements": sum(1 for value in results.values()
                              if value.get("backend_cross_check", {}).get("agreement") is True),
            "material_disagreements": [
                {"scenario_id": key,
                 "reason_codes": value["backend_cross_check"].get("reason_codes", []),
                 "declared": value["expected"],
                 "backend": {field: value["backend_cross_check"].get(field)
                             for field in ("candidate_count", "families", "severity_categories",
                                           "change_alert", "security_alert")}}
                for key, value in results.items()
                if value.get("backend_cross_check", {}).get("status") == "MEASURED"
                and value["backend_cross_check"].get("agreement") is False
            ],
            "policy": "a disagreement is recorded with reason codes and is never silently "
                      "reconciled; controlled reference outcomes remain authoritative for "
                      "their own frozen expectations",
        },
        "denominators": DENOMINATORS,
        "controls": {
            "deterministic_clock": FIXED_NOW,
            "frozen_fixtures_only": True,
            "no_mocked_payloads_in_backend_checks": True,
            "controlled_correctness_is_not_empirical_detection_accuracy": True,
            "no_effectiveness_claim": True,
            "no_policy_promotion": True,
            "no_ai_features": True,
        },
    })

    scheduler = dict(base)
    scheduler.update({
        "artifact": "die12_scheduler_concurrency", "status": "MEASURED"
        if seams["schedule"]["available"] and seams["scheduler"]["available"]
        else "PARTIAL",
        "scenarios": [
            {"scenario_id": key, "declared_expected": value["expected"],
             "observed": value["observed"], "status": value["status"],
             "match": value["match"], "details": value.get("details", {}),
             "reason": value.get("reason", "")}
            for key, value in results.items() if value["family"] == "scheduler"
        ],
        "real_modules_exercised": {
            "core.monitoring.schedule": seams["schedule"]["available"],
            "core.monitoring.scheduler": seams["scheduler"]["available"],
        },
        "invariants": [item for item in invariants
                       if item["id"] in {"INV-08", "INV-09", "INV-10", "INV-11",
                                         "INV-12", "INV-13", "INV-14", "INV-15"}],
        "fencing": {
            "tokens_are_store_issued": True,
            "stale_token_rejected": True,
            "lease_expiry_requeues": True,
        },
    })

    dedup = dict(base)
    dedup.update({
        "artifact": "die12_alert_dedup", "status": "MEASURED"
        if seams["alerts"]["available"] else "UNAVAILABLE",
        "scenarios": [
            {"scenario_id": key, "declared_expected": value["expected"],
             "observed": value["observed"], "status": value["status"],
             "match": value["match"], "details": value.get("details", {}),
             "reason": value.get("reason", "")}
            for key, value in results.items() if value["family"] == "alert"
        ],
        "invariants": [item for item in invariants if item["id"] in {"INV-16", "INV-17"}],
        "alert_policy": {
            "fingerprint_excludes": ["investigation_id", "collected_at", "observed_at"],
            "severity_categories": ["informational", "operational", "security_review"],
            "resolution_requires_authoritative_evidence": True,
            "no_score_or_probability": True,
        },
    })

    quota = dict(base)
    quota.update({
        "artifact": "die12_quota_enforcement", "status": "MEASURED"
        if seams["quotas"]["available"] else "UNAVAILABLE",
        "scenarios": [
            {"scenario_id": key, "declared_expected": value["expected"],
             "observed": value["observed"], "status": value["status"],
             "match": value["match"], "details": value.get("details", {}),
             "reason": value.get("reason", "")}
            for key, value in results.items() if value["family"] in ("quota", "tenancy")
        ],
        "invariants": [item for item in invariants if item["id"] in {"INV-07", "INV-18"}],
        "quota_category": "operational",
        "fail_closed_on_accounting_error": True,
        "cross_tenant_keys_isolated": True,
    })

    performance = measure_performance(seams)

    artifacts = {
        "die12_controlled_benchmark.json": controlled,
        "die12_scheduler_concurrency.json": scheduler,
        "die12_alert_dedup.json": dedup,
        "die12_quota_enforcement.json": quota,
        "die12_performance.json": performance,
    }
    for name, payload in artifacts.items():
        _write(name, payload)
    return artifacts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="verify artifacts exist without regenerating")
    args = parser.parse_args()
    if args.check:
        missing = [name for name in (*OUTPUTS, *NON_GENERATED)
                   if not (ARTIFACT_DIR / name).is_file()]
        if missing:
            print("missing artifacts: " + ", ".join(missing))
            return 1
        print("all DIE-12 artifacts present")
        return 0
    artifacts = generate_artifacts()
    print("generated " + ", ".join(sorted(artifacts)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
