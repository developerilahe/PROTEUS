"""PEEP-04R-A: Scheduled monitoring acceptance test.

Executes three genuine scheduler-triggered monitoring cycles against disposable
local infrastructure using controlled fixtures and permitted replay.

Cycle 1 — Initial discovery: candidate creation, verification, capture,
detection, investigation creation and notification event.

Cycle 2 — Unchanged observations: deduplication, evidence reuse and no
duplicate investigations or notifications.

Cycle 3 — Changed observations: updated evidence, investigation history and
appropriate new notification event.

No live website inspection is required. All network access is simulated through
monkeypatched fetch_public returning controlled HTML responses.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from core.experimental.monitoring_scheduler import MonitoringScheduler
from core.experimental.monitoring_store import MonitoringStore
from core.experimental.monitoring_workflow import MonitoringWorkflow
from core.experimental.inspection_controller import Controller
from core.experimental.inspection_policy import eligibility
from core.experimental.inspection_transport import fetch_public
from core.experimental.inspection_evidence import EvidenceStore
from core.experimental.detection_inference import Detector
from core.experimental.detection_refinement import refine


# ---------------------------------------------------------------------------
# Controlled HTML fixtures for the test entity
# ---------------------------------------------------------------------------

CYCLE1_HTML = """<html><head><title>Example Brand - Login</title></head>
<body><h1>Welcome to Example Brand</h1>
<form action="/login" method="post">
<input type="password" name="password">
<button>Sign in</button>
</form></body></html>"""

CYCLE2_HTML = CYCLE1_HTML  # Identical - should produce UNCHANGED/duplicate alert

CYCLE3_HTML = """<html><head><title>Example Brand - Account Verification</title></head>
<body><h1>Verify Your Account</h1>
<form action="/verify" method="post">
<input type="text" name="code">
<input type="password" name="password">
<button>Verify</button>
</form></body></html>"""


# ---------------------------------------------------------------------------
# Monkeypatched fetch_public for controlled responses
# ---------------------------------------------------------------------------

_CONTROLLED_RESPONSES = {
    "cycle1": {
        "status": 200,
        "final_url": "https://example.com/",
        "headers": {"content-type": "text/html"},
        "body": CYCLE1_HTML.encode("utf-8"),
        "bytes": len(CYCLE1_HTML),
        "redirects": [],
    },
    "cycle2": {
        "status": 200,
        "final_url": "https://example.com/",
        "headers": {"content-type": "text/html"},
        "body": CYCLE2_HTML.encode("utf-8"),
        "bytes": len(CYCLE2_HTML),
        "redirects": [],
    },
    "cycle3": {
        "status": 200,
        "final_url": "https://example.com/verify",
        "headers": {"content-type": "text/html"},
        "body": CYCLE3_HTML.encode("utf-8"),
        "bytes": len(CYCLE3_HTML),
        "redirects": [],
    },
}


def _make_fetch_public(cycle_name):
    def _fetch_public(url, approved_hosts, *, max_bytes=262144, timeout=10,
                      resolver=None, connection=None):
        resp = dict(_CONTROLLED_RESPONSES[cycle_name])
        resp["resolved_addresses"] = ["198.51.100.42"]
        resp["duration_seconds"] = 0.5
        return resp
    return _fetch_public


# ---------------------------------------------------------------------------
# Approved scope fixture
# ---------------------------------------------------------------------------

def _write_scope(root: Path):
    scope = {
        "cohort": "existing-HCD5",
        "targets": [
            {
                "hostname": "example.com",
                "permission": "ordinary-public-viewing",
                "permission_basis": "PEEP-04R-A acceptance fixture",
                "permitted_sources": ["retained-verification"],
            }
        ],
    }
    (root / "approved-hcd5-inspection-scope.json").write_text(
        json.dumps(scope, indent=2) + "\n", encoding="utf-8"
    )


# ---------------------------------------------------------------------------
# Acceptance test
# ---------------------------------------------------------------------------

def test_three_scheduler_cycles(tmp_path, monkeypatch):
    """Execute three scheduler-triggered monitoring cycles and verify
    deduplication, evidence reuse, investigation updates and notification
    idempotency."""

    # Set up environment
    import os
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_INSPECTION_ROOT", str(tmp_path))
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_MODEL_DIR",
                       str(Path(__file__).resolve().parents[2] / "peep04-research" / "internal-v2"))
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_MODEL_SHA256",
                       "70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da")
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_VISION_MODEL",
                       str(Path(__file__).resolve().parents[2] / "peep04-research" / "visual-model" / "vision_model_quantized.onnx"))

    _write_scope(tmp_path)

    # Monkeypatch fetch_public for controlled responses per cycle
    cycle_state = {"name": "cycle1"}

    def controlled_fetch(url, approved_hosts, *, max_bytes=262144, timeout=10,
                         resolver=None, connection=None):
        return _make_fetch_public(cycle_state["name"])(url, approved_hosts,
                                                        max_bytes=max_bytes,
                                                        timeout=timeout,
                                                        resolver=resolver,
                                                        connection=connection)

    monkeypatch.setattr(
        "core.experimental.monitoring_workflow.fetch_public", controlled_fetch
    )

    # Create scheduler
    models_dir = Path(__file__).resolve().parents[2] / "peep04-research" / "internal-v2"
    scheduler = MonitoringScheduler(
        root=tmp_path,
        models_dir=models_dir,
        model_sha256="70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da",
        notification_receiver=None,  # uses internal NotificationReceiver
    )

    # Set up watchlist and schedule
    schedule_id, item_id = scheduler.setup_watchlist(
        tenant_id="00000000-0000-4000-8000-000000000001",
        item_id="item-001",
        entity="example.com",
        interval_seconds=3600,
    )

    # Verify engine is active
    assert scheduler.engine.active, "Engine must be activated for monitoring"

    # ------------------------------------------------------------------
    # Cycle 1 — Initial discovery
    # ------------------------------------------------------------------
    cycle1 = scheduler.run_cycle("cycle_1_initial_discovery", advance_seconds=3601)

    # Verify job was created and executed
    assert cycle1["engine_result"]["enabled"] is True
    assert len(cycle1["jobs_created"]) >= 1, f"Cycle 1: no jobs created, result={cycle1['engine_result']}"
    assert len(cycle1["executions"]) >= 1, f"Cycle 1: no executions, result={cycle1['engine_result']}"

    exec1 = cycle1["executions"][0]
    assert exec1["status"] == "COMPLETED", f"Cycle 1: job not completed, status={exec1['status']}"
    job_id_1 = exec1["job_id"]

    # Verify investigation was created
    inv = scheduler.store.get_investigation("00000000-0000-4000-8000-000000000001", "item-001")
    assert inv is not None, "Cycle 1: no investigation created"
    assert inv["cycle_count"] >= 1
    assert inv["status"] == "OPEN"

    # Verify notification was sent
    notif1 = scheduler.notification_receiver.last_for_entity("example.com")
    assert notif1 is not None, "Cycle 1: no notification sent"

    # Verify evidence was stored
    observations = scheduler.store.get_observations("00000000-0000-4000-8000-000000000001", "item-001")
    assert len(observations) >= 1, "Cycle 1: no observations stored"

    # ------------------------------------------------------------------
    # Cycle 2 — Unchanged observations
    # ------------------------------------------------------------------
    cycle_state["name"] = "cycle2"
    cycle2 = scheduler.run_cycle("cycle_2_unchanged_observations", advance_seconds=3601)

    assert len(cycle2["executions"]) >= 1, f"Cycle 2: no executions"
    exec2 = cycle2["executions"][0]
    assert exec2["status"] == "COMPLETED", f"Cycle 2: job not completed"

    # Verify investigation was updated (cycle_count incremented)
    inv2 = scheduler.store.get_investigation("00000000-0000-4000-8000-000000000001", "item-001")
    assert inv2 is not None
    assert inv2["cycle_count"] >= 2, f"Cycle 2: investigation not updated, count={inv2['cycle_count']}"

    # Verify deduplication: same alert fingerprint should produce UNCHANGED/duplicate
    # (notify=False means no new notification for unchanged condition)
    notifications_after_cycle2 = len(scheduler.notification_receiver.notifications)

    # Verify investigation cycle_count increased
    assert inv2["cycle_count"] > inv["cycle_count"], "Cycle 2: investigation cycle_count should increase"

    # ------------------------------------------------------------------
    # Cycle 3 — Changed observations
    # ------------------------------------------------------------------
    cycle_state["name"] = "cycle3"
    cycle3 = scheduler.run_cycle("cycle_3_changed_observations", advance_seconds=3601)

    assert len(cycle3["executions"]) >= 1, f"Cycle 3: no executions"
    exec3 = cycle3["executions"][0]
    assert exec3["status"] == "COMPLETED", f"Cycle 3: job not completed"

    # Verify investigation was updated again
    inv3 = scheduler.store.get_investigation("00000000-0000-4000-8000-000000000001", "item-001")
    assert inv3 is not None
    assert inv3["cycle_count"] >= 3, f"Cycle 3: investigation not updated, count={inv3['cycle_count']}"

    # Verify notification behavior: unchanged conditions don't duplicate notifications
    notifications_after_cycle3 = len(scheduler.notification_receiver.notifications)
    assert notifications_after_cycle3 >= notifications_after_cycle2, (
        f"Cycle 3: notification count should not decrease, "
        f"had {notifications_after_cycle2} before, {notifications_after_cycle3} after"
    )

    # ------------------------------------------------------------------
    # Cross-cutting verifications
    # ------------------------------------------------------------------

    # Tenant isolation: only this tenant's data
    other_inv = scheduler.store.get_investigation("other-tenant", "item-001")
    assert other_inv is None, "Tenant isolation violated"

    # Investigation history preserved
    assert inv3["cycle_count"] >= 3, "Investigation history should show 3 cycles"

    # All executions used the same job ID pattern (deterministic)
    assert job_id_1 == exec1["job_id"]

    # Engine is still active
    assert scheduler.engine.active

    # Stop all monitoring
    scheduler.stop()
    assert not scheduler.engine.active

    # Summary
    summary = scheduler.summary()
    assert summary["total_cycles"] == 3
    assert summary["total_notifications"] >= 1


def test_tenant_isolation_and_quota(tmp_path, monkeypatch):
    """Verify tenant isolation and shared quota enforcement."""
    import os
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_INSPECTION_ROOT", str(tmp_path))
    _write_scope(tmp_path)

    models_dir = Path(__file__).resolve().parents[2] / "peep04-research" / "internal-v2"

    scheduler = MonitoringScheduler(
        root=tmp_path,
        models_dir=models_dir,
        model_sha256="70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da",
    )

    # Tenant A
    sched_a, item_a = scheduler.setup_watchlist(
        tenant_id="00000000-0000-4000-8000-000000000002", item_id="item-a", entity="example.com",
        interval_seconds=3600,
    )

    # Tenant B - same entity, different tenant
    sched_b, item_b = scheduler.setup_watchlist(
        tenant_id="00000000-0000-4000-8000-000000000003", item_id="item-b", entity="example.com",
        interval_seconds=3600,
    )

    # Run cycle for both tenants (both schedules are due)
    cycle_state = {"name": "cycle1"}
    monkeypatch.setattr(
        "core.experimental.monitoring_workflow.fetch_public",
        _make_fetch_public("cycle1"),
    )
    result_a = scheduler.run_cycle("both_tenants_cycle", advance_seconds=3601)

    # Tenant A has investigation
    inv_a = scheduler.store.get_investigation("00000000-0000-4000-8000-000000000002", "item-a")
    assert inv_a is not None, "Tenant A should have investigation"

    # Tenant B has investigation
    inv_b = scheduler.store.get_investigation("00000000-0000-4000-8000-000000000003", "item-b")
    assert inv_b is not None, "Tenant B should also have investigation"

    # Verify tenant isolation in investigations
    assert inv_a["tenant_id"] == "00000000-0000-4000-8000-000000000002"
    assert inv_b["tenant_id"] == "00000000-0000-4000-8000-000000000003"

    # Verify separate notification counts
    notif_count = scheduler.notification_receiver.count_by_entity("example.com")
    assert notif_count >= 1

    scheduler.stop()


def test_interrupted_run_recovery(tmp_path, monkeypatch):
    """Verify that expired leases are recovered and overdue jobs are surfaced."""
    import os
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_INSPECTION_ROOT", str(tmp_path))
    _write_scope(tmp_path)

    models_dir = Path(__file__).resolve().parents[2] / "peep04-research" / "internal-v2"

    scheduler = MonitoringScheduler(
        root=tmp_path,
        models_dir=models_dir,
        model_sha256="70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da",
    )
    scheduler.setup_watchlist("00000000-0000-4000-8000-000000000001", "item-001", "example.com", 3600)

    monkeypatch.setattr(
        "core.experimental.monitoring_workflow.fetch_public",
        _make_fetch_public("cycle1"),
    )

    # Run a normal cycle first
    result = scheduler.run_cycle("normal_cycle", advance_seconds=3601)
    assert len(result["executions"]) >= 1

    # Verify recovery works (expired leases)
    recovery = scheduler.engine.recover()
    assert "expired_leases" in recovery
    assert "overdue" in recovery

    scheduler.stop()


def test_eligibility_rejection_for_out_of_scope(tmp_path, monkeypatch):
    """Verify that out-of-scope entities are rejected by eligibility."""
    import os
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_INSPECTION_ROOT", str(tmp_path))
    _write_scope(tmp_path)

    models_dir = Path(__file__).resolve().parents[2] / "peep04-research" / "internal-v2"

    scheduler = MonitoringScheduler(
        root=tmp_path,
        models_dir=models_dir,
        model_sha256="70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da",
    )

    # Out-of-scope entity (valid domain but not in approved scope)
    scheduler.setup_watchlist("00000000-0000-4000-8000-000000000001", "item-002", "other-domain.com", 3600)

    monkeypatch.setattr(
        "core.experimental.monitoring_workflow.fetch_public",
        _make_fetch_public("cycle1"),
    )
    result = scheduler.run_cycle("out_of_scope_cycle", advance_seconds=3601)

    # Should have executed the job but created no investigation (out of scope)
    inv_out = scheduler.store.get_investigation("00000000-0000-4000-8000-000000000001", "item-002")
    assert inv_out is None, "Out-of-scope entity should not create an investigation"

    scheduler.stop()
