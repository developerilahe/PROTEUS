"""Monitoring scheduler driver: executes genuine scheduler-triggered cycles
against disposable local infrastructure.

Wires the DIE-12 monitoring engine (scheduler, engine, quotas, alerts, watchlist)
to the experimental inspection, detection, evidence and investigation components
through the MonitoringStore and MonitoringWorkflow.

No live website inspection is required: controlled fixtures and permitted replay
may be used. All network access passes the same safety policy.
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.monitoring import (
    ActivationContext, AlertCandidate, AlertCondition, AlertPolicy,
    Clock, FixedClock, MonitoringEngine, MonitoringQuotaLimits,
    MonitoringQuotaManager, QuotaKind, WatchlistItem, WatchlistService,
)
from core.monitoring.alerts import AlertState, SeverityCategory
from core.monitoring.schedule import materialize
from core.monitoring.watchlist import POLICY_VERSION, Lifecycle, AuthorizationState
from core.experimental.monitoring_store import MonitoringStore
from core.experimental.monitoring_workflow import MonitoringWorkflow, NotificationReceiver


class MonitoringScheduler:
    """Drives the monitoring engine through genuine scheduler cycles.

    Each cycle:
    1. Advances the clock past the watchlist interval
    2. Calls engine.run_due() to materialize occurrences, create jobs, claim and execute them
    3. Records execution results (job IDs, timestamps, state transitions, database records)
    """

    def __init__(self, root: Path, models_dir: Path, model_sha256: str,
                 vision_model: Path | None = None,
                 notification_receiver: NotificationReceiver | None = None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.notification_receiver = notification_receiver or NotificationReceiver()

        self.store = MonitoringStore(
            self.root,
            on_notification=self._on_notification,
        )
        self.workflow = MonitoringWorkflow(
            self.root, models_dir, model_sha256,
            store=self.store, vision_model=vision_model
        )
        # Wire the workflow as the store's collect callback
        self.store.collect = self.workflow.collect
        self.clock = FixedClock(datetime(2026, 12, 3, 0, 0, 0, tzinfo=timezone.utc))
        self.quotas = MonitoringQuotaManager(self.store)
        self.policy = AlertPolicy()
        self.engine = MonitoringEngine(self.store, self.quotas, self.policy, self.clock)

        self.cycles: list[dict[str, Any]] = []
        self._next_interval_offset = 0

    # -- notification bridge ----------------------------------------------
    def _on_notification(self, tenant_id: str, item_id: str, entity: str,
                         event_type: str, state: str,
                         payload: Mapping[str, Any] | None = None):
        self.notification_receiver.receive(
            tenant_id, item_id, entity, event_type, state, payload
        )

    # -- setup -------------------------------------------------------------
    def setup_watchlist(self, tenant_id: str, item_id: str, entity: str,
                        interval_seconds: int = 3600) -> tuple[str, str]:
        """Create a watchlist item and schedule for monitoring."""
        # Create watchlist item via the store directly
        item = WatchlistItem(
            tenant_id=tenant_id, item_id=item_id, entity=entity.lower(),
            scope="DOMAIN", interval=interval_seconds,
            authorization_state=AuthorizationState.AUTHORIZED,
            lifecycle=Lifecycle.ACTIVE,
            creator="peep04r-acceptance",
            collection_options={},
        )
        self.store.save_watchlist_item(item)

        # Create schedule due immediately
        now = self.clock.now()
        schedule_id = f"sched-{tenant_id[:8]}-{item_id[:8]}"
        self.store.save_schedule({
            "schedule_id": schedule_id,
            "tenant_id": tenant_id,
            "item_id": item_id,
            "interval": interval_seconds,
            "next_due_at": now.timestamp(),
            "enabled": True,
            "policy_version": POLICY_VERSION,
        })

        # Activate the engine
        self.engine.activate(ActivationContext(
            token="peep04r-acceptance-token",
            scopes=("MONITORING:EXECUTE",),
            tenant_ids=(tenant_id,),
        ))

        return schedule_id, item_id

    # -- cycle execution --------------------------------------------------
    def run_cycle(self, cycle_name: str, advance_seconds: int = 3601,
                  changed_evidence: bool = False) -> dict[str, Any]:
        """Execute one scheduler-triggered monitoring cycle.

        Advances the clock, runs engine.run_due(), and records the full
        execution record including job IDs, timestamps, state transitions
        and database records.
        """
        # Advance the clock past the watchlist interval
        self._next_interval_offset += advance_seconds
        at = self.clock.now() + timedelta(seconds=self._next_interval_offset)
        self.clock._at = at

        # Record state before execution
        before_notifications = list(self.notification_receiver.notifications)
        before_investigation = self.store.get_investigation("peep04r-tenant", "item-001")

        # Run the monitoring engine
        result = self.engine.run_due(now=at)

        # Record state after execution
        after_notifications = list(self.notification_receiver.notifications)
        after_investigation = self.store.get_investigation("peep04r-tenant", "item-001")

        new_notifications = after_notifications[len(before_notifications):]

        cycle_record = {
            "cycle": cycle_name,
            "executed_at": at.isoformat(),
            "engine_result": result,
            "jobs_created": result.get("created_jobs", []),
            "executions": result.get("executions", []),
            "suppressed": result.get("suppressed", 0),
            "budget_denied": result.get("budget_denied", 0),
            "notifications_before": len(before_notifications),
            "notifications_after": len(after_notifications),
            "new_notifications": new_notifications,
            "investigation_before": before_investigation,
            "investigation_after": after_investigation,
            "changed_evidence": changed_evidence,
        }
        self.cycles.append(cycle_record)
        return cycle_record

    def stop(self):
        """Deactivate the engine and stop all monitoring jobs."""
        self.engine.deactivate()
        self.cycles = [c for c in self.cycles]

    def summary(self) -> dict[str, Any]:
        total_notifications = len(self.notification_receiver.notifications)
        notifications_by_entity = {}
        for n in self.notification_receiver.notifications:
            entity = n["entity"]
            notifications_by_entity[entity] = notifications_by_entity.get(entity, 0) + 1

        return {
            "total_cycles": len(self.cycles),
            "total_notifications": total_notifications,
            "notifications_by_entity": notifications_by_entity,
            "cycles": self.cycles,
        }


# Alias for backwards compatibility
MonitoringAcceptance = MonitoringScheduler