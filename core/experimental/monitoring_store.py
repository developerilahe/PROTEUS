"""SQLite-backed monitoring store bridging the DIE-12 monitoring engine to the
experimental inspection, detection, evidence and notification components.

All persistence is local and disposable. No external provider, hosted database
or shared Neon access is used. The store is the single I/O surface consumed by
``core.monitoring.engine.MonitoringEngine``.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from core.monitoring.alerts import (
    AlertLifecycle, AlertOccurrence, AlertState, condition_fingerprint,
)
from core.monitoring.schedule import _aware
from core.monitoring.watchlist import POLICY_VERSION, WatchlistItem

MONITORING_DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS watchlist_items (
  tenant_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  entity TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'DOMAIN',
  policy_version TEXT NOT NULL,
  authorization_state TEXT NOT NULL DEFAULT 'UNKNOWN',
  lifecycle TEXT NOT NULL DEFAULT 'ACTIVE',
  creator TEXT NOT NULL DEFAULT '',
  interval INTEGER NOT NULL DEFAULT 3600,
  reference_profile_id TEXT NOT NULL DEFAULT '',
  collection_options TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, item_id)
);
CREATE TABLE IF NOT EXISTS schedules (
  schedule_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  interval INTEGER NOT NULL,
  next_due_at REAL NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  policy_version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  job_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  target TEXT NOT NULL,
  schedule_id TEXT NOT NULL,
  due_at REAL NOT NULL,
  policy_version TEXT NOT NULL,
  interval INTEGER NOT NULL,
  created_at REAL NOT NULL,
  worker_id TEXT,
  lease_until REAL,
  fencing_token TEXT,
  state TEXT NOT NULL DEFAULT 'CREATED',
  attempt INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  next_due_at REAL
);
CREATE TABLE IF NOT EXISTS quotas (
  key TEXT PRIMARY KEY,
  value INTEGER NOT NULL DEFAULT 0,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS operational_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  entity TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 1,
  reason TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'operational',
  policy_version TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  payload TEXT NOT NULL,
  stored_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_states (
  key_hash TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  state TEXT NOT NULL,
  last_seen_at REAL,
  resolved_fingerprints TEXT NOT NULL DEFAULT '[]',
  previous_fingerprint TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS alert_occurrences (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  occurrence_id TEXT NOT NULL UNIQUE,
  fingerprint TEXT NOT NULL,
  state TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  entity TEXT NOT NULL,
  event_type TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  evidence_refs TEXT NOT NULL DEFAULT '[]',
  previous_fingerprint TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  notification_id TEXT NOT NULL UNIQUE,
  tenant_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  entity TEXT NOT NULL,
  event_type TEXT NOT NULL,
  state TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS investigations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL UNIQUE,
  tenant_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  entity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN',
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  cycle_count INTEGER NOT NULL DEFAULT 0,
  last_cycle_at REAL,
  payload TEXT NOT NULL DEFAULT '{}'
);
"""


class MonitoringStore:
    def __init__(self, root: Path, on_notification=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "monitoring.sqlite"
        self._lock = threading.Lock()
        self._occurrence_counter = 0
        self.on_notification = on_notification
        self._init_db()

    def _init_db(self):
        with self._connect() as db:
            db.executescript(MONITORING_DB_SCHEMA)

    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    # -- watchlist --------------------------------------------------------
    def get_watchlist_item(self, tenant_id: str, item_id: str):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM watchlist_items WHERE tenant_id=? AND item_id=?",
                (tenant_id, item_id),
            ).fetchone()
        if row is None:
            return None
        return WatchlistItem.from_mapping(dict(row))

    def save_watchlist_item(self, item: WatchlistItem):
        with self._connect() as db:
            db.execute(
                """INSERT INTO watchlist_items
                   (tenant_id, item_id, entity, scope, policy_version,
                    authorization_state, lifecycle, creator, interval,
                    reference_profile_id, collection_options)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(tenant_id, item_id) DO UPDATE SET
                    entity=excluded.entity, scope=excluded.scope,
                    policy_version=excluded.policy_version,
                    authorization_state=excluded.authorization_state,
                    lifecycle=excluded.lifecycle, creator=excluded.creator,
                    interval=excluded.interval,
                    reference_profile_id=excluded.reference_profile_id,
                    collection_options=excluded.collection_options""",
                (
                    item.tenant_id, item.item_id, item.entity, item.scope,
                    item.policy_version, item.authorization_state.value,
                    item.lifecycle.value, item.creator, item.interval,
                    item.reference_profile_id,
                    json.dumps(item.collection_options),
                ),
            )

    def list_watchlist_items(self, tenant_id: str):
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM watchlist_items WHERE tenant_id=? ORDER BY item_id",
                (tenant_id,),
            ).fetchall()
        return [WatchlistItem.from_mapping(dict(r)) for r in rows]

    # -- schedules --------------------------------------------------------
    def list_schedules(self, now=None):
        at = time.time() if now is None else _aware(now).timestamp()
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM schedules WHERE enabled=1 AND next_due_at <= ? ORDER BY next_due_at",
                (at,),
            ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            # Return next_due_at as ISO string for MonitoringSchedule._aware()
            ndue = item["next_due_at"]
            if isinstance(ndue, (int, float)):
                item["next_due_at"] = datetime.fromtimestamp(float(ndue), tz=timezone.utc).isoformat()
            result.append(item)
        return result

    def save_schedule(self, schedule: Mapping[str, Any]):
        # Store next_due_at as a float Unix timestamp for numeric comparison
        ndue = schedule["next_due_at"]
        if isinstance(ndue, str):
            ndue = _aware(ndue).timestamp()
        elif hasattr(ndue, "timestamp"):
            ndue = ndue.timestamp()
        else:
            ndue = float(ndue)
        with self._connect() as db:
            db.execute(
                """INSERT INTO schedules
                   (schedule_id, tenant_id, item_id, interval, next_due_at,
                    enabled, policy_version)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(schedule_id) DO UPDATE SET
                    tenant_id=excluded.tenant_id, item_id=excluded.item_id,
                    interval=excluded.interval, next_due_at=excluded.next_due_at,
                    enabled=excluded.enabled, policy_version=excluded.policy_version""",
                (
                    schedule["schedule_id"], schedule["tenant_id"],
                    schedule["item_id"], schedule["interval"],
                    ndue,
                    1 if schedule.get("enabled", True) else 0,
                    schedule.get("policy_version", POLICY_VERSION),
                ),
            )

    # -- jobs -------------------------------------------------------------
    def create_job(self, job) -> bool:
        with self._connect() as db:
            existing = db.execute(
                "SELECT 1 FROM jobs WHERE job_id=?", (job.job_id,)
            ).fetchone()
            if existing:
                return False
            # No overlapping target for same schedule
            overlapping = db.execute(
                "SELECT 1 FROM jobs WHERE item_id=? AND state IN ('CREATED','CLAIMED') AND job_id<>?",
                (job.item_id, job.job_id),
            ).fetchone()
            if overlapping:
                return False
            now = time.time()
            db.execute(
                """INSERT INTO jobs
                   (job_id, tenant_id, item_id, target, schedule_id, due_at,
                    policy_version, interval, created_at, state)
                   VALUES (?,?,?,?,?,?,?,?,?,'CREATED')""",
                (
                    job.job_id, job.tenant_id, job.item_id, job.target,
                    job.schedule_id, job.due_at.timestamp() if hasattr(job.due_at, "timestamp") else float(job.due_at),
                    job.policy_version, job.interval, now,
                ),
            )
        return True

    def claim_job(self, job_id: str, worker_id: str, lease_until, now=None) -> str | None:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        lease = lease_until.timestamp() if hasattr(lease_until, "timestamp") else float(lease_until)
        token = f"tok-{uuid.uuid4().hex[:16]}"
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE job_id=? AND state='CREATED'", (job_id,)
            ).fetchone()
            if row is None:
                return None
            db.execute(
                """UPDATE jobs SET worker_id=?, lease_until=?, fencing_token=?,
                   state='CLAIMED', attempt=attempt+1 WHERE job_id=?""",
                (worker_id, lease, token, job_id),
            )
        return token

    def heartbeat(self, claim, now=None) -> bool:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE job_id=? AND fencing_token=? AND state='CLAIMED'",
                (claim.job_id, claim.fencing_token),
            ).fetchone()
            if row is None:
                return False
            db.execute("UPDATE jobs SET lease_until=? WHERE job_id=?", (at + 300, claim.job_id))
        return True

    def complete(self, claim, now=None) -> bool:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE job_id=? AND fencing_token=? AND state='CLAIMED'",
                (claim.job_id, claim.fencing_token),
            ).fetchone()
            if row is None:
                return False
            db.execute(
                "UPDATE jobs SET state='COMPLETED', lease_until=NULL, fencing_token=NULL WHERE job_id=?",
                (claim.job_id,),
            )
        return True

    def fail(self, claim, error: str, now=None, attempt: int | None = None,
             next_due_at=None) -> dict[str, Any]:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE job_id=? AND fencing_token=?",
                (claim.job_id, claim.fencing_token),
            ).fetchone()
            if row is None:
                return {"job_id": claim.job_id, "requeued": False, "terminal": True}
            db.execute(
                """UPDATE jobs SET state='FAILED', error=?, attempt=?,
                   next_due_at=?, fencing_token=NULL WHERE job_id=?""",
                (error, attempt if attempt is not None else row["attempt"],
                 next_due_at.timestamp() if hasattr(next_due_at, "timestamp") else float(next_due_at) if next_due_at else None,
                 claim.job_id),
            )
        return {"job_id": claim.job_id, "requeued": False, "terminal": True}

    def list_expired_leases(self, at=None):
        ref = time.time() if at is None else at.timestamp() if hasattr(at, "timestamp") else float(at)
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM jobs WHERE state='CLAIMED' AND lease_until < ?", (ref,)
            ).fetchall()
        return [dict(r) for r in rows]

    def requeue_expired_job(self, job_id: str, fencing_token: str, now=None,
                            attempt: int = 0):
        with self._connect() as db:
            db.execute(
                "UPDATE jobs SET state='CREATED', fencing_token=NULL, lease_until=NULL, attempt=? WHERE job_id=?",
                (attempt, job_id),
            )

    def list_overdue_jobs(self, at=None):
        ref = time.time() if at is None else at.timestamp() if hasattr(at, "timestamp") else float(at)
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM jobs WHERE state='CREATED' AND due_at < ?", (ref,)
            ).fetchall()
        return [dict(r) for r in rows]

    def is_cancelled(self, job_id: str) -> bool:
        return False

    def active_targets(self):
        """Return distinct (tenant_id, target) pairs of jobs that are CLAIMED."""
        with self._connect() as db:
            rows = db.execute(
                "SELECT DISTINCT tenant_id, target FROM jobs WHERE state='CLAIMED'"
            ).fetchall()
        return [(r["tenant_id"], r["target"]) for r in rows]

    def list_ready_jobs(self, now=None):
        """Return jobs in CREATED state with due_at <= now."""
        ref = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM jobs WHERE state='CREATED' AND due_at <= ? ORDER BY due_at",
                (ref,),
            ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            # Return due_at as ISO string for Job._aware()
            ndue = item["due_at"]
            if isinstance(ndue, (int, float)):
                item["due_at"] = datetime.fromtimestamp(float(ndue), tz=timezone.utc).isoformat()
            result.append(item)
        return result

    def heartbeat_job(self, job_id: str, fencing_token: str, lease_until,
                      now=None) -> bool:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        lease = lease_until.timestamp() if hasattr(lease_until, "timestamp") else float(lease_until)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE job_id=? AND fencing_token=? AND state='CLAIMED'",
                (job_id, fencing_token),
            ).fetchone()
            if row is None:
                return False
            db.execute("UPDATE jobs SET lease_until=? WHERE job_id=?", (lease, job_id))
        return True

    def complete_job(self, job_id: str, fencing_token: str, now=None) -> bool:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE job_id=? AND fencing_token=? AND state='CLAIMED'",
                (job_id, fencing_token),
            ).fetchone()
            if row is None:
                return False
            db.execute(
                "UPDATE jobs SET state='COMPLETED', lease_until=NULL, fencing_token=NULL WHERE job_id=?",
                (job_id,),
            )
        return True

    def fail_job(self, job_id: str, fencing_token: str, now=None, attempt: int = 0,
                 next_due_at=None, error: str = "") -> dict[str, Any]:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        ndue = None
        if next_due_at is not None:
            ndue = next_due_at.timestamp() if hasattr(next_due_at, "timestamp") else float(next_due_at)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE job_id=? AND fencing_token=?",
                (job_id, fencing_token),
            ).fetchone()
            if row is None:
                return {"job_id": job_id, "requeued": False, "terminal": True}
            db.execute(
                """UPDATE jobs SET state='FAILED', error=?, attempt=?,
                   next_due_at=?, fencing_token=NULL WHERE job_id=?""",
                (error, attempt, ndue, job_id),
            )
        return {"job_id": job_id, "requeued": False, "terminal": True}

    # -- quotas -----------------------------------------------------------
    def quota_value(self, key: str) -> int:
        with self._connect() as db:
            row = db.execute("SELECT value FROM quotas WHERE key=?", (key,)).fetchone()
        return int(row["value"]) if row else 0

    def quota_increment(self, key: str, size: int, now=None) -> int:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            row = db.execute("SELECT value FROM quotas WHERE key=?", (key,)).fetchone()
            if row is None:
                db.execute("INSERT INTO quotas (key, value, updated_at) VALUES (?,?,?)",
                           (key, max(0, size), at))
                return max(0, size)
            new_value = int(row["value"]) + size
            db.execute("UPDATE quotas SET value=?, updated_at=? WHERE key=?",
                       (new_value, at, key))
            return new_value

    # -- operational events -----------------------------------------------
    def record_operational_event(self, event: Mapping[str, Any]):
        with self._connect() as db:
            db.execute(
                """INSERT INTO operational_events
                   (event_type, tenant_id, entity, count, reason, category,
                    policy_version, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    event.get("event_type", ""), event.get("tenant_id", ""),
                    event.get("entity", ""), int(event.get("count", 1)),
                    event.get("reason", ""), event.get("category", "operational"),
                    event.get("policy_version", POLICY_VERSION), time.time(),
                ),
            )

    # -- observations -----------------------------------------------------
    def save_observations(self, tenant_id: str, item_id: str,
                          payload: Mapping[str, Any], now=None):
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            db.execute(
                "INSERT INTO observations (tenant_id, item_id, payload, stored_at) VALUES (?,?,?,?)",
                (tenant_id, item_id, json.dumps(dict(payload)), at),
            )

    def get_observations(self, tenant_id: str, item_id: str, limit: int = 20):
        with self._connect() as db:
            rows = db.execute(
                """SELECT payload, stored_at FROM observations
                   WHERE tenant_id=? AND item_id=?
                   ORDER BY stored_at DESC LIMIT ?""",
                (tenant_id, item_id, limit),
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    # -- alert lifecycle (AlertLifecycle interface) ----------------------
    def _get_state(self, key_hash: str):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM alert_states WHERE key_hash=?", (key_hash,)
            ).fetchone()
        return dict(row) if row else None

    def _save_state(self, key_hash: str, state: Mapping[str, Any]):
        with self._connect() as db:
            db.execute(
                """INSERT INTO alert_states
                   (key_hash, fingerprint, state, last_seen_at,
                    resolved_fingerprints, previous_fingerprint)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(key_hash) DO UPDATE SET
                    fingerprint=excluded.fingerprint, state=excluded.state,
                    last_seen_at=excluded.last_seen_at,
                    resolved_fingerprints=excluded.resolved_fingerprints,
                    previous_fingerprint=excluded.previous_fingerprint""",
                (
                    key_hash, state.get("fingerprint", ""), state.get("state", ""),
                    state.get("last_seen_at"),
                    json.dumps(state.get("resolved_fingerprints", [])),
                    state.get("previous_fingerprint", ""),
                ),
            )

    def _append(self, occurrence: AlertOccurrence):
        with self._connect() as db:
            db.execute(
                """INSERT INTO alert_occurrences
                   (occurrence_id, fingerprint, state, tenant_id, entity,
                    event_type, policy_version, observed_at, evidence_refs,
                    previous_fingerprint, summary, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    occurrence.occurrence_id, occurrence.fingerprint,
                    occurrence.state.value, occurrence.tenant_id, occurrence.entity,
                    occurrence.event_type, occurrence.policy_version,
                    occurrence.observed_at,
                    json.dumps(list(occurrence.evidence_refs)),
                    occurrence.previous_fingerprint, occurrence.summary,
                    time.time(),
                ),
            )

    def _find_by_fingerprint(self, fingerprint: str) -> str | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT key_hash FROM alert_states WHERE fingerprint=?", (fingerprint,)
            ).fetchone()
        return row["key_hash"] if row else None

    # -- notifications ----------------------------------------------------
    def record_notification(self, tenant_id: str, item_id: str, entity: str,
                            event_type: str, state: str,
                            payload: Mapping[str, Any] | None = None):
        notification_id = f"not-{uuid.uuid4().hex[:16]}"
        with self._connect() as db:
            db.execute(
                """INSERT INTO notifications
                   (notification_id, tenant_id, item_id, entity, event_type,
                    state, payload, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    notification_id, tenant_id, item_id, entity, event_type,
                    state, json.dumps(dict(payload or {})), time.time(),
                ),
            )
        return notification_id

    def list_notifications(self, tenant_id: str | None = None):
        with self._connect() as db:
            if tenant_id:
                rows = db.execute(
                    "SELECT * FROM notifications WHERE tenant_id=? ORDER BY created_at DESC",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM notifications ORDER BY created_at DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    # -- investigations ---------------------------------------------------
    def create_or_update_investigation(self, tenant_id: str, item_id: str,
                                       entity: str, cycle_payload: Mapping[str, Any],
                                       now=None) -> str:
        at = time.time() if now is None else now.timestamp() if hasattr(now, "timestamp") else float(now)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM investigations WHERE tenant_id=? AND item_id=?",
                (tenant_id, item_id),
            ).fetchone()
            if row is None:
                investigation_id = f"inv-{uuid.uuid4().hex[:16]}"
                db.execute(
                    """INSERT INTO investigations
                       (investigation_id, tenant_id, item_id, entity, status,
                        created_at, updated_at, cycle_count, last_cycle_at, payload)
                       VALUES (?,?,?,?,'OPEN',?,?,1,?,?)""",
                    (
                        investigation_id, tenant_id, item_id, entity,
                        at, at, at, json.dumps(dict(cycle_payload)),
                    ),
                )
                return investigation_id
            else:
                db.execute(
                    """UPDATE investigations SET updated_at=?, cycle_count=cycle_count+1,
                       last_cycle_at=?, payload=? WHERE investigation_id=?""",
                    (at, at, json.dumps(dict(cycle_payload)), row["investigation_id"]),
                )
                return row["investigation_id"]

    def get_investigation(self, tenant_id: str, item_id: str):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM investigations WHERE tenant_id=? AND item_id=?",
                (tenant_id, item_id),
            ).fetchone()
        return dict(row) if row else None

    # -- lifecycle wrapper for AlertLifecycle -----------------------------
    def lifecycle_state(self, key_hash: str):
        return self._get_state(key_hash)

    def lifecycle_save(self, key_hash: str, state: Mapping[str, Any]):
        self._save_state(key_hash, state)

    def lifecycle_append(self, occurrence: AlertOccurrence):
        self._append(occurrence)

    def lifecycle_find_by_fingerprint(self, fingerprint: str):
        return self._find_by_fingerprint(fingerprint)

    # -- AlertLifecycle required interface ---------------------------------
    def get_alert_state(self, key_hash: str):
        return self._get_state(key_hash)

    def save_alert_state(self, key_hash: str, state: Mapping[str, Any]):
        self._save_state(key_hash, state)

    def append_alert_occurrence(self, occurrence: AlertOccurrence):
        self._append(occurrence)
        if self.on_notification is not None and getattr(occurrence, "notify", False):
            self.on_notification(
                occurrence.tenant_id, "", occurrence.entity,
                occurrence.event_type, occurrence.state.value,
                {
                    "occurrence_id": occurrence.occurrence_id,
                    "fingerprint": occurrence.fingerprint,
                    "summary": occurrence.summary,
                    "evidence_refs": list(occurrence.evidence_refs),
                    "previous_fingerprint": occurrence.previous_fingerprint,
                },
            )

    def list_alert_states(self):
        with self._connect() as db:
            rows = db.execute("SELECT * FROM alert_states").fetchall()
        return [dict(r) for r in rows]
