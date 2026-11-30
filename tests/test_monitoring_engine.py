"""DIE-12 monitoring engine, quotas, scheduler and alert-policy tests.

Everything is offline and deterministic: a fixed clock and an in-memory store
stand in for persistence and collection. No network, provider activation,
scoring promotion or deployment is exercised here.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from core.monitoring import (
    AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT,
    POLICY_VERSION,
    ActivationContext,
    AlertCandidate,
    AlertCondition,
    AlertFamily,
    AlertLifecycle,
    AlertPolicy,
    AlertState,
    AuthorizationState,
    ClaimStrategy,
    Job,
    JobClaim,
    JobClaimer,
    Lifecycle,
    MonitoringEngine,
    MonitoringQuotaLimits,
    MonitoringQuotaManager,
    MonitoringSchedule,
    QuotaKind,
    RetryPolicy,
    SchedulerConfig,
    SeverityCategory,
    WatchlistItem,
    WatchlistService,
    catchup_bound,
    condition_fingerprint,
    materialize,
)
from core.monitoring.schedule import FixedClock

T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
ENTITY = "example-brand.test"


# ---------------------------------------------------------------------------
# In-memory store: the only I/O surface the engine is allowed to touch.
# ---------------------------------------------------------------------------
class FakeStore:
    def __init__(self):
        self.items = {}
        self.schedules = []
        self.jobs = {}
        self.quotas = {}
        self.alert_states = {}
        self.occurrences = []
        self.events = []
        self.observations = []
        self.manual_requests = []
        self.collect_payload = {}
        self.collect_error = None
        self.accounting_available = True
        self.overdue_jobs = []
        self._token = 0

    # watchlist -----------------------------------------------------------
    def get_watchlist_item(self, tenant_id, item_id):
        return self.items.get((tenant_id, item_id))

    def save_watchlist_item(self, item):
        self.items[(item.tenant_id, item.item_id)] = item

    def list_watchlist_items(self, tenant_id):
        return [item for (tenant, _), item in self.items.items() if tenant == tenant_id]

    def record_manual_request(self, decision):
        self.manual_requests.append(decision)

    # schedules -----------------------------------------------------------
    def list_schedules(self, now=None):
        return list(self.schedules)

    def save_schedule(self, schedule):
        self.schedules.append(schedule)

    # jobs ----------------------------------------------------------------
    def create_job(self, job):
        if job.job_id in self.jobs:
            return False
        if job.target in self.active_targets():
            return False
        self.jobs[job.job_id] = {
            "job_id": job.job_id,
            "tenant_id": job.tenant_id,
            "item_id": job.item_id,
            "target": job.target,
            "schedule_id": job.schedule_id,
            "due_at": job.due_at,
            "policy_version": job.policy_version,
            "interval": job.interval,
            "attempt": job.attempt,
            "state": "READY",
            "next_due_at": job.due_at,
            "not_before": job.not_before,
            "cancelled": job.cancelled,
            "fencing_token": "",
            "lease_until": None,
        }
        return True

    def list_ready_jobs(self, now):
        return [
            dict(record) for record in self.jobs.values()
            if record["state"] in {"READY", "FAILED"}
            and record["next_due_at"] <= now
            and (record["not_before"] is None or record["not_before"] <= now)
        ]

    def claim_job(self, job_id, *, worker_id, lease_until, now):
        record = self.jobs.get(job_id)
        if not record or record["state"] not in {"READY", "FAILED"} or record["cancelled"]:
            return None
        self._token += 1
        token = f"ft-{self._token}"
        record["state"] = "CLAIMED"
        record["fencing_token"] = token
        record["lease_until"] = lease_until
        return token

    def heartbeat_job(self, job_id, *, fencing_token, lease_until, now):
        record = self.jobs.get(job_id)
        if not record or record["fencing_token"] != fencing_token or record["state"] != "CLAIMED":
            return False
        record["lease_until"] = lease_until
        return True

    def complete_job(self, job_id, *, fencing_token, now):
        record = self.jobs.get(job_id)
        if not record or record["fencing_token"] != fencing_token or record["state"] != "CLAIMED":
            return False
        record["state"] = "COMPLETED"
        return True

    def fail_job(self, job_id, *, fencing_token, now, attempt, next_due_at, error):
        record = self.jobs.get(job_id)
        if not record or record["fencing_token"] != fencing_token or record["state"] != "CLAIMED":
            return False
        record["attempt"] = attempt
        record["error"] = error
        if next_due_at is None:
            record["state"] = "TERMINAL"
        else:
            record["state"] = "FAILED"
            record["next_due_at"] = next_due_at
            record["fencing_token"] = ""
        return True

    def cancel_job(self, job_id):
        if job_id in self.jobs:
            self.jobs[job_id]["cancelled"] = True

    def is_cancelled(self, job_id):
        return bool(self.jobs.get(job_id, {}).get("cancelled"))

    def active_targets(self):
        return frozenset(
            record["target"] for record in self.jobs.values() if record["state"] == "CLAIMED"
        )

    def list_expired_leases(self, now):
        return [
            dict(record) for record in self.jobs.values()
            if record["state"] == "CLAIMED" and record["lease_until"] is not None
            and record["lease_until"] <= now
        ]

    def requeue_expired_job(self, job_id, *, fencing_token, now, attempt):
        record = self.jobs.get(job_id)
        if not record or record["fencing_token"] != fencing_token:
            return False
        record["state"] = "READY"
        record["attempt"] = attempt
        record["fencing_token"] = ""
        return True

    def list_overdue_jobs(self, now):
        return list(self.overdue_jobs)

    # quotas --------------------------------------------------------------
    def quota_value(self, key):
        if not self.accounting_available:
            raise RuntimeError("accounting unavailable")
        return self.quotas.get(key, 0)

    def quota_increment(self, key, amount, now):
        if not self.accounting_available:
            raise RuntimeError("accounting unavailable")
        self.quotas[key] = self.quotas.get(key, 0) + amount
        return self.quotas[key]

    # alerts --------------------------------------------------------------
    def get_alert_state(self, key):
        return self.alert_states.get(key)

    def save_alert_state(self, key, state):
        self.alert_states[key] = state

    def append_alert_occurrence(self, occurrence):
        self.occurrences.append(occurrence)

    def list_alert_states(self):
        return list(self.alert_states)

    # engine --------------------------------------------------------------
    def collect(self, job):
        if self.collect_error:
            raise RuntimeError(self.collect_error)
        return self.collect_payload

    def save_observations(self, tenant_id, item_id, payload, now):
        self.observations.append((tenant_id, item_id, payload, now))

    def record_operational_event(self, event):
        self.events.append(event)


def make_quotas(store, **limits):
    return MonitoringQuotaManager(
        store, MonitoringQuotaLimits(**limits), clock=FixedClock(T0)
    )


def make_engine(store, **limits):
    return MonitoringEngine(
        store,
        make_quotas(store, **limits),
        AlertPolicy(),
        FixedClock(T0),
    )


def watch_item(**overrides):
    fields = dict(
        tenant_id="tenant-a",
        item_id="item-1",
        entity=ENTITY,
        authorization_state=AuthorizationState.AUTHORIZED,
        lifecycle=Lifecycle.ACTIVE,
        interval=60,
        collection_options={"dns": True, "browser": True},
    )
    fields.update(overrides)
    return WatchlistItem(**fields)


def observation(kind, *, entity=ENTITY, oid="obs-1", values=None, status="OBSERVED", **extra):
    raw = {
        "kind": kind,
        "entity_key": entity,
        "observation_id": oid,
        "status": status,
        "method": "native",
        "version": "v1",
        "sources": ["source-a"],
        "observed_at": "2026-01-01T00:00:00Z",
        "values": values or {},
    }
    raw.update(extra)
    return raw


def visual(values, *, oid="obs-1", entity=ENTITY, **extra):
    return observation(
        "VISUAL", oid=oid, entity=entity, values=values,
        artifact={"sha256": "abc123", "available": True},
        reference={"algorithm": "ahash", "version": "v1"},
        **extra,
    )


def candidate(detail="a", *, event_type="DNS::A::CHANGED", severity=None, family=None):
    return AlertCandidate(
        tenant_id="tenant-a",
        entity=ENTITY,
        event_type=event_type,
        family=family or AlertFamily.INFRASTRUCTURE,
        severity_category=severity or SeverityCategory.INFORMATIONAL,
        condition={"event": "DNS_CHANGE", "detail": detail},
        rule_ids=("R010_DNS_MEANINGFUL_SET_CHANGE",),
        evidence_refs=("obs-1",),
        observed_at="2026-01-01T00:00:00Z",
    )


# ---------------------------------------------------------------------------
# Watchlist
# ---------------------------------------------------------------------------
def test_default_automatic_execution_disabled_even_with_options():
    assert AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT is False
    store = FakeStore()
    service = WatchlistService(store)
    item = service.create(
        tenant_id="tenant-a", item_id="item-1", entity="BRAND.Test",
        authorization_state=AuthorizationState.AUTHORIZED,
        collection_options={"dns": True, "browser": True, "provider": True},
    )
    assert item.entity == "brand.test"
    assert not any(item.collection_options.values())
    assert item.to_dict()["automatic_execution_enabled"] is False
    with pytest.raises(ValueError):
        service.create(tenant_id="tenant-a", item_id="item-1", entity="dup.test")


def test_watchlist_lifecycle_and_manual_requires_explicit_activation():
    store = FakeStore()
    service = WatchlistService(store)
    service.create(
        tenant_id="tenant-a", item_id="item-1", entity=ENTITY,
        authorization_state=AuthorizationState.AUTHORIZED,
    )
    denied = service.manual("tenant-a", "item-1", context={"now": T0})
    assert denied["allowed"] is False
    assert "EXPLICIT_ACTIVATION_REQUIRED" in denied["reasons"]

    allowed = service.manual("tenant-a", "item-1", context={
        "activation_token": "token", "scopes": ["MONITORING:EXECUTE"], "now": T0,
    })
    assert allowed["allowed"] is True
    assert store.manual_requests == [allowed]

    service.pause("tenant-a", "item-1")
    assert service.list("tenant-a")[0].lifecycle is Lifecycle.PAUSED
    assert service.manual("tenant-a", "item-1", context={
        "activation_token": "token", "scopes": ["MONITORING:EXECUTE"],
    })["allowed"] is False
    service.resume("tenant-a", "item-1")
    assert service.list("tenant-a")[0].lifecycle is Lifecycle.ACTIVE
    service.archive("tenant-a", "item-1")
    with pytest.raises(ValueError):
        service.resume("tenant-a", "item-1")
    with pytest.raises(ValueError):
        service.pause("tenant-a", "item-1")


# ---------------------------------------------------------------------------
# Schedule materialization
# ---------------------------------------------------------------------------
def test_materialize_bounded_deterministic_and_disabled():
    clock = FixedClock(T0)
    schedule = MonitoringSchedule("s1", "tenant-a", "item-1", 60, T0)
    soon = T0 + timedelta(seconds=10000)
    occurrences = materialize([schedule], soon, clock, catchup_limit=3)
    assert len(occurrences) == 3
    assert [item.catchup_index for item in occurrences] == [0, 1, 2]
    assert occurrences[0].due_at == T0
    assert occurrences == materialize([schedule], soon, clock, catchup_limit=3)

    disabled = MonitoringSchedule("s2", "tenant-a", "item-2", 60, T0, enabled=False)
    assert materialize([disabled], soon, clock) == []
    invalid = MonitoringSchedule("s3", "tenant-a", "item-3", 0, T0)
    assert materialize([invalid], soon, clock) == []
    assert materialize([schedule], T0 - timedelta(seconds=1), clock) == []
    assert materialize([schedule], None, clock, catchup_limit=1).__len__() == 1
    assert catchup_bound(1000, 60, 3) == 3
    assert catchup_bound(0, 60, 3) == 0


# ---------------------------------------------------------------------------
# Scheduler
# ---------------------------------------------------------------------------
def make_job(job_id, tenant, target, due=T0, attempt=0):
    return Job(job_id, tenant, f"item-{job_id}", target, f"s-{job_id}", due, POLICY_VERSION, 60, attempt)


def test_scheduler_fairness_no_overlap_and_ordering():
    store = FakeStore()
    clock = FixedClock(T0)
    for index, (tenant, target) in enumerate([
        ("tenant-a", "a.example"), ("tenant-b", "b.example"),
        ("tenant-a", "c.example"), ("tenant-b", "d.example"),
    ]):
        store.create_job(make_job(f"j{index}", tenant, target))
    claimer = JobClaimer(store, clock, config=SchedulerConfig(max_claims_per_call=4))

    fair = claimer.claim_many(ClaimStrategy.FAIR)
    assert [claim.tenant_id for claim in fair] == [
        "tenant-a", "tenant-b", "tenant-a", "tenant-b"
    ]

    store2 = FakeStore()
    store2.create_job(make_job("x1", "tenant-a", "shared.example"))
    store2.create_job(make_job("x2", "tenant-b", "shared.example"))
    claims = JobClaimer(store2, clock).claim_many(ClaimStrategy.FAIR, limit=2)
    assert len(claims) == 1
    assert claims[0].job_id == "x1"

    store3 = FakeStore()
    for index, job_id in enumerate(["f1", "f2"]):
        store3.create_job(make_job(job_id, "tenant-a", f"t{index}", due=T0 + timedelta(seconds=index)))
    later_clock = FixedClock(T0 + timedelta(seconds=1))
    fifo = JobClaimer(store3, later_clock).claim_many(ClaimStrategy.FIFO, limit=2)
    assert [claim.job_id for claim in fifo] == ["f1", "f2"]

    store4 = FakeStore()
    store4.create_job(make_job("a1", "tenant-a", "a1.example", due=T0))
    store4.create_job(make_job("a2", "tenant-a", "a2.example", due=T0))
    store4.create_job(make_job("b1", "tenant-b", "b1.example", due=T0))
    assert [c.job_id for c in JobClaimer(store4, clock).claim_many(ClaimStrategy.FIFO, limit=3)] == [
        "a1", "a2", "b1"
    ]
    store5 = FakeStore()
    store5.create_job(make_job("a1", "tenant-a", "a1.example", due=T0))
    store5.create_job(make_job("a2", "tenant-a", "a2.example", due=T0))
    store5.create_job(make_job("b1", "tenant-b", "b1.example", due=T0))
    assert [c.job_id for c in JobClaimer(store5, clock).claim_many(ClaimStrategy.FAIR, limit=3)] == [
        "a1", "b1", "a2"
    ]
    store6 = FakeStore()
    store6.create_job(make_job("stale", "tenant-a", "stale.example", due=T0 - timedelta(seconds=600)))
    store6.create_job(make_job("recent", "tenant-a", "recent.example", due=T0))
    assert [c.job_id for c in JobClaimer(store6, clock).claim_many(ClaimStrategy.CATCHUP, limit=2)] == [
        "stale", "recent"
    ]


def test_scheduler_fencing_heartbeat_complete_and_expiry():
    store = FakeStore()
    clock = FixedClock(T0)
    store.create_job(make_job("j1", "tenant-a", "a.example"))
    claimer = JobClaimer(store, clock)
    claim = claimer.claim()
    assert claim is not None and claim.fencing_token
    assert claimer.heartbeat(claim) is True
    stale = JobClaim(
        claim.job_id, claim.tenant_id, claim.item_id, claim.target, claim.attempt,
        "stale-token", claim.lease_until, claim.policy_version,
    )
    assert claimer.heartbeat(stale) is False
    assert claimer.complete(stale) is False

    clock.advance(61)
    expired = claimer.expire_leases()
    assert expired and expired[0]["reason"] == "LEASE_EXPIRED"
    assert claimer.complete(claim) is False  # old token fenced after expiry
    assert claimer.claim() is not None  # requeued with a new token


def test_scheduler_retry_backoff_max_attempts_cancellation():
    policy = RetryPolicy(base_delay_seconds=2, max_delay_seconds=30, max_attempts=3)
    assert policy.backoff("j1", 1) == policy.backoff("j1", 1)
    assert policy.backoff("j1", 2) > policy.backoff("j1", 1)
    assert policy.backoff("j1", 99) <= 30 * 1.25

    store = FakeStore()
    clock = FixedClock(T0)
    store.create_job(make_job("j1", "tenant-a", "a.example"))
    claimer = JobClaimer(store, clock, config=SchedulerConfig(retry=policy))
    claim = claimer.claim()
    first = claimer.fail(claim, "transient", now=clock.now())
    assert first["requeued"] is True and first["attempt"] == 1
    assert first["delay_seconds"] > 0

    clock.advance(first["delay_seconds"] + 1)
    second_claim = claimer.claim()
    assert second_claim.attempt == 1
    second = claimer.fail(second_claim, "transient", now=clock.now())
    assert second["requeued"] is True and second["attempt"] == 2

    clock.advance(second["delay_seconds"] + 1)
    third_claim = claimer.claim()
    assert third_claim.attempt == 2
    third = claimer.fail(third_claim, "transient", now=clock.now())
    assert third["terminal"] is True and third["reason"] == "MAX_ATTEMPTS_REACHED"
    assert claimer.claim() is None

    store2 = FakeStore()
    store2.create_job(make_job("j2", "tenant-a", "b.example"))
    claimer2 = JobClaimer(store2, clock, config=SchedulerConfig(retry=policy))
    claim2 = claimer2.claim()
    assert claim2 is not None
    claimer2.cancel("j2")
    cancelled = claimer2.fail(claim2, "cancelled", now=clock.now())
    assert cancelled["terminal"] is True and cancelled["reason"] == "CANCELLED"


# ---------------------------------------------------------------------------
# Quotas
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("kind", [kind for kind in QuotaKind])
def test_quotas_enforce_every_limit_as_operational(kind):
    store = FakeStore()
    limits = MonitoringQuotaLimits(
        active_items=1, scheduled_day=1, scheduled_month=1, concurrency=1,
        browser_capacity=1, native_collection=1, provider_requests=1,
        artifact_bytes=1, job_time_seconds=1, retries=1,
    )
    manager = MonitoringQuotaManager(store, limits, clock=FixedClock(T0))
    assert manager.reserve("tenant-a", kind, now=T0).allowed is True
    denied = manager.reserve("tenant-a", kind, now=T0)
    assert denied.allowed is False
    assert denied.reason == "BUDGET_EXHAUSTED"
    assert denied.category == "operational"
    assert denied.remaining == 0


def test_quotas_fail_closed_and_release_gauges():
    store = FakeStore()
    manager = make_quotas(store, concurrency=1, browser_capacity=1)
    store.accounting_available = False
    denied = manager.reserve("tenant-a", QuotaKind.CONCURRENCY, now=T0)
    assert denied.allowed is False and denied.reason == "QUOTA_ACCOUNTING_UNAVAILABLE"
    store.accounting_available = True
    assert manager.reserve("tenant-a", QuotaKind.CONCURRENCY, now=T0).allowed is True
    assert manager.check("tenant-a", QuotaKind.CONCURRENCY, now=T0).allowed is False
    assert manager.release("tenant-a", QuotaKind.CONCURRENCY, now=T0) is True
    assert manager.reserve("tenant-a", QuotaKind.CONCURRENCY, now=T0).allowed is True
    assert manager.release("tenant-a", QuotaKind.SCHEDULED_DAY, now=T0) is False
    with pytest.raises(ValueError):
        manager.reserve("tenant-a", "NOT_A_KIND", now=T0)


# ---------------------------------------------------------------------------
# Alert identity and lifecycle
# ---------------------------------------------------------------------------
def test_fingerprint_excludes_investigation_and_collection_time():
    condition = {"event": "DNS_CHANGE", "field": "A", "scope": "DOMAIN"}
    first = condition_fingerprint("tenant-a", ENTITY, "DNS::A", POLICY_VERSION, condition)
    noisy = dict(condition, investigation_id="inv-1", collected_at="2026-02-02T00:00:00Z")
    assert condition_fingerprint("tenant-a", ENTITY, "DNS::A", POLICY_VERSION, noisy) == first
    assert condition_fingerprint("tenant-a", ENTITY.upper(), "dns::a", POLICY_VERSION, noisy) == first
    assert condition_fingerprint("tenant-b", ENTITY, "DNS::A", POLICY_VERSION, noisy) != first
    assert condition_fingerprint("tenant-a", ENTITY, "DNS::A", POLICY_VERSION,
                                 dict(condition, field="NS")) != first
    assert AlertCondition("tenant-a", ENTITY, "DNS::A", POLICY_VERSION, noisy).fingerprint == first


def test_alert_lifecycle_states_dedupe_recurrence_and_authoritative_resolution():
    store = FakeStore()
    lifecycle = AlertLifecycle(store, FixedClock(T0))
    ctx = {"tenant_id": "tenant-a", "entity": ENTITY, "event_type": "DNS::A::CHANGED"}

    new = lifecycle.record(candidate("a"), context=ctx)
    assert new.state is AlertState.NEW and new.notify is True
    unchanged = lifecycle.record(candidate("a"), context=dict(ctx, investigation_id="inv-2"))
    assert unchanged.state is AlertState.UNCHANGED
    assert unchanged.duplicate is True and unchanged.notify is False
    assert unchanged.fingerprint == new.fingerprint
    assert len(store.occurrences) == 1  # no flood

    updated = lifecycle.record(candidate("b"), context=ctx)
    assert updated.state is AlertState.UPDATED and updated.fingerprint != new.fingerprint
    assert lifecycle.acknowledge(updated.fingerprint, context=ctx).state is AlertState.ACKNOWLEDGED

    assert lifecycle.resolve(
        updated.fingerprint, context=dict(ctx, unavailable_evidence=("obs-x",))
    ) is None
    assert lifecycle.resolve(updated.fingerprint, context=ctx, evidence_refs=("obs-1",)) is None
    resolved = lifecycle.resolve(
        updated.fingerprint, context=dict(ctx, authoritative_resolution=True),
        evidence_refs=("obs-1",),
    )
    assert resolved is not None and resolved.state is AlertState.RESOLVED

    recurred = lifecycle.record(candidate("b"), context=ctx)
    assert recurred.state is AlertState.RECURRED
    assert recurred.recurrence_of == updated.fingerprint
    assert recurred.previous_fingerprint == updated.fingerprint


# ---------------------------------------------------------------------------
# Policy invariants
# ---------------------------------------------------------------------------
def evaluate(previous, current, **context):
    ctx = dict(tenant_id="tenant-a", entity=ENTITY, entity_scope="DOMAIN",
               observed_at=T0.isoformat())
    ctx.update(context)
    return AlertPolicy().evaluate(previous, current, context=ctx)


def assert_no_security(candidates):
    assert all(
        item.severity_category is not SeverityCategory.SECURITY_REVIEW
        for item in candidates
    )


def test_dns_timeout_is_operational_not_removal_and_no_security():
    current = observation("DNS", oid="obs-2", status="TIMEOUT", values={"A": ["1.2.3.4"]},
                          reason="resolver timeout")
    candidates = evaluate([], [current])
    assert len(candidates) == 1
    assert candidates[0].family is AlertFamily.OPERATIONAL
    assert candidates[0].severity_category is SeverityCategory.OPERATIONAL
    assert "R070_OPERATIONAL_TIMEOUT" in candidates[0].rule_ids
    assert_no_security(candidates)


def test_authoritative_dns_removal_is_informational_infrastructure():
    previous = observation("DNS", oid="obs-1", values={"A": ["1.2.3.4"]})
    current = observation("DNS", oid="obs-2", values={"A": ["1.2.3.4"]},
                          status="NXDOMAIN", authoritative=True)
    candidates = evaluate([previous], [current])
    assert candidates
    assert all(item.family is AlertFamily.INFRASTRUCTURE for item in candidates)
    assert_no_security(candidates)


def test_new_certificate_and_meaningful_dns_set_change_are_informational():
    previous_cert = observation("TLS", oid="obs-1", values={"fingerprint": "aaaa"})
    current_cert = observation("TLS", oid="obs-2", values={"fingerprint": "bbbb"})
    certs = evaluate([previous_cert], [current_cert])
    assert certs
    assert all(item.family is AlertFamily.INFRASTRUCTURE for item in certs)
    assert all("R031_NEW_CERT_NOT_SUSPICIOUS" in item.rule_ids for item in certs)
    assert_no_security(certs)

    previous_dns = observation("DNS", oid="obs-3", values={"NS": ["ns1.old.test"]})
    current_dns = observation("DNS", oid="obs-4", values={"NS": ["ns1.old.test", "ns2.new.test"]})
    dns = evaluate([previous_dns], [current_dns])
    assert dns and dns[0].severity_category is SeverityCategory.INFORMATIONAL
    assert_no_security(dns)


def test_new_login_form_and_form_destination_are_not_credential_theft():
    previous = observation("BEHAVIORAL", oid="obs-1", values={"form_categories": ["SEARCH"]})
    current = observation("BEHAVIORAL", oid="obs-2", values={
        "form_categories": ["SEARCH", "LOGIN"],
        "form_destination": ["https://auth.example.test/login"],
    })
    candidates = evaluate([previous], [current])
    assert candidates
    assert all(item.family is AlertFamily.BEHAVIORAL for item in candidates)
    assert_no_security(candidates)
    assert any("R043_NEW_LOGIN_FORM_NOT_CREDENTIAL_THEFT" in item.rule_ids for item in candidates)


def test_shared_cdn_and_cluster_membership_are_not_campaigns_or_verdicts():
    shared = observation("RELATIONSHIP", oid="obs-1", values={},
                         edge_type="RESOLVES_TO_CDN", shared_resource=True)
    candidates = evaluate([], [shared])
    assert candidates and candidates[0].family is AlertFamily.RELATIONSHIP
    assert "R053_SHARED_CDN_NOT_CAMPAIGN" in candidates[0].rule_ids
    assert_no_security(candidates)

    cluster = observation("CLUSTER", oid="obs-2", values={}, cluster_id="cluster-1",
                          cluster_membership=True)
    cluster_candidates = evaluate([], [cluster])
    assert cluster_candidates
    assert "R052_CLUSTER_MEMBERSHIP_INFORMATIONAL" in cluster_candidates[0].rule_ids
    assert "R097_CLUSTER_MEMBERSHIP_NO_THREAT_INHERITANCE" in cluster_candidates[0].rule_ids
    assert_no_security(cluster_candidates)


def test_independent_evidence_survives_ownership_and_generated_candidate_suppressed():
    abuse = observation("INDEPENDENT_ABUSE", oid="obs-1", values={}, signal="INDEPENDENT_ABUSE")
    candidates = evaluate([], [abuse], ownership_state="VERIFIED_OWNED")
    assert len(candidates) == 1
    assert candidates[0].severity_category is SeverityCategory.SECURITY_REVIEW
    assert "R060_INDEPENDENT_SECURITY_EVIDENCE" in candidates[0].rule_ids
    assert "R061_OWNERSHIP_DOES_NOT_SUPPRESS_COMPROMISE" in candidates[0].rule_ids

    generated = evaluate([], [abuse], generated_candidate=True)
    assert generated == []


def test_unsupported_ocr_fabricated_visual_prohibited_and_legacy_scores():
    previous = visual({"favicon": "aaaa"}, oid="obs-1")
    current = visual({"favicon": "bbbb"}, oid="obs-2")

    assert evaluate([previous], [current], ocr_available=False, uses_ocr=True) == []
    fabricated = visual({"favicon": "bbbb"}, oid="obs-3", fabricated=True)
    assert evaluate([previous], [fabricated]) == []
    assert evaluate([previous], [current], prohibited_data=True) == []

    legacy_previous = dict(previous, legacy_score=99)
    legacy_current = dict(current, legacy_score=1)
    candidates = evaluate([legacy_previous], [legacy_current])
    assert candidates and all(item.severity_category is not SeverityCategory.SECURITY_REVIEW
                              for item in candidates)
    assert all("R095_UNCALIBRATED_LEGACY_SCORE_IGNORED" in item.rule_ids for item in candidates)


def test_unsupported_temporal_comparison_and_unchanged_emit_no_alert():
    previous = visual({"screenshot": "aaaa"}, oid="obs-1")
    current = visual({"screenshot": "bbbb"}, oid="obs-2", version="v2")
    assert evaluate([previous], [current]) == []

    unchanged_previous = observation("DNS", oid="obs-1", values={"A": ["1.2.3.4"]})
    unchanged_current = observation("DNS", oid="obs-2", values={"A": ["1.2.3.4"]})
    assert evaluate([unchanged_previous], [unchanged_current]) == []


def test_operational_events_stay_separate_from_security_alerts():
    events = [
        {"event_type": "TIMEOUT"}, {"event_type": "PROVIDER_UNAVAILABLE"},
        {"event_type": "BUDGET_EXHAUSTED"}, {"event_type": "JOB_FAILURE"},
        {"event_type": "OVERDUE"}, {"event_type": "STORAGE_FAILURE"},
    ]
    candidates = evaluate([], [], operational_events=events)
    assert len(candidates) == 6
    assert all(item.family is AlertFamily.OPERATIONAL for item in candidates)
    assert all(item.severity_category is SeverityCategory.OPERATIONAL for item in candidates)
    assert_no_security(candidates)


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
def test_engine_disabled_by_default_performs_no_collection():
    store = FakeStore()
    store.save_schedule(MonitoringSchedule("s1", "tenant-a", "item-1", 120, T0))
    store.save_watchlist_item(watch_item())
    engine = make_engine(store)
    result = engine.run_due(now=T0 + timedelta(seconds=61))
    assert result["enabled"] is False
    assert len(result["occurrences"]) == 1
    assert result["suppressed"] == 1
    assert result["created_jobs"] == [] and result["executions"] == []
    assert store.collect_payload == {}
    assert store.events[-1]["event_type"] == "AUTOMATIC_EXECUTION_DISABLED"
    assert engine.active is False


def test_engine_activated_run_executes_and_persists_alerts():
    store = FakeStore()
    store.save_schedule(MonitoringSchedule("s1", "tenant-a", "item-1", 120, T0))
    store.save_watchlist_item(watch_item())
    store.collect_payload = {
        "previous": [observation("DNS", oid="obs-1", values={"A": ["1.2.3.4"]})],
        "current": [observation("DNS", oid="obs-2", values={"A": ["1.2.3.5"]})],
        "context": {},
    }
    engine = make_engine(store)
    engine.activate(ActivationContext(token="token", scopes=["MONITORING:EXECUTE"]))
    result = engine.run_due(now=T0 + timedelta(seconds=61))
    assert result["enabled"] is True
    assert len(result["created_jobs"]) == 1
    assert len(result["executions"]) == 1
    assert result["executions"][0]["status"] == "COMPLETED"
    assert len(store.observations) == 1
    assert store.occurrences

    store.collect_error = "collector unavailable"
    engine.run_due(now=T0 + timedelta(seconds=121))
    assert any(event["event_type"] == "JOB_FAILURE" for event in store.events)
    assert any(record["state"] == "FAILED" for record in store.jobs.values())


def test_engine_budget_exhaustion_is_operational_not_threat():
    store = FakeStore()
    store.save_schedule(MonitoringSchedule("s1", "tenant-a", "item-1", 120, T0))
    store.save_watchlist_item(watch_item())
    engine = make_engine(store, scheduled_day=0)
    engine.activate(ActivationContext(token="token", tenant_ids=["tenant-a"]))
    result = engine.run_due(now=T0 + timedelta(seconds=61))
    assert result["budget_denied"] == 1
    assert result["created_jobs"] == []
    budget_events = [event for event in store.events if event["event_type"] == "BUDGET_EXHAUSTED"]
    assert budget_events and budget_events[0]["category"] == "operational"
    assert not store.occurrences


def test_engine_recover_expires_leases_and_reports_overdue_operational():
    store = FakeStore()
    clock = FixedClock(T0)
    engine = MonitoringEngine(
        store, make_quotas(store), AlertPolicy(), clock
    )
    engine.activate(ActivationContext(token="token", scopes=["MONITORING:EXECUTE"]))
    store.create_job(make_job("j1", "tenant-a", "a.example"))
    claim = engine.claimer.claim()
    assert claim is not None
    clock.advance(61)
    store.overdue_jobs = [{"job_id": "j1", "tenant_id": "tenant-a"}]
    result = engine.recover()
    assert result["expired_leases"]
    assert sum(event["event_type"] == "OVERDUE" for event in store.events) == 2
    assert all(event["category"] == "operational" for event in store.events)


def test_engine_evaluate_alerts_delegates_lifecycle_without_extra_io():
    store = FakeStore()
    engine = make_engine(store)
    before_calls = len(store.events)
    occurrences = engine.evaluate_alerts(
        [], [observation("INDEPENDENT_ABUSE", oid="obs-1", values={})],
        context={"tenant_id": "tenant-a", "entity": ENTITY, "entity_scope": "DOMAIN"},
    )
    assert len(occurrences) == 1
    assert occurrences[0].state is AlertState.NEW
    assert len(store.occurrences) == 1
    assert len(store.events) == before_calls
