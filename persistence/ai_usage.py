"""Short, tenant-bound ledger transactions; never performs provider network I/O."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import os
import random
import re
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from typing import AsyncIterator

from sqlalchemy import and_, func, select, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from core.ai_config import demo_quota_settings
from core.ai_provider import ProviderUsage
from core.ai_quota_config import QuotaSettings
from db.engine import DatabaseManager, DatabaseUnavailableError
from db.models import AiModelPrice, AiProviderAttempt, AiUsageEvent, OrganizationAiQuota
from tenancy.db_context import set_organization_context, set_user_context

logger = logging.getLogger(__name__)
DATABASE_ERRORS = (SQLAlchemyError, DatabaseUnavailableError)
IDEMPOTENCY_KEY_RE = re.compile(r"^[\x21-\x7e]{8,128}$")
IDEMPOTENCY_TTL_HOURS_DEFAULT = 24
# Constant transaction-scoped advisory lock serializing the shared demo pool.
DEMO_POOL_LOCK_KEY = 0x5EED0001


class AccountingError(RuntimeError):
    """Fail closed without disclosing database details."""


class QuotaExceeded(RuntimeError):
    def __init__(self, status: str, scope: str, reset_at: datetime, observed_at: datetime):
        super().__init__(status)
        self.headers = {
            "X-Quota-Scope": scope,
            "X-Quota-Remaining": "0",
            "X-Quota-Reset": str(math.ceil(reset_at.timestamp())),
            "Retry-After": str(max(1, math.ceil((reset_at - observed_at).total_seconds()))),
        }


class IdempotencyConflict(RuntimeError):
    def __init__(self, outcome: str):
        super().__init__(outcome)
        self.outcome = outcome
        self.detail = (
            "Idempotency key is already associated with an unresolved request"
            if outcome in {"preserve_unresolved", "preserve_missing_event"}
            else "Idempotency key conflicts with an active request"
        )


def validate_idempotency_key(value: str | None) -> str | None:
    if value is None:
        return None
    if not IDEMPOTENCY_KEY_RE.fullmatch(value):
        raise ValueError("Idempotency-Key must be 8-128 printable ASCII characters")
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _idempotency_ttl() -> timedelta:
    raw = os.environ.get("PROTEUS_AI_IDEMPOTENCY_TTL_HOURS", "24").strip()
    try:
        hours = int(raw)
    except ValueError as exc:
        raise AccountingError("AI idempotency configuration is invalid") from exc
    if hours < 1 or hours > 24 * 30:
        raise AccountingError("AI idempotency configuration is invalid")
    return timedelta(hours=hours)


@dataclass
class Attempt:
    id: uuid.UUID
    number: int
    started_at: datetime
    price: AiModelPrice | None
    status: str = "started"
    failure_category: str | None = None
    usage: ProviderUsage = ProviderUsage()
    completed_at: datetime | None = None


class UsageLedger:
    def __init__(
        self, manager: DatabaseManager, organization_id: uuid.UUID,
        user_id: uuid.UUID, operation: str, *,
        idempotency_key_hash: str | None = None,
        demo_mode: bool = False,
    ) -> None:
        self.manager = manager
        self.organization_id = organization_id
        self.user_id = user_id
        self.operation = operation
        self.idempotency_key_hash = idempotency_key_hash
        self.demo_mode = demo_mode
        self.event_id = uuid.uuid4()
        self.request_id = uuid.uuid4()
        self.attempts: list[Attempt] = []

    @asynccontextmanager
    async def transaction(self, *, admission: bool = False) -> AsyncIterator[AsyncSession]:
        async with self.manager.session() as db:
            if admission:
                # Validate caps and reserve against one configuration snapshot.
                await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
            await set_user_context(db, self.user_id)
            await set_organization_context(db, self.organization_id)
            yield db
            await db.commit()

    async def admit(self) -> None:
        # Demo mode uses the same bounded ledger as every other request. It does
        # NOT bypass quota: demo organizations are capped per organization and
        # per user, and the pooled anonymous provider has a shared daily ceiling.
        if self.demo_mode:
            settings = demo_quota_settings()
            ttl = _idempotency_ttl() if self.idempotency_key_hash else None
            for retry in range(3):
                try:
                    # Demo admission uses READ COMMITTED + the advisory lock so a
                    # waiter observes committed pool usage (REPEATABLE READ would
                    # keep a stale snapshot across the lock wait).
                    async with self.transaction() as db:
                        if self.idempotency_key_hash:
                            reserved = (await db.execute(text("""
                                SELECT reserved, outcome, previous_request_id
                                FROM public.reserve_ai_idempotency_key(:o, :u, :h, :r, CAST(:ttl AS interval))
                            """), {
                                "o": self.organization_id, "u": self.user_id,
                                "h": self.idempotency_key_hash, "r": self.request_id, "ttl": ttl,
                            })).mappings().one()
                            if not reserved["reserved"]:
                                raise IdempotencyConflict(str(reserved["outcome"]))
                        # Serialize the shared demo-provider pool across processes
                        # and count only durable, committed demo events. The lock
                        # is acquired before the counting statement so concurrent
                        # requests observe each other's committed usage.
                        await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {
                            "k": DEMO_POOL_LOCK_KEY,
                        })
                        day = (await db.execute(text("""
                            SELECT date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                        """))).scalar_one()
                        now = (await db.execute(select(func.clock_timestamp()))).scalar_one()
                        # Aggregate-only definer: RLS would otherwise hide other
                        # users' demo events from non-owner members.
                        used = (await db.execute(
                            text("SELECT public.count_demo_provider_usage(:day)"),
                            {"day": day},
                        )).scalar_one()
                        if used >= settings.shared_daily:
                            raise QuotaExceeded(
                                "demo_provider_daily_exhausted", "shared_demo_provider",
                                day + timedelta(days=1), now,
                            )
                        db.add(AiUsageEvent(
                            id=self.event_id, request_id=self.request_id,
                            organization_id=self.organization_id, user_id=self.user_id,
                            operation=self.operation, started_at=func.clock_timestamp(),
                            outcome="pending", provider_outcome="not_called",
                            accounting_state="admitted",
                        ))
                        await db.flush()
                        quota = await db.get(OrganizationAiQuota, self.organization_id)
                        if quota is None or not settings.permits(quota):
                            raise AccountingError("demo_quota_configuration_invalid")
                        result = (await db.execute(text("""
                            SELECT * FROM public.reserve_ai_request_quota(:o,:u,:op,:r)
                        """), {"o": self.organization_id, "u": self.user_id,
                               "op": self.operation, "r": self.request_id})).mappings().one()
                        if result["status"] in (
                            "organization_daily_exhausted", "organization_monthly_exhausted",
                            "user_daily_exhausted",
                        ):
                            raise QuotaExceeded(
                                result["status"], result["scope"], result["reset_at"], now,
                            )
                        if result["status"] != "admitted":
                            raise AccountingError("AI quota admission is unavailable")
                        # Mark durable pool membership after reservation. The
                        # marker is a plain (non quota) column the app role owns.
                        await db.execute(text("""
                            UPDATE public.ai_usage_events SET ai_funding = 'free_tier'
                            WHERE id = :event AND organization_id = :org
                        """), {"event": self.event_id, "org": self.organization_id})
                    return
                except IdempotencyConflict:
                    logger.info("ai_idempotency_conflict operation=%s", self.operation)
                    raise
                except QuotaExceeded:
                    logger.info("ai_demo_quota_denied operation=%s", self.operation)
                    await self._record_quota_denied()
                    raise
                except DATABASE_ERRORS as exc:
                    if getattr(getattr(exc, "orig", None), "sqlstate", None) in ("40001", "40P01") and retry < 2:
                        await asyncio.sleep(random.uniform(0.01, 0.05))
                        continue
                    raise AccountingError("AI accounting is unavailable") from None

        settings = QuotaSettings.from_env()
        ttl = _idempotency_ttl() if self.idempotency_key_hash else None
        for retry in range(3):
            try:
                async with self.transaction(admission=True) as db:
                    if self.idempotency_key_hash:
                        reserved = (await db.execute(text("""
                            SELECT reserved, outcome, previous_request_id
                            FROM public.reserve_ai_idempotency_key(:o, :u, :h, :r, CAST(:ttl AS interval))
                        """), {
                            "o": self.organization_id, "u": self.user_id,
                            "h": self.idempotency_key_hash, "r": self.request_id, "ttl": ttl,
                        })).mappings().one()
                        if not reserved["reserved"]:
                            raise IdempotencyConflict(str(reserved["outcome"]))
                    db.add(AiUsageEvent(
                        id=self.event_id, request_id=self.request_id,
                        organization_id=self.organization_id, user_id=self.user_id,
                        operation=self.operation, started_at=func.clock_timestamp(),
                        outcome="pending", provider_outcome="not_called", accounting_state="admitted",
                    ))
                    await db.flush()
                    quota = await db.get(OrganizationAiQuota, self.organization_id)
                    if quota is None or not settings.permits(quota):
                        raise AccountingError("quota_configuration_missing")
                    result = (await db.execute(text("""
                        SELECT * FROM public.reserve_ai_request_quota(:o,:u,:op,:r)
                    """), {"o": self.organization_id, "u": self.user_id,
                           "op": self.operation, "r": self.request_id})).mappings().one()
                    if result["status"] in (
                        "organization_daily_exhausted", "organization_monthly_exhausted", "user_daily_exhausted",
                    ):
                        now = await db.scalar(select(func.clock_timestamp()))
                        raise QuotaExceeded(result["status"], result["scope"], result["reset_at"], now)
                    if result["status"] != "admitted":
                        raise AccountingError("AI quota admission is unavailable")
                return
            except IdempotencyConflict:
                logger.info("ai_idempotency_conflict operation=%s outcome=%s", self.operation, self.idempotency_key_hash and "conflict")
                raise
            except QuotaExceeded:
                logger.info("ai_quota_denied operation=%s", self.operation)
                await self._record_quota_denied()
                raise
            except DATABASE_ERRORS as exc:
                if getattr(getattr(exc, "orig", None), "sqlstate", None) in ("40001", "40P01") and retry < 2:
                    await asyncio.sleep(random.uniform(0.01, 0.05))
                    continue
                # A disconnect after COMMIT may have charged quota. Never retry it.
                raise AccountingError("AI accounting is unavailable") from None

    async def _record_quota_denied(self) -> None:
        try:
            async with self.transaction() as db:
                now = await db.scalar(select(func.clock_timestamp()))
                db.add(AiUsageEvent(
                    id=uuid.uuid4(), request_id=uuid.uuid4(),
                    organization_id=self.organization_id, user_id=self.user_id,
                    operation=self.operation, started_at=now, completed_at=now, finalized_at=now,
                    outcome="quota_denied", provider_outcome="not_called", accounting_state="finalized",
                    failure_category="quota",
                ))
            logger.info("ai_quota_denial_persisted operation=%s", self.operation)
        except DATABASE_ERRORS:
            logger.error("ai_quota_denial_persistence_failed operation=%s", self.operation)

    def _pending(self):
        return (
            AiUsageEvent.id == self.event_id,
            AiUsageEvent.organization_id == self.organization_id,
            AiUsageEvent.user_id == self.user_id,
            AiUsageEvent.outcome == "pending",
            AiUsageEvent.accounting_state == "admitted",
        )

    async def start_attempt(self, provider: str, model: str) -> Attempt:
        number = len(self.attempts) + 1
        if number > 2 or (self.attempts and (
            self.attempts[-1].status != "unavailable"
            or self.attempts[-1].failure_category != "provider_http"
        )):
            raise AccountingError("Only a confirmed unavailable model permits fallback")
        try:
            async with self.transaction() as db:
                event = (await db.execute(
                    select(AiUsageEvent).where(*self._pending()).with_for_update()
                )).scalar_one_or_none()
                expected = "not_called" if number == 1 else "unknown"
                if event is None or event.provider_outcome != expected or event.quota_reserved_at is None:
                    raise AccountingError("AI request is no longer eligible for provider execution")
                selection = getattr(self, "ai_selection", None)
                if selection is not None:
                    await db.execute(text(
                        "UPDATE public.ai_usage_events "
                        "SET ai_mode = :mode, ai_config_version = :version, "
                        "ai_funding = :funding WHERE id = :event AND organization_id = :org"
                    ), {
                        "mode": selection["mode"], "version": selection["config_version"],
                        "funding": selection["funding"], "event": self.event_id,
                        "org": self.organization_id,
                    })
                now = (await db.execute(select(func.clock_timestamp()))).scalar_one()
                price = (await db.execute(select(AiModelPrice).where(
                    AiModelPrice.provider == provider, AiModelPrice.model == model,
                    AiModelPrice.effective_from <= now,
                ).order_by(AiModelPrice.effective_from.desc()).limit(1))).scalar_one_or_none()
                attempt = Attempt(uuid.uuid4(), number, now, price)
                db.add(AiProviderAttempt(
                    id=attempt.id, organization_id=self.organization_id,
                    usage_event_id=self.event_id, attempt_number=number,
                    provider=provider, model=model, fallback_used=number > 1,
                    status="started", started_at=now,
                ))
                event.provider_outcome = "unknown"
                if event.provider_started_at is None:
                    event.provider_started_at = now
                event.updated_at = now
            self.attempts.append(attempt)
            return attempt
        except DATABASE_ERRORS:
            if number == 1:
                await self._best_effort("failed", "not_called", "persistence_error")
            raise AccountingError("AI provider marker could not be committed") from None

    async def pre_provider(self, outcome: str) -> None:
        categories = {"refused_input": "input_refused", "not_configured": "not_configured"}
        if outcome not in categories:
            raise ValueError("Invalid pre-provider outcome")
        try:
            await self._finalize(outcome, "not_called", categories[outcome])
        except DATABASE_ERRORS:
            raise AccountingError("AI accounting could not be finalized") from None

    async def finalize(self, succeeded: bool, failure_category: str | None = None) -> None:
        if not succeeded and failure_category not in ("provider_http", "malformed_response", "timeout"):
            raise ValueError("Invalid provider failure category")
        if not self.attempts or (
            succeeded and self.attempts[-1].status != "succeeded"
        ) or (
            not succeeded and any(a.status == "succeeded" for a in self.attempts)
        ):
            raise AccountingError("Provider evidence does not match the requested outcome")
        for _ in range(2):
            try:
                await self._finalize(
                    "succeeded" if succeeded else "failed",
                    "succeeded" if succeeded else "failed", failure_category,
                )
                return
            except DATABASE_ERRORS:
                logger.warning("ai_finalization_retry request_id=%s", self.request_id)
        if succeeded:
            await self._best_effort("accounting_incomplete", "succeeded", "persistence_error")
        raise AccountingError("AI accounting could not be finalized")

    async def _best_effort(self, outcome: str, provider_outcome: str, category: str) -> None:
        try:
            await self._finalize(outcome, provider_outcome, category, write_attempts=False)
        except (*DATABASE_ERRORS, AccountingError):
            logger.error("ai_accounting_investigation request_id=%s", self.request_id)

    async def _finalize(
        self, outcome: str, provider_outcome: str, category: str | None,
        *, write_attempts: bool = True,
    ) -> None:
        async with self.transaction() as db:
            event = (await db.execute(
                select(AiUsageEvent).where(*self._pending()).with_for_update()
            )).scalar_one_or_none()
            if event is None:
                # A lost COMMIT acknowledgement may mean the first transaction succeeded.
                existing = (await db.execute(select(AiUsageEvent).where(
                    AiUsageEvent.id == self.event_id,
                    AiUsageEvent.organization_id == self.organization_id,
                    AiUsageEvent.user_id == self.user_id,
                ))).scalar_one_or_none()
                if existing is not None and (
                    existing.outcome, existing.provider_outcome, existing.failure_category
                ) == (outcome, provider_outcome, category):
                    return
                logger.error("ai_late_finalization request_id=%s", self.request_id)
                raise AccountingError("AI request requires operator investigation")
            expected = "not_called" if provider_outcome == "not_called" else "unknown"
            if event.provider_outcome != expected:
                raise AccountingError("Invalid accounting transition")
            now = (await db.execute(select(func.clock_timestamp()))).scalar_one()
            if write_attempts:
                for attempt in self.attempts:
                    if attempt.status not in ("succeeded", "failed", "unavailable"):
                        raise AccountingError("Provider outcome has not been established")
                    if attempt.completed_at is None:
                        raise AccountingError("Provider attempt completion has not been recorded")
                    usage = attempt.usage
                    completed_at = attempt.completed_at
                    values = dict(
                        status=attempt.status, failure_category=attempt.failure_category,
                        completed_at=completed_at,
                        duration_ms=max(
                            0, int((completed_at - attempt.started_at).total_seconds() * 1000)
                        ),
                        provider_request_id=usage.provider_request_id,
                        prompt_tokens=usage.prompt_tokens, candidate_tokens=usage.candidate_tokens,
                        total_tokens=usage.total_tokens, cached_tokens=usage.cached_tokens,
                        token_source=usage.token_source, cost_source="unavailable",
                    )
                    price = attempt.price
                    if price is not None:
                        values.update(
                            pricing_version=price.pricing_version, pricing_provider=price.provider,
                            pricing_model=price.model, pricing_effective_from=price.effective_from,
                        )
                        if usage.prompt_tokens is not None and usage.candidate_tokens is not None:
                            cost = round((
                                Decimal(usage.prompt_tokens) * price.input_micros_per_million
                                + Decimal(usage.candidate_tokens) * price.output_micros_per_million
                            ) / 1000000)
                            if cost <= 9223372036854775807:
                                values.update(estimated_cost_micros=cost, cost_source="computed")
                    result = await db.execute(update(AiProviderAttempt).where(
                        AiProviderAttempt.id == attempt.id,
                        AiProviderAttempt.usage_event_id == self.event_id,
                        AiProviderAttempt.organization_id == self.organization_id,
                        AiProviderAttempt.status == "started",
                    ).values(**values))
                    if result.rowcount != 1:
                        raise AccountingError("Provider attempt is already finalized")
            event.outcome = outcome
            event.provider_outcome = provider_outcome
            event.accounting_state = "finalization_failed" if outcome == "accounting_incomplete" else "finalized"
            event.failure_category = category
            event.completed_at = event.finalized_at = event.updated_at = now
            event.duration_ms = max(0, int((now - event.started_at).total_seconds() * 1000))


async def read_organization_usage(
    manager: DatabaseManager, organization_id: uuid.UUID, user_id: uuid.UUID,
) -> dict[str, Any]:
    """Read tenant-isolated AI usage summary for an organization.

    Returns measured values where the provider reported them and clearly marks
    estimates or unavailable values. Does not expose credential material.
    """
    async with manager.session() as db:
        await set_user_context(db, user_id)
        await set_organization_context(db, organization_id)
        now = (await db.execute(select(func.clock_timestamp()))).scalar_one()
        quota = await db.get(OrganizationAiQuota, organization_id)

        daily_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        monthly_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        daily_reset = daily_start + timedelta(days=1)
        if monthly_start.month == 12:
            monthly_reset = monthly_start.replace(year=monthly_start.year + 1, month=1)
        else:
            monthly_reset = monthly_start.replace(month=monthly_start.month + 1)

        events = (
            await db.execute(
                select(AiUsageEvent).where(
                    AiUsageEvent.organization_id == organization_id,
                )
            )
        ).scalars().all()

        attempts = (
            await db.execute(
                select(AiProviderAttempt).join(
                    AiUsageEvent,
                    and_(
                        AiProviderAttempt.usage_event_id == AiUsageEvent.id,
                        AiUsageEvent.organization_id == organization_id,
                    ),
                )
            )
        ).scalars().all()

        def _in_period(started_at: Any, period_start: Any) -> bool:
            if started_at is None:
                return False
            return started_at >= period_start

        daily_events = [e for e in events if _in_period(e.started_at, daily_start)]
        monthly_events = [e for e in events if _in_period(e.started_at, monthly_start)]

        daily_requests = len(daily_events)
        monthly_requests = len(monthly_events)
        daily_success = sum(1 for e in daily_events if e.outcome == "succeeded")
        daily_failed = sum(1 for e in daily_events if e.outcome in {"failed", "refused_input", "not_configured", "quota_denied"})
        monthly_success = sum(1 for e in monthly_events if e.outcome == "succeeded")
        monthly_failed = sum(1 for e in monthly_events if e.outcome in {"failed", "refused_input", "not_configured", "quota_denied"})

        by_operation: dict[str, int] = {}
        for e in monthly_events:
            by_operation[e.operation] = by_operation.get(e.operation, 0) + 1

        measured_tokens = 0
        estimated_tokens = 0
        measured_cost_micros = 0
        for a in attempts:
            if a.token_source == "provider" and a.total_tokens is not None:
                measured_tokens += a.total_tokens
            else:
                estimated_tokens += a.total_tokens or 0
            if a.estimated_cost_micros is not None:
                measured_cost_micros += a.estimated_cost_micros

        daily_limit = quota.daily_requests if quota is not None else None
        monthly_limit = quota.monthly_requests if quota is not None else None
        daily_remaining = (daily_limit - daily_requests) if daily_limit is not None else None
        monthly_remaining = (monthly_limit - monthly_requests) if monthly_limit is not None else None

        return {
            "organization_id": str(organization_id),
            "observed_at": now.isoformat(),
            "quota": {
                "plan_code": quota.plan_code if quota is not None else None,
                "daily_requests": {"limit": daily_limit, "used": daily_requests, "remaining": daily_remaining},
                "monthly_requests": {"limit": monthly_limit, "used": monthly_requests, "remaining": monthly_remaining},
                "user_daily_requests": {"limit": quota.user_daily_requests if quota is not None else None},
                "monthly_tokens": {"limit": quota.monthly_tokens if quota is not None else None, "used": measured_tokens},
                "monthly_cost_micros": {"limit": quota.monthly_cost_micros if quota is not None else None, "used": measured_cost_micros},
            },
            "usage": {
                "daily": {
                    "requests": daily_requests, "success": daily_success, "failed": daily_failed,
                    "reset_at": daily_reset.isoformat(),
                },
                "monthly": {
                    "requests": monthly_requests, "success": monthly_success, "failed": monthly_failed,
                    "reset_at": monthly_reset.isoformat(),
                },
                "by_operation": by_operation,
            },
            "tokens": {
                "measured": measured_tokens,
                "estimated": estimated_tokens,
                "measured_cost_micros": measured_cost_micros,
            },
            "source": "usage_ledger",
        }
