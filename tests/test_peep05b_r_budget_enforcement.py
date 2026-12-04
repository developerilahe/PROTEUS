"""PEEP-05B-R — Hard attempt budget enforcement tests.

Tests the AttemptBudget class in core.ai_investigation which enforces a hard
ceiling on provider transport attempts at the gateway boundary. Every
outbound inference attempt (initial request, retry, structured-output
correction, fallback, failed or timed-out request) consumes budget before
dispatch. When exhausted, no further provider calls are made.

No live AI inference is executed; all tests use controlled provider adapters.
"""

from __future__ import annotations

import asyncio

import pytest

from core.ai_investigation import AttemptBudget


# ---------------------------------------------------------------------------
# AttemptBudget unit tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_budget_consumes_one_unit_per_attempt():
    budget = AttemptBudget(max_attempts=3)
    assert budget.remaining == 3
    assert await budget.consume() is True
    assert budget.remaining == 2
    assert await budget.consume() is True
    assert budget.remaining == 1
    assert await budget.consume() is True
    assert budget.remaining == 0


@pytest.mark.asyncio
async def test_budget_exhaustion_blocks_further_attempts():
    budget = AttemptBudget(max_attempts=1)
    assert await budget.consume() is True
    assert budget.remaining == 0
    assert budget.exhausted is True
    assert await budget.consume() is False
    assert budget.remaining == 0


@pytest.mark.asyncio
async def test_zero_capacity_budget_blocks_all_attempts():
    budget = AttemptBudget(max_attempts=0)
    assert budget.max_attempts == 0
    assert budget.remaining == 0
    assert budget.exhausted is True
    assert await budget.consume() is False


@pytest.mark.asyncio
async def test_concurrent_requests_respect_remaining_budget():
    budget = AttemptBudget(max_attempts=2)

    async def try_consume():
        return await budget.consume()

    results = await asyncio.gather(try_consume(), try_consume(), try_consume())
    assert sorted(results) == [False, True, True]
    assert budget.remaining == 0
    assert budget.exhausted is True


@pytest.mark.asyncio
async def test_record_outcome_does_not_consume_budget():
    budget = AttemptBudget(max_attempts=2)
    await budget.consume()
    remaining_before = budget.remaining
    budget.record_outcome("succeeded")
    assert budget.remaining == remaining_before