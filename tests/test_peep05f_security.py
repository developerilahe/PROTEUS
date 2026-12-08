"""PEEP-05F validation: trusted demo-pool accounting boundary.

No provider or network call is made here.
"""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text

import app as app_module
from core.ai_investigation import build_package
from core.ai_privacy import (
    DemoInteractionRefused,
    enforce_demo_interaction_policy,
)
from tenancy.db_context import set_organization_context, set_user_context
import test_cp51_database_foundation as foundation
from test_cp51_database_foundation import migrated, client, clean_db  # noqa: F401

pytestmark = foundation.pytestmark


def _evidence(**overrides):
    item = {
        "evidence_id": "ev-1", "tenant_id": "t", "investigation_id": "i",
        "section": "network", "state": "AVAILABLE", "facts": {"a": "192.0.2.10"},
    }
    item.update(overrides)
    return item


def test_client_side_source_cannot_authorize_anonymous_inference():
    package = build_package(
        tenant_id="t", investigation_id="i", domain="acme.example",
        monitored_brand=None,
        evidence=[_evidence(source="synthetic", provenance={"source": "synthetic"})],
    )
    assert package.synthetic_only is False

    trusted = build_package(
        tenant_id="t", investigation_id="i", domain="acme.example",
        monitored_brand=None,
        evidence=[_evidence(data_provenance="synthetic_fixture")],
    )
    assert trusted.synthetic_only is True


def test_mixed_and_unknown_provenance_fail_closed():
    mixed = build_package(
        tenant_id="t", investigation_id="i", domain="acme.example",
        monitored_brand=None,
        evidence=[
            _evidence(evidence_id="ev-1", data_provenance="synthetic_fixture"),
            _evidence(evidence_id="ev-2"),
        ],
    )
    assert mixed.synthetic_only is False
    assert build_package(
        tenant_id="t", investigation_id="i", domain="acme.example",
        monitored_brand=None, evidence=[],
    ).synthetic_only is False


def test_demo_interaction_policy_bounds_free_text():
    enforce_demo_interaction_policy(
        "Does acmecorp.example share infrastructure with 192.0.2.10?",
    )
    for text in (
        "check https://real-customer.example/login",
        "contact analyst@real-company.com",
        "host 8.8.8.8 is suspicious",
        "look at real-bank.com",
        "api_key=sk-live-abcdefghijklmnopqrstuvwx",
        "x" * 601,
    ):
        with pytest.raises(DemoInteractionRefused):
            enforce_demo_interaction_policy(text)


def test_cross_tenant_demo_pool_count_is_aggregate_only(client):
    async def body():
        first_user = await foundation._create_user(f"{uuid.uuid4()}@example.com")
        second_user = await foundation._create_user(f"{uuid.uuid4()}@example.com")
        first_org = await foundation._personal_org(first_user)
        second_org = await foundation._personal_org(second_user)

        for org, user, funding in (
            (first_org, first_user, "free_tier"),
            (second_org, second_user, "free_tier"),
            (second_org, second_user, "managed"),
        ):
            await foundation._su_execute(
                "INSERT INTO public.ai_usage_events "
                "(id, request_id, organization_id, user_id, operation, started_at, "
                "outcome, provider_outcome, accounting_state, ai_funding) "
                "VALUES (:id, :request, :org, :user, 'assistant', now(), "
                "'pending', 'not_called', 'admitted', :funding)",
                {
                    "id": uuid.uuid4(), "request": uuid.uuid4(),
                    "org": org, "user": user, "funding": funding,
                },
            )

        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_user_context(db, first_user)
            await set_organization_context(db, first_org)
            count = await db.scalar(
                text("SELECT public.count_demo_provider_usage("
                     "date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') "
                     "AT TIME ZONE 'UTC')")
            )
            assert count == 2
            # The caller remains unable to enumerate the other tenant's rows.
            visible = await db.scalar(
                text("SELECT count(*) FROM public.ai_usage_events "
                     "WHERE organization_id = :org"), {"org": second_org},
            )
            assert visible == 0

    client.portal.call(body)
