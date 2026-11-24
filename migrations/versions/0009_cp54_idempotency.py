"""CP5.4 idempotency reservation definer and supporting grants.

Implements Spec 3.9.1 atomic reservation as a SECURITY DEFINER function.
Audits 0006 cleanup against canonical T1-T6 predicate: no semantic drift found,
so cleanup is not replaced. Adds idempotency fn-owner INSERT/UPDATE grants and
INSERT RLS policy required for reservation.
"""
from alembic import op
from sqlalchemy import text

revision = "0009_cp54_idempotency"
down_revision = "0008_cp53_quota_admission"
branch_labels = None
depends_on = None

_FN = "public.reserve_ai_idempotency_key(uuid, uuid, text, uuid, interval)"
_FN_OWNER = "proteus_cp5_idempotency_fn_owner"


def upgrade() -> None:
    connection = op.get_bind()

    # Create the definer directly as the approved NOLOGIN/NOBYPASSRLS owner.
    # Neon-managed PG18 rejects ALTER FUNCTION ... OWNER TO from proteus_owner
    # even with the temporary schema CREATE grant; creating under the owner
    # avoids that ownership transfer entirely. SET LOCAL keeps the role change
    # transaction-scoped, so a failed upgrade cannot leak the owner identity.
    had_create = bool(connection.scalar(text(
        f"SELECT has_schema_privilege('{_FN_OWNER}', 'public', 'CREATE')"
    )))
    if not had_create:
        op.execute(f"GRANT CREATE ON SCHEMA public TO {_FN_OWNER}")
    if not connection.scalar(text(
        f"SELECT has_schema_privilege('{_FN_OWNER}', 'public', 'CREATE')"
    )):
        raise RuntimeError(
            f"{_FN_OWNER} cannot CREATE in public; an authorized admin must "
            "temporarily grant CREATE on schema public before this migration"
        )

    # Reservation definer (Spec 3.9.1). SECURITY DEFINER, pinned search_path,
    # tenant context validated, NOBYPASSRLS owner. Called by proteus_app inside
    # admission transaction before any provider/quota side effect.
    op.execute(f"SET LOCAL ROLE {_FN_OWNER}")
    op.execute(
        """
        CREATE FUNCTION public.reserve_ai_idempotency_key(
            p_org_id uuid, p_user_id uuid, p_key_hash text,
            p_new_request_id uuid, p_ttl interval
        )
        RETURNS TABLE(reserved boolean, outcome text, previous_request_id uuid)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_request_id uuid;
            v_expires_at timestamptz;
            v_inserted_request_id uuid;
            v_updated_request_id uuid;
            v_prev uuid;
            v_outcome text;
            v_provider_outcome text;
            v_accounting_state text;
            v_failure_category text;
            v_provider_started_at timestamptz;
            v_finalized_at timestamptz;
            v_eligible boolean;
        BEGIN
            IF p_org_id IS NULL OR p_user_id IS NULL OR p_key_hash IS NULL OR p_new_request_id IS NULL OR p_ttl IS NULL
               OR p_org_id IS DISTINCT FROM public.current_organization_id()
               OR p_user_id IS DISTINCT FROM public.current_user_id() THEN
                RETURN QUERY SELECT false, 'invalid_context'::text, NULL::uuid;
                RETURN;
            END IF;
            IF p_ttl <= interval '0' OR p_key_hash !~ '^[0-9a-f]{64}$' THEN
                RETURN QUERY SELECT false, 'invalid_input'::text, NULL::uuid;
                RETURN;
            END IF;

            -- Step 1: lock existing idempotency row for exact key.
            SELECT r.request_id, r.expires_at
            INTO v_request_id, v_expires_at
            FROM public.ai_idempotency_records r
            WHERE r.organization_id = p_org_id
              AND r.user_id = p_user_id
              AND r.idempotency_key_hash = p_key_hash
            FOR UPDATE;

            IF NOT FOUND THEN
                -- Step 2A: no existing row, attempt insert.
                INSERT INTO public.ai_idempotency_records (
                    organization_id, user_id, idempotency_key_hash,
                    request_id, previous_request_id, created_at, expires_at
                ) VALUES (
                    p_org_id, p_user_id, p_key_hash,
                    p_new_request_id, NULL, clock_timestamp(), clock_timestamp() + p_ttl
                )
                ON CONFLICT (organization_id, user_id, idempotency_key_hash) DO NOTHING
                RETURNING request_id INTO v_inserted_request_id;

                IF FOUND THEN
                    RETURN QUERY SELECT true, 'reserved'::text, NULL::uuid;
                    RETURN;
                END IF;

                -- Step 2B: concurrent first insert lost race; re-read and classify.
                SELECT r.request_id, r.expires_at
                INTO v_request_id, v_expires_at
                FROM public.ai_idempotency_records r
                WHERE r.organization_id = p_org_id
                  AND r.user_id = p_user_id
                  AND r.idempotency_key_hash = p_key_hash
                FOR UPDATE;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'idempotency reservation conflict lost and row missing'
                        USING ERRCODE = '40001';
                END IF;
                -- Fall through to Step 3.
            END IF;

            -- Step 3: active conflict (equality is active).
            IF v_expires_at >= clock_timestamp() THEN
                RETURN QUERY SELECT false, 'conflict_active'::text, v_request_id;
                RETURN;
            END IF;

            -- Step 4: strict expiry passed; lock linked usage event.
            SELECT e.outcome, e.provider_outcome, e.accounting_state, e.failure_category,
                   e.provider_started_at, e.finalized_at
            INTO v_outcome, v_provider_outcome, v_accounting_state, v_failure_category,
                 v_provider_started_at, v_finalized_at
            FROM public.ai_usage_events e
            WHERE e.request_id = v_request_id
              AND e.organization_id = p_org_id
            FOR UPDATE;

            IF NOT FOUND THEN
                RETURN QUERY SELECT false, 'preserve_missing_event'::text, v_request_id;
                RETURN;
            END IF;

            -- Step 5: independent T1-T6 eligibility check.
            v_eligible := (
                v_accounting_state = 'finalized'
                AND v_finalized_at IS NOT NULL
                AND (
                    (v_outcome = 'succeeded' AND v_provider_outcome = 'succeeded'
                     AND v_failure_category IS NULL AND v_provider_started_at IS NOT NULL)
                 OR (v_outcome = 'failed' AND v_provider_outcome = 'failed'
                     AND v_failure_category IN ('timeout','provider_http','malformed_response')
                     AND v_provider_started_at IS NOT NULL)
                 OR (v_outcome = 'failed' AND v_provider_outcome = 'not_called'
                     AND v_failure_category = 'persistence_error' AND v_provider_started_at IS NULL)
                 OR (v_outcome = 'refused_input' AND v_provider_outcome = 'not_called'
                     AND v_failure_category = 'input_refused' AND v_provider_started_at IS NULL)
                 OR (v_outcome = 'not_configured' AND v_provider_outcome = 'not_called'
                     AND v_failure_category = 'not_configured' AND v_provider_started_at IS NULL)
                 OR (v_outcome = 'abandoned_pre_provider' AND v_provider_outcome = 'not_called'
                     AND v_failure_category = 'abandoned' AND v_provider_started_at IS NULL)
                )
            );

            IF NOT v_eligible THEN
                RETURN QUERY SELECT false, 'preserve_unresolved'::text, v_request_id;
                RETURN;
            END IF;

            -- Step 6: expired eligible reuse; replace atomically.
            v_prev := v_request_id;
            UPDATE public.ai_idempotency_records r
            SET previous_request_id = r.request_id,
                request_id = p_new_request_id,
                created_at = clock_timestamp(),
                expires_at = clock_timestamp() + p_ttl
            WHERE r.organization_id = p_org_id
              AND r.user_id = p_user_id
              AND r.idempotency_key_hash = p_key_hash
              AND r.request_id = v_prev
              AND r.expires_at < clock_timestamp()
            RETURNING r.request_id INTO v_updated_request_id;

            IF FOUND THEN
                RETURN QUERY SELECT true, 'reserved'::text, v_prev;
                RETURN;
            END IF;

            -- Step 7: replacement lost race.
            RAISE EXCEPTION 'idempotency reservation reuse lost after eligibility check'
                USING ERRCODE = '40001';
        END
        $$;
        """
    )

    op.execute("RESET ROLE")
    effective_owner = connection.scalar(text(
        f"SELECT pg_get_userbyid(p.proowner) FROM pg_proc p "
        f"JOIN pg_namespace n ON n.oid = p.pronamespace "
        f"WHERE n.nspname = 'public' AND p.oid = to_regprocedure('{_FN}')::oid"
    ))
    if effective_owner != _FN_OWNER:
        raise RuntimeError(
            f"reservation function owner is {effective_owner!r}, expected {_FN_OWNER!r}"
        )
    if connection.scalar(text("SELECT session_user")) != connection.scalar(text("SELECT current_user")):
        raise RuntimeError("migration role context was not restored after function creation")

    if not had_create:
        op.execute(f"REVOKE CREATE ON SCHEMA public FROM {_FN_OWNER}")
    op.execute(f"REVOKE ALL ON FUNCTION {_FN} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {_FN} TO proteus_app")

    # Fn owner needs INSERT and broader UPDATE for reservation lifecycle.
    op.execute(
        f"""
        GRANT INSERT (id, organization_id, user_id, idempotency_key_hash, request_id,
                      previous_request_id, created_at, expires_at)
            ON public.ai_idempotency_records TO {_FN_OWNER};
        """
    )
    op.execute(
        f"""
        GRANT UPDATE (request_id, previous_request_id, created_at, expires_at)
            ON public.ai_idempotency_records TO {_FN_OWNER};
        """
    )

    # RLS: fn owner must be allowed to INSERT for reservation (cleanup had
    # select/update/delete policies; INSERT was missing).
    op.execute(
        f"""
        CREATE POLICY cp5_idemp_reserve_insert ON public.ai_idempotency_records
        FOR INSERT TO {_FN_OWNER}
        WITH CHECK (organization_id = public.current_organization_id());
        """
    )

    # Reservation locks ai_usage_events row (FOR UPDATE) per Spec 3.9.1 Step 4.
    op.execute(
        f"""
        GRANT UPDATE (outcome, provider_outcome, accounting_state, failure_category,
                      provider_started_at, finalized_at)
            ON public.ai_usage_events TO {_FN_OWNER};
        """
    )
    op.execute(
        f"""
        CREATE POLICY cp5_idemp_reserve_event_update ON public.ai_usage_events
        FOR UPDATE TO {_FN_OWNER}
        USING (organization_id = public.current_organization_id())
        WITH CHECK (organization_id = public.current_organization_id());
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS cp5_idemp_reserve_event_update ON public.ai_usage_events")
    op.execute(
        f"""
        REVOKE UPDATE (outcome, provider_outcome, accounting_state, failure_category,
                       provider_started_at, finalized_at)
            ON public.ai_usage_events FROM {_FN_OWNER};
        """
    )
    op.execute("DROP POLICY IF EXISTS cp5_idemp_reserve_insert ON public.ai_idempotency_records")
    op.execute(
        f"""
        REVOKE INSERT (id, organization_id, user_id, idempotency_key_hash, request_id,
                       previous_request_id, created_at, expires_at)
            ON public.ai_idempotency_records FROM {_FN_OWNER};
        """
    )
    op.execute(
        f"""
        REVOKE UPDATE (request_id, previous_request_id, created_at)
            ON public.ai_idempotency_records FROM {_FN_OWNER};
        """
    )
    # expires_at UPDATE and prior grants remain (0006 baseline).
    op.execute(f"DROP FUNCTION IF EXISTS {_FN}")
