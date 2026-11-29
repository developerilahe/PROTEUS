"""DIE-07B: durable, account-wide provider quota accounting.

All provider charges are counted against a single provider-account allowance
(global across organizations for one credential).  Organization fairness caps
are additional and never replace the global allowance.  Admission and the
reservation insert happen in one transaction inside a narrowly scoped
SECURITY DEFINER function owned by a NOLOGIN/NOBYPASSRLS role; the application
role receives EXECUTE only.  No plaintext keys, provider bodies or registrant
data are stored.  Refunds occur only on explicit CONFIRMED_UNCHARGED with a
transport-not-started proof; timeouts, parse failures, cancellation and worker
death remain charged.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0012_provider_accounting"
down_revision = "0011_domain_ownership"
branch_labels = None
depends_on = None

_OWNER = "proteus_die07b_fn_owner"
_RESERVE = "public.reserve_provider_accounting(text, text, uuid, uuid, text, boolean, timestamptz, jsonb)"
_FINALIZE = "public.finalize_provider_accounting(uuid, text, integer, boolean, boolean, text)"
_REPORT = "public.provider_accounting_report(text, uuid)"

_STATUSES = (
    "RESERVED", "TRANSPORT_STARTED", "SUCCESS", "FAILED_UNCHARGED",
    "UNCERTAIN", "CANCELLED", "CONFIRMED_UNCHARGED",
)


def upgrade() -> None:
    connection = op.get_bind()

    # Cluster-wide role creation is idempotent.  The role is deliberately not
    # dropped on downgrade because it may be shared by other databases on the
    # same cluster; no privilege survives the function drops below.
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proteus_die07b_fn_owner') THEN
                CREATE ROLE proteus_die07b_fn_owner NOLOGIN NOSUPERUSER NOCREATEDB
                    NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
        END
        $$;
        """
    )

    op.create_table(
        "provider_account_config",
        sa.Column("provider_id", sa.String(64), primary_key=True),
        sa.Column("minute_limit", sa.Integer(), nullable=False),
        sa.Column("daily_limit", sa.Integer(), nullable=False),
        sa.Column("monthly_limit", sa.Integer(), nullable=False),
        sa.Column("per_scan_cap", sa.Integer(), nullable=False),
        sa.Column("per_investigation_cap", sa.Integer(), nullable=False),
        sa.Column("account_daily_ceiling", sa.Integer(), nullable=False),
        sa.Column("reported_remaining", sa.Integer()),
        sa.Column("reported_at", sa.DateTime(timezone=True)),
        sa.Column("tightened", sa.Boolean(), nullable=False,
                  server_default=sa.text("false")),
        sa.CheckConstraint(
            "minute_limit > 0 AND daily_limit > 0 AND monthly_limit > 0 "
            "AND per_scan_cap > 0 AND per_investigation_cap > 0 "
            "AND account_daily_ceiling > 0",
            name="ck_provider_account_config_positive",
        ),
        sa.CheckConstraint(
            "reported_remaining IS NULL OR reported_remaining >= 0",
            name="ck_provider_account_config_remaining_nonnegative",
        ),
    )

    op.create_table(
        "provider_account_counters",
        sa.Column("provider_id", sa.String(64), nullable=False),
        sa.Column("window_kind", sa.String(8), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempted", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("charged", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("succeeded", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("failed", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("uncertain", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("cancelled", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("confirmed_uncharged", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("transport_started", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.PrimaryKeyConstraint("provider_id", "window_kind", "window_start",
                                name="pk_provider_account_counters"),
        sa.CheckConstraint("window_kind IN ('minute','day','month')",
                           name="ck_provider_account_counters_window_kind"),
        sa.CheckConstraint(
            "attempted >= 0 AND charged >= 0 AND succeeded >= 0 AND failed >= 0 "
            "AND uncertain >= 0 AND cancelled >= 0 AND confirmed_uncharged >= 0 "
            "AND transport_started >= 0",
            name="ck_provider_account_counters_nonnegative",
        ),
    )
    op.create_index("ix_provider_account_counters_recent",
                    "provider_account_counters",
                    ["provider_id", "window_kind", "window_start"])

    op.create_table(
        "provider_account_org_counters",
        sa.Column("provider_id", sa.String(64), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("window_kind", sa.String(8), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempted", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("charged", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.PrimaryKeyConstraint("provider_id", "organization_id",
                                "window_kind", "window_start",
                                name="pk_provider_account_org_counters"),
        sa.CheckConstraint("window_kind IN ('minute','day','month')",
                           name="ck_provider_account_org_window_kind"),
        sa.CheckConstraint("attempted >= 0 AND charged >= 0",
                           name="ck_provider_account_org_nonnegative"),
    )
    op.create_index("ix_provider_account_org_recent",
                    "provider_account_org_counters",
                    ["provider_id", "organization_id", "window_kind", "window_start"])

    op.create_table(
        "provider_reservations",
        sa.Column("reservation_id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("provider_id", sa.String(64), nullable=False),
        sa.Column("capability", sa.String(64), nullable=False),
        sa.Column("organization_id", sa.Uuid()),
        sa.Column("investigation_id", sa.Uuid()),
        sa.Column("status", sa.String(24), nullable=False,
                  server_default=sa.text("'RESERVED'")),
        sa.Column("reserved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason_code", sa.String(48), nullable=False),
        sa.Column("allowed", sa.Boolean(), nullable=False,
                  server_default=sa.text("true")),
        sa.Column("debit", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("request_key_hash", sa.String(64)),
        sa.Column("duplicate_of", sa.Uuid(),
                  sa.ForeignKey("provider_reservations.reservation_id",
                                ondelete="RESTRICT")),
        sa.Column("proof_digest", sa.String(64)),
        sa.Column("transport_not_started_proof", sa.Boolean(), nullable=False,
                  server_default=sa.text("false")),
        sa.Column("transport_started_at", sa.DateTime(timezone=True)),
        sa.Column("finalized_at", sa.DateTime(timezone=True)),
        sa.Column("provider_remaining", sa.Integer()),
        sa.Column("reconcile_tightened", sa.Boolean(), nullable=False,
                  server_default=sa.text("false")),
        sa.Column("window_minute", sa.DateTime(timezone=True)),
        sa.Column("window_day", sa.DateTime(timezone=True)),
        sa.Column("window_month", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "status IN (" + ",".join(f"'{s}'" for s in _STATUSES) + ")",
            name="ck_provider_reservations_status",
        ),
        sa.CheckConstraint("debit >= 0 AND debit <= 1",
                           name="ck_provider_reservations_debit"),
        sa.CheckConstraint(
            "request_key_hash IS NULL OR request_key_hash ~ '^[0-9a-f]{64}$'",
            name="ck_provider_reservations_key_hash",
        ),
    )
    op.create_index("uq_provider_reservations_request_key",
                    "provider_reservations", ["provider_id", "request_key_hash"],
                    unique=True)
    op.create_index("ix_provider_reservations_provider_reserved",
                    "provider_reservations", ["provider_id", "reserved_at"])
    op.create_index("ix_provider_reservations_org_reserved",
                    "provider_reservations", ["organization_id", "reserved_at"])
    op.create_index("ix_provider_reservations_investigation",
                    "provider_reservations",
                    ["provider_id", "investigation_id", "reserved_at"])

    # Conservative account-wide defaults.  No provider key or endpoint is stored.
    op.execute(
        """
        INSERT INTO public.provider_account_config (
            provider_id, minute_limit, daily_limit, monthly_limit,
            per_scan_cap, per_investigation_cap, account_daily_ceiling
        ) VALUES
            ('whoisjson', 20, 1000, 1000, 20, 100, 1000),
            ('ipinfo', 60, 10000, 100000, 20, 100, 100000),
            ('ipinfo_lite', 60, 10000, 100000, 20, 100, 100000)
        ON CONFLICT (provider_id) DO NOTHING
        """
    )

    for table in (
        "provider_account_config", "provider_account_counters",
        "provider_account_org_counters", "provider_reservations",
    ):
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY die07b_fn_owner_all ON public.{table}
            FOR ALL TO {_OWNER} USING (true) WITH CHECK (true)
            """
        )

    had_create = bool(connection.scalar(
        sa.text(f"SELECT has_schema_privilege('{_OWNER}', 'public', 'CREATE')")
    ))
    if not had_create:
        op.execute(f"GRANT CREATE ON SCHEMA public TO {_OWNER}")
    if not connection.scalar(
        sa.text(f"SELECT has_schema_privilege('{_OWNER}', 'public', 'CREATE')")
    ):
        raise RuntimeError(
            f"{_OWNER} cannot CREATE in public; an authorized admin must "
            "temporarily grant CREATE on schema public before this migration"
        )

    # The NOLOGIN function owner needs DML on its own RLS-protected tables;
    # these grants are not exposed to the application role.
    for table in (
        "provider_account_config", "provider_account_counters",
        "provider_account_org_counters", "provider_reservations",
    ):
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.{table} TO {_OWNER}")

    op.execute(f"SET LOCAL ROLE {_OWNER}")
    op.execute(
        """
        CREATE FUNCTION public.reserve_provider_accounting(
            p_provider_id text, p_capability text, p_organization_id uuid,
            p_investigation_id uuid, p_request_key_hash text, p_cache_hit boolean,
            p_now timestamptz, p_limits jsonb
        )
        RETURNS jsonb
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $fn$
        DECLARE
            v_cfg public.provider_account_config%ROWTYPE;
            v_now timestamptz;
            v_minute timestamptz;
            v_day timestamptz;
            v_month timestamptz;
            v_limit_min integer;
            v_limit_day integer;
            v_limit_month integer;
            v_limit_scan integer;
            v_limit_investigation integer;
            v_limit_org integer;
            v_used integer;
            v_existing uuid;
            v_existing_allowed boolean;
            v_id uuid;
            v_at timestamptz;
            v_debit integer := 1;
            v_allowed boolean := true;
            v_status text := 'RESERVED';
            v_reason text := 'reserved';
            v_kind text;
            v_start timestamptz;
            v_limits jsonb;
            v_insert_key text;
        BEGIN
            v_limits := COALESCE(p_limits, '{}'::jsonb);
            v_now := COALESCE(p_now, clock_timestamp());
            v_minute := date_trunc('minute', v_now AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
            v_day := date_trunc('day', v_now AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
            v_month := date_trunc('month', v_now AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';

            IF p_provider_id IS NULL OR btrim(p_provider_id) = ''
               OR p_capability IS NULL OR btrim(p_capability) = ''
               OR (p_request_key_hash IS NOT NULL
                   AND p_request_key_hash !~ '^[0-9a-f]{64}$') THEN
                RETURN jsonb_build_object(
                    'reservation_id', NULL, 'provider_id', p_provider_id,
                    'capability', p_capability, 'organization_id', NULL,
                    'investigation_id', NULL, 'status', 'CANCELLED',
                    'reserved_at', v_now, 'reason_code', 'invalid_input',
                    'allowed', false
                );
            END IF;

            IF public.current_organization_id() IS DISTINCT FROM p_organization_id THEN
                RETURN jsonb_build_object(
                    'reservation_id', NULL, 'provider_id', p_provider_id,
                    'capability', p_capability, 'organization_id', NULL,
                    'investigation_id', NULL, 'status', 'CANCELLED',
                    'reserved_at', v_now, 'reason_code', 'invalid_context',
                    'allowed', false
                );
            END IF;

            -- One lock per credential serializes every admission decision for
            -- that account.  No per-organization copy of the allowance exists.
            SELECT * INTO v_cfg
            FROM public.provider_account_config c
            WHERE c.provider_id = p_provider_id
            FOR UPDATE;
            IF NOT FOUND THEN
                RETURN jsonb_build_object(
                    'reservation_id', NULL, 'provider_id', p_provider_id,
                    'capability', p_capability, 'organization_id', p_organization_id,
                    'investigation_id', p_investigation_id, 'status', 'CANCELLED',
                    'reserved_at', v_now, 'reason_code', 'provider_not_configured',
                    'allowed', false
                );
            END IF;

            v_limit_min := CASE
                WHEN (v_limits->>'minute') ~ '^[0-9]{1,6}$'
                     AND (v_limits->>'minute')::integer < v_cfg.minute_limit
                THEN (v_limits->>'minute')::integer ELSE v_cfg.minute_limit END;
            v_limit_month := CASE
                WHEN (v_limits->>'monthly') ~ '^[0-9]{1,7}$'
                     AND (v_limits->>'monthly')::integer < v_cfg.monthly_limit
                THEN (v_limits->>'monthly')::integer ELSE v_cfg.monthly_limit END;
            v_limit_day := CASE
                WHEN (v_limits->>'daily') ~ '^[0-9]{1,7}$'
                     AND (v_limits->>'daily')::integer < v_cfg.daily_limit
                THEN (v_limits->>'daily')::integer ELSE v_cfg.daily_limit END;
            v_limit_day := LEAST(v_limit_day, v_cfg.account_daily_ceiling);
            v_limit_scan := CASE
                WHEN (v_limits->>'per_scan') ~ '^[0-9]{1,5}$'
                     AND (v_limits->>'per_scan')::integer < v_cfg.per_scan_cap
                THEN (v_limits->>'per_scan')::integer ELSE v_cfg.per_scan_cap END;
            v_limit_investigation := CASE
                WHEN (v_limits->>'per_investigation') ~ '^[0-9]{1,6}$'
                     AND (v_limits->>'per_investigation')::integer < v_cfg.per_investigation_cap
                THEN (v_limits->>'per_investigation')::integer
                ELSE v_cfg.per_investigation_cap END;
            v_limit_org := CASE
                WHEN (v_limits->>'org_fairness') ~ '^[0-9]{1,5}$'
                THEN LEAST((v_limits->>'org_fairness')::integer, 1000) ELSE NULL END;
            v_limit_min := GREATEST(v_limit_min, 1);
            v_limit_day := GREATEST(v_limit_day, 1);
            v_limit_month := GREATEST(v_limit_month, 1);
            v_limit_scan := GREATEST(v_limit_scan, 1);
            v_limit_investigation := GREATEST(v_limit_investigation, 1);

            -- Cache hits and deduplicated requests are recorded with debit 0
            -- and bypass quota consumption (but never quota identity checks).
            IF COALESCE(p_cache_hit, false) THEN
                v_debit := 0;
                v_reason := 'cache_hit';
            ELSIF p_request_key_hash IS NOT NULL THEN
                SELECT r.reservation_id, r.allowed INTO v_existing, v_existing_allowed
                FROM public.provider_reservations r
                WHERE r.provider_id = p_provider_id
                  AND r.request_key_hash = p_request_key_hash;
                IF FOUND THEN
                    v_debit := 0;
                    v_reason := 'duplicate_request';
                END IF;
            END IF;

            -- Reconciled remaining never loosens enforcement.  A missing or
            -- inconsistent (negative) report tightens to zero.
            IF v_debit > 0 AND v_cfg.reported_remaining IS NOT NULL
               AND v_cfg.reported_remaining <= 0 THEN
                v_allowed := false;
                v_reason := 'provider_remaining_exhausted';
            END IF;

            IF v_debit > 0 THEN
                SELECT COALESCE(SUM(charged), 0) INTO v_used
                FROM public.provider_account_counters
                WHERE provider_id = p_provider_id AND window_kind = 'minute'
                  AND window_start = v_minute;
                IF v_used >= v_limit_min THEN
                    v_allowed := false; v_reason := 'minute_limit_exhausted';
                END IF;
            END IF;
            IF v_debit > 0 AND v_allowed THEN
                SELECT COALESCE(SUM(charged), 0) INTO v_used
                FROM public.provider_account_counters
                WHERE provider_id = p_provider_id AND window_kind = 'day'
                  AND window_start = v_day;
                IF v_used >= v_limit_day THEN
                    v_allowed := false; v_reason := 'daily_limit_exhausted';
                END IF;
            END IF;
            IF v_debit > 0 AND v_allowed THEN
                SELECT COALESCE(SUM(charged), 0) INTO v_used
                FROM public.provider_account_counters
                WHERE provider_id = p_provider_id AND window_kind = 'month'
                  AND window_start = v_month;
                IF v_used >= v_limit_month THEN
                    v_allowed := false; v_reason := 'monthly_limit_exhausted';
                END IF;
            END IF;
            IF v_debit > 0 AND v_allowed AND p_investigation_id IS NOT NULL THEN
                SELECT COALESCE(SUM(debit), 0) INTO v_used
                FROM public.provider_reservations
                WHERE provider_id = p_provider_id
                  AND investigation_id = p_investigation_id
                  AND reserved_at >= v_day
                  AND reserved_at < ((v_day AT TIME ZONE 'UTC') + interval '1 day') AT TIME ZONE 'UTC';
                IF v_used >= v_limit_scan THEN
                    v_allowed := false; v_reason := 'per_scan_cap_exceeded';
                END IF;
            END IF;
            IF v_debit > 0 AND v_allowed AND p_investigation_id IS NOT NULL THEN
                SELECT COALESCE(SUM(debit), 0) INTO v_used
                FROM public.provider_reservations
                WHERE provider_id = p_provider_id
                  AND investigation_id = p_investigation_id;
                IF v_used >= v_limit_investigation THEN
                    v_allowed := false; v_reason := 'per_investigation_cap_exceeded';
                END IF;
            END IF;
            IF v_debit > 0 AND v_allowed AND p_organization_id IS NOT NULL
               AND v_limit_org IS NOT NULL THEN
                SELECT COALESCE(SUM(charged), 0) INTO v_used
                FROM public.provider_account_org_counters
                WHERE provider_id = p_provider_id
                  AND organization_id = p_organization_id
                  AND window_kind = 'day' AND window_start = v_day;
                IF v_used >= v_limit_org THEN
                    v_allowed := false; v_reason := 'organization_fairness_cap_exceeded';
                END IF;
            END IF;

            IF NOT v_allowed THEN
                v_debit := 0;
                v_status := 'CANCELLED';
            ELSIF v_reason = 'duplicate_request' THEN
                v_allowed := COALESCE(v_existing_allowed, false);
                IF NOT v_allowed THEN
                    v_status := 'CANCELLED';
                END IF;
            END IF;

            -- A dedup record is a separate zero-debit reservation that points
            -- at the original. Its request key is cleared so the unique key
            -- remains reserved for the original charged request only.
            v_insert_key := CASE WHEN v_reason = 'duplicate_request'
                THEN NULL ELSE p_request_key_hash END;

            INSERT INTO public.provider_reservations (
                provider_id, capability, organization_id, investigation_id,
                status, reserved_at, reason_code, allowed, debit,
                request_key_hash, duplicate_of, window_minute, window_day, window_month
            ) VALUES (
                p_provider_id, p_capability, p_organization_id, p_investigation_id,
                v_status, v_now, v_reason, v_allowed, v_debit,
                v_insert_key,
                CASE WHEN v_reason = 'duplicate_request' THEN v_existing ELSE NULL END,
                v_minute, v_day, v_month
            )
            RETURNING reservation_id, reserved_at INTO v_id, v_at;

            FOR v_kind, v_start IN
                SELECT * FROM (VALUES ('minute', v_minute), ('day', v_day), ('month', v_month))
                    AS w(kind, window_at)
            LOOP
                INSERT INTO public.provider_account_counters (
                    provider_id, window_kind, window_start, attempted, charged
                ) VALUES (p_provider_id, v_kind, v_start, 1, v_debit)
                ON CONFLICT (provider_id, window_kind, window_start) DO UPDATE
                SET attempted = provider_account_counters.attempted + 1,
                    charged = provider_account_counters.charged + EXCLUDED.charged;
            END LOOP;

            IF p_organization_id IS NOT NULL THEN
                INSERT INTO public.provider_account_org_counters (
                    provider_id, organization_id, window_kind, window_start, attempted, charged
                ) VALUES (p_provider_id, p_organization_id, 'day', v_day, 1, v_debit)
                ON CONFLICT (provider_id, organization_id, window_kind, window_start) DO UPDATE
                SET attempted = provider_account_org_counters.attempted + 1,
                    charged = provider_account_org_counters.charged + EXCLUDED.charged;
            END IF;

            RETURN jsonb_build_object(
                'reservation_id', v_id, 'provider_id', p_provider_id,
                'capability', p_capability, 'organization_id', p_organization_id,
                'investigation_id', p_investigation_id, 'status', v_status,
                'reserved_at', v_at, 'reason_code', v_reason, 'allowed', v_allowed
            );
        END
        $fn$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.finalize_provider_accounting(
            p_reservation_id uuid, p_status text, p_provider_remaining integer,
            p_uncertainty boolean, p_transport_started boolean, p_proof_digest text
        )
        RETURNS jsonb
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $fn$
        DECLARE
            r public.provider_reservations%ROWTYPE;
            v_status text;
            v_reason text;
            v_refund integer := 0;
            v_transport boolean;
            v_previous integer;
            v_tightened boolean := false;
            v_row public.provider_reservations%ROWTYPE;
            v_kind text;
            v_column text;
        BEGIN
            IF p_reservation_id IS NULL
               OR p_status NOT IN ('RESERVED','TRANSPORT_STARTED','SUCCESS',
                    'FAILED_UNCHARGED','UNCERTAIN','CANCELLED','CONFIRMED_UNCHARGED') THEN
                RETURN jsonb_build_object(
                    'reservation_id', p_reservation_id, 'provider_id', NULL,
                    'capability', NULL, 'organization_id', NULL,
                    'investigation_id', NULL, 'status', 'CANCELLED',
                    'reserved_at', clock_timestamp(), 'reason_code', 'invalid_input',
                    'allowed', false
                );
            END IF;

            SELECT * INTO r FROM public.provider_reservations
            WHERE reservation_id = p_reservation_id FOR UPDATE;
            IF NOT FOUND OR public.current_organization_id() IS DISTINCT FROM r.organization_id THEN
                RETURN jsonb_build_object(
                    'reservation_id', p_reservation_id, 'provider_id', NULL,
                    'capability', NULL, 'organization_id', NULL,
                    'investigation_id', NULL, 'status', 'CANCELLED',
                    'reserved_at', clock_timestamp(),
                    'reason_code', 'reservation_not_found_or_cross_tenant',
                    'allowed', false
                );
            END IF;

            -- Finalization is idempotent: never refund twice.
            IF r.finalized_at IS NOT NULL THEN
                -- Finalization is idempotent and never refunds twice. A later
                -- unproven refund request against an already-started transport
                -- is reported as UNCERTAIN without mutating stored evidence.
                v_status := r.status;
                IF p_status = 'CONFIRMED_UNCHARGED'
                   AND r.transport_started_at IS NOT NULL THEN
                    v_status := 'UNCERTAIN';
                END IF;
                RETURN jsonb_build_object(
                    'reservation_id', r.reservation_id, 'provider_id', r.provider_id,
                    'capability', r.capability, 'organization_id', r.organization_id,
                    'investigation_id', r.investigation_id, 'status', v_status,
                    'reserved_at', r.reserved_at, 'reason_code', r.reason_code,
                    'allowed', r.allowed
                );
            END IF;

            v_status := p_status;
            IF COALESCE(p_uncertainty, false) THEN
                v_status := 'UNCERTAIN';
            END IF;
            v_transport := COALESCE(p_transport_started, false)
                OR r.transport_started_at IS NOT NULL;

            IF v_status = 'CONFIRMED_UNCHARGED' THEN
                -- Explicit proof that transport never started is the only refund path.
                IF v_transport OR r.transport_started_at IS NOT NULL
                   OR p_proof_digest IS NULL OR p_proof_digest !~ '^[0-9a-f]{64}$' THEN
                    v_status := 'UNCERTAIN';
                    v_reason := 'refund_rejected_unproven';
                ELSE
                    v_refund := r.debit;
                    v_reason := 'confirmed_uncharged_refund';
                END IF;
            ELSIF v_status = 'TRANSPORT_STARTED' THEN
                v_transport := true;
                v_reason := 'transport_started';
            ELSIF v_status = 'SUCCESS' THEN
                v_reason := 'provider_success';
            ELSIF v_status = 'FAILED_UNCHARGED' THEN
                v_reason := 'provider_failed_charged';
            ELSIF v_status = 'UNCERTAIN' THEN
                v_reason := 'unknown_outcome_charged';
            ELSIF v_status = 'CANCELLED' THEN
                v_reason := 'cancelled_after_reservation';
            ELSE
                v_status := 'RESERVED';
                v_reason := 'finalized_without_terminal_status';
            END IF;

            UPDATE public.provider_reservations
            SET status = v_status,
                reason_code = v_reason,
                finalized_at = clock_timestamp(),
                transport_started_at = CASE
                    WHEN v_transport AND transport_started_at IS NULL
                    THEN clock_timestamp() ELSE transport_started_at END,
                transport_not_started_proof = (v_refund > 0),
                proof_digest = COALESCE(p_proof_digest, proof_digest),
                provider_remaining = COALESCE(p_provider_remaining, provider_remaining)
            WHERE reservation_id = p_reservation_id
            RETURNING * INTO v_row;

            IF p_provider_remaining IS NOT NULL THEN
                SELECT reported_remaining INTO v_previous
                FROM public.provider_account_config
                WHERE provider_id = r.provider_id FOR UPDATE;
                IF v_previous IS NULL THEN
                    UPDATE public.provider_account_config
                    SET reported_remaining = GREATEST(p_provider_remaining, 0),
                        reported_at = clock_timestamp()
                    WHERE provider_id = r.provider_id;
                ELSIF p_provider_remaining < v_previous OR p_provider_remaining < 0 THEN
                    UPDATE public.provider_account_config
                    SET reported_remaining = GREATEST(p_provider_remaining, 0),
                        reported_at = clock_timestamp(), tightened = true
                    WHERE provider_id = r.provider_id;
                    v_tightened := true;
                ELSE
                    -- Higher or inconsistent reports are never honored as a
                    -- loosening of the already-known allowance.
                    UPDATE public.provider_account_config
                    SET reported_at = clock_timestamp(), tightened = true
                    WHERE provider_id = r.provider_id;
                    v_tightened := true;
                END IF;
                UPDATE public.provider_reservations
                SET reconcile_tightened = v_tightened
                WHERE reservation_id = p_reservation_id;
            END IF;

            v_column := CASE v_status
                WHEN 'SUCCESS' THEN 'succeeded'
                WHEN 'FAILED_UNCHARGED' THEN 'failed'
                WHEN 'UNCERTAIN' THEN 'uncertain'
                WHEN 'CANCELLED' THEN 'cancelled'
                WHEN 'CONFIRMED_UNCHARGED' THEN 'confirmed_uncharged'
                WHEN 'TRANSPORT_STARTED' THEN 'transport_started'
                ELSE NULL END;
            IF v_column IS NOT NULL THEN
                FOR v_kind IN SELECT unnest(ARRAY['minute','day','month']) LOOP
                    EXECUTE format(
                        'UPDATE public.provider_account_counters SET %I = %I + 1 '
                        'WHERE provider_id = $1 AND window_kind = $2 '
                        'AND window_start = $3', v_column, v_column
                    ) USING r.provider_id, v_kind,
                        CASE v_kind
                            WHEN 'minute' THEN r.window_minute
                            WHEN 'day' THEN r.window_day
                            ELSE r.window_month END;
                END LOOP;
            END IF;

            IF v_refund > 0 THEN
                UPDATE public.provider_account_counters
                SET charged = GREATEST(charged - v_refund, 0)
                WHERE provider_id = r.provider_id
                  AND ((window_kind = 'minute' AND window_start = r.window_minute)
                    OR (window_kind = 'day' AND window_start = r.window_day)
                    OR (window_kind = 'month' AND window_start = r.window_month));
                IF r.organization_id IS NOT NULL THEN
                    UPDATE public.provider_account_org_counters
                    SET charged = GREATEST(charged - v_refund, 0)
                    WHERE provider_id = r.provider_id
                      AND organization_id = r.organization_id
                      AND window_kind = 'day' AND window_start = r.window_day;
                END IF;
            END IF;

            RETURN jsonb_build_object(
                'reservation_id', v_row.reservation_id, 'provider_id', v_row.provider_id,
                'capability', v_row.capability, 'organization_id', v_row.organization_id,
                'investigation_id', v_row.investigation_id, 'status', v_row.status,
                'reserved_at', v_row.reserved_at, 'reason_code', v_row.reason_code,
                'allowed', v_row.allowed
            );
        END
        $fn$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.provider_accounting_report(
            p_provider_id text, p_organization_id uuid
        )
        RETURNS jsonb
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $fn$
        DECLARE
            v_cfg record;
            v_counter record;
            v_providers jsonb := '{}'::jsonb;
            v_provider jsonb;
            v_reservations jsonb := '[]'::jsonb;
            v_empty jsonb := jsonb_build_object(
                'attempted', 0, 'charged', 0, 'succeeded', 0, 'failed', 0,
                'uncertain', 0, 'cancelled', 0, 'confirmed_uncharged', 0,
                'transport_started', 0
            );
        BEGIN
            IF p_organization_id IS DISTINCT FROM public.current_organization_id() THEN
                RETURN jsonb_build_object('error', 'cross_tenant_access_denied');
            END IF;

            FOR v_cfg IN
                SELECT * FROM public.provider_account_config
                WHERE p_provider_id IS NULL OR provider_id = p_provider_id
            LOOP
                v_provider := jsonb_build_object(
                    'minute', v_empty, 'day', v_empty, 'month', v_empty,
                    'limits', jsonb_build_object(
                        'minute', v_cfg.minute_limit, 'daily', v_cfg.daily_limit,
                        'monthly', v_cfg.monthly_limit, 'per_scan', v_cfg.per_scan_cap,
                        'per_investigation', v_cfg.per_investigation_cap,
                        'account_daily_ceiling', v_cfg.account_daily_ceiling
                    ),
                    'reported_remaining', v_cfg.reported_remaining,
                    'tightened', v_cfg.tightened
                );
                FOR v_counter IN
                    SELECT window_kind,
                           SUM(attempted)::integer AS attempted,
                           SUM(charged)::integer AS charged,
                           SUM(succeeded)::integer AS succeeded,
                           SUM(failed)::integer AS failed,
                           SUM(uncertain)::integer AS uncertain,
                           SUM(cancelled)::integer AS cancelled,
                           SUM(confirmed_uncharged)::integer AS confirmed_uncharged,
                           SUM(transport_started)::integer AS transport_started
                    FROM public.provider_account_counters
                    WHERE provider_id = v_cfg.provider_id
                    GROUP BY window_kind
                LOOP
                    v_provider := jsonb_set(
                        v_provider, ARRAY[v_counter.window_kind],
                        jsonb_build_object(
                            'attempted', v_counter.attempted,
                            'charged', v_counter.charged,
                            'succeeded', v_counter.succeeded,
                            'failed', v_counter.failed,
                            'uncertain', v_counter.uncertain,
                            'cancelled', v_counter.cancelled,
                            'confirmed_uncharged', v_counter.confirmed_uncharged,
                            'transport_started', v_counter.transport_started
                        )
                    );
                END LOOP;
                v_providers := v_providers || jsonb_build_object(v_cfg.provider_id, v_provider);
            END LOOP;

            IF p_organization_id IS NOT NULL THEN
                SELECT COALESCE(jsonb_agg(jsonb_build_object(
                    'reservation_id', x.reservation_id,
                    'provider_id', x.provider_id,
                    'capability', x.capability,
                    'organization_id', x.organization_id,
                    'investigation_id', x.investigation_id,
                    'status', x.status,
                    'reserved_at', x.reserved_at,
                    'reason_code', x.reason_code,
                    'allowed', x.allowed,
                    'debit', x.debit
                ) ORDER BY x.reserved_at DESC), '[]'::jsonb)
                INTO v_reservations
                FROM (
                    SELECT * FROM public.provider_reservations
                    WHERE organization_id = p_organization_id
                      AND (p_provider_id IS NULL OR provider_id = p_provider_id)
                    ORDER BY reserved_at DESC LIMIT 200
                ) x;
            END IF;

            RETURN jsonb_build_object(
                'schema_version', 1,
                'organization_id', p_organization_id,
                'providers', v_providers,
                'reservations', v_reservations
            );
        END
        $fn$;
        """
    )

    op.execute("RESET ROLE")
    for name, signature in (
        ("reserve_provider_accounting", _RESERVE),
        ("finalize_provider_accounting", _FINALIZE),
        ("provider_accounting_report", _REPORT),
    ):
        actual = connection.scalar(
            sa.text(
                "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace "
                f"WHERE n.nspname = 'public' AND p.oid = to_regprocedure('{signature}')::oid"
            )
        )
        if actual != _OWNER:
            raise RuntimeError(
                f"{name} owner is {actual!r}, expected {_OWNER!r}"
            )
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO proteus_app")
        op.execute(
            f"""
            COMMENT ON FUNCTION {signature} IS
            'DIE-07B provider accounting: pinned search_path, NOBYPASSRLS owner, app EXECUTE only'
            """
        )

    # The application role may access these tables only through the narrow
    # SECURITY DEFINER functions above; any inherited direct grant would let
    # tenants read global provider consumption or forge counters.
    for table in (
        "provider_account_config", "provider_account_counters",
        "provider_account_org_counters", "provider_reservations",
    ):
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM proteus_app")

    if connection.scalar(sa.text("SELECT session_user")) != connection.scalar(
        sa.text("SELECT current_user")
    ):
        raise RuntimeError("migration role context was not restored after function creation")
    if not had_create:
        op.execute(f"REVOKE CREATE ON SCHEMA public FROM {_OWNER}")


def downgrade() -> None:
    # Reversible on disposable databases only.  The cluster-wide NOLOGIN role
    # is intentionally retained: dropping it would affect other databases and
    # it holds no privileges once the functions and grants are gone.
    for signature in (_REPORT, _FINALIZE, _RESERVE):
        op.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM proteus_app")
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    for table in (
        "provider_reservations", "provider_account_org_counters",
        "provider_account_counters", "provider_account_config",
    ):
        op.execute(f"DROP POLICY IF EXISTS die07b_fn_owner_all ON public.{table}")
    op.drop_table("provider_reservations")
    op.drop_table("provider_account_org_counters")
    op.drop_table("provider_account_counters")
    op.drop_table("provider_account_config")
