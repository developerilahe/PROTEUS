-- PROTEUS Neon post-import quota initialization (idempotent, audited)
-- Run ONLY as a controlled admin/maintenance window role on the target Neon DB.
-- Do NOT run as proteus_app. Do NOT weaken FORCE RLS. Do NOT use for routine app writes.
--
-- Purpose: organizations imported after migration 0006 may lack organization_ai_quotas rows.
-- 0006 dropped the owner backfill policy; proteus_owner cannot insert under FORCE RLS.
-- This script inserts ONLY missing rows with approved CP5.3 defaults and returns inserted org IDs.
--
-- Approved defaults (CP5.3): plan_code='free', daily_requests=100, monthly_requests=1000,
-- user_daily_requests=25, monthly_tokens=2000000, monthly_cost_micros=10000000
--
-- Safety: ON CONFLICT DO NOTHING; no UPDATE; no DELETE; no existing-row overwrite.
-- Audit: run inside a transaction, capture RETURNING output, record operator/time/target in change log.

\set ON_ERROR_STOP on
BEGIN;

WITH missing AS (
  SELECT o.id
  FROM public.organizations o
  LEFT JOIN public.organization_ai_quotas q ON q.organization_id = o.id
  WHERE q.organization_id IS NULL
)
INSERT INTO public.organization_ai_quotas (
  organization_id,
  plan_code,
  daily_requests,
  monthly_requests,
  user_daily_requests,
  monthly_tokens,
  monthly_cost_micros
)
SELECT
  id,
  'free',
  100,
  1000,
  25,
  2000000,
  10000000
FROM missing
ON CONFLICT (organization_id) DO NOTHING
RETURNING organization_id, plan_code, daily_requests, monthly_requests, user_daily_requests, monthly_tokens, monthly_cost_micros;

-- Verify (must be 0):
-- SELECT count(*) AS orgs_missing_quota
-- FROM public.organizations o
-- LEFT JOIN public.organization_ai_quotas q ON q.organization_id = o.id
-- WHERE q.organization_id IS NULL;

COMMIT;
