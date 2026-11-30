"""Tenant-scoped SOC integrations and transactional notification outbox."""
from alembic import op

revision = "0018_soc_delivery"
down_revision = "0017_organization_ai"
branch_labels = None
depends_on = None

TABLES = ("organization_integrations", "security_events", "notification_deliveries",
          "notification_attempts", "integration_audit")


def upgrade():
    op.execute("""
    CREATE TABLE organization_integrations (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      kind text NOT NULL CHECK (kind IN ('webhook','siem','smtp')),
      destination varchar(2048) NOT NULL,
      event_types jsonb NOT NULL CHECK (jsonb_typeof(event_types)='array'),
      enabled boolean NOT NULL DEFAULT false,
      authorized boolean NOT NULL DEFAULT false,
      authorized_by uuid REFERENCES users(id) ON DELETE SET NULL,
      version integer NOT NULL DEFAULT 1 CHECK (version>0),
      credential_ref uuid, key_id varchar(64), nonce bytea, ciphertext bytea,
      deleted_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (id, organization_id),
      CHECK ((ciphertext IS NULL AND nonce IS NULL AND key_id IS NULL)
        OR (ciphertext IS NOT NULL AND octet_length(ciphertext) BETWEEN 48 AND 8192
            AND nonce IS NOT NULL AND octet_length(nonce)=12
            AND key_id IS NOT NULL AND credential_ref IS NOT NULL)),
      CHECK (NOT enabled OR (authorized AND authorized_by IS NOT NULL AND ciphertext IS NOT NULL))
    )
    """)
    op.execute("""
    CREATE TABLE security_events (
      id uuid PRIMARY KEY,
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      event_type varchar(64) NOT NULL,
      version integer NOT NULL CHECK(version>0),
      source_kind varchar(32) NOT NULL CHECK(source_kind IN ('monitoring','case')),
      source_id uuid NOT NULL,
      evidence_refs jsonb NOT NULL CHECK(jsonb_typeof(evidence_refs)='array'),
      payload jsonb NOT NULL CHECK(jsonb_typeof(payload)='object' AND octet_length(payload::text)<=524288),
      payload_hash varchar(64) NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE(id,organization_id),
      UNIQUE(organization_id,event_type,source_id,version)
    )
    """)
    op.execute("""
    CREATE TABLE notification_deliveries (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      event_id uuid NOT NULL,
      integration_id uuid NOT NULL,
      integration_version integer NOT NULL,
      state varchar(24) NOT NULL DEFAULT 'pending'
        CHECK(state IN ('pending','claimed','acknowledged','retry_scheduled',
                       'terminal_failure','cancelled','policy_blocked')),
      attempt integer NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 8),
      fence bigint NOT NULL DEFAULT 0 CHECK(fence>=0),
      lease_until timestamptz,
      available_at timestamptz NOT NULL DEFAULT now(),
      last_code varchar(64),
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE(id,organization_id),
      UNIQUE(organization_id,event_id,integration_id),
      FOREIGN KEY(event_id,organization_id) REFERENCES security_events(id,organization_id) ON DELETE CASCADE,
      FOREIGN KEY(integration_id,organization_id) REFERENCES organization_integrations(id,organization_id) ON DELETE CASCADE,
      CHECK((state='claimed')=(lease_until IS NOT NULL))
    )
    """)
    op.execute("""
    CREATE INDEX ix_notification_schedule ON notification_deliveries
      (organization_id,available_at,created_at) WHERE state IN ('pending','retry_scheduled','claimed')
    """)
    op.execute("""
    CREATE TABLE notification_attempts (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      delivery_id uuid NOT NULL,
      fence bigint NOT NULL,
      attempt integer NOT NULL CHECK(attempt BETWEEN 1 AND 8),
      outcome varchar(64) NOT NULL,
      http_status integer CHECK(http_status BETWEEN 100 AND 599),
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE(organization_id,delivery_id,fence),
      FOREIGN KEY(delivery_id,organization_id) REFERENCES notification_deliveries(id,organization_id) ON DELETE CASCADE
    )
    """)
    op.execute("""
    CREATE TABLE integration_audit (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      integration_id uuid NOT NULL,
      actor_id uuid REFERENCES users(id) ON DELETE SET NULL,
      action varchar(64) NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY(integration_id,organization_id) REFERENCES organization_integrations(id,organization_id) ON DELETE CASCADE
    )
    """)
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY soc_owner ON {table} TO proteus_owner USING(true) WITH CHECK(true)")
        op.execute(f"CREATE POLICY soc_tenant ON {table} TO proteus_app "
                   "USING(organization_id=public.current_organization_id()) "
                   "WITH CHECK(organization_id=public.current_organization_id())")
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC,proteus_app")
        op.execute(f"GRANT SELECT,INSERT ON {table} TO proteus_app")
    op.execute("GRANT UPDATE (enabled,authorized,authorized_by,version,credential_ref,key_id,"
               "nonce,ciphertext,deleted_at,updated_at,event_types) ON organization_integrations TO proteus_app")
    op.execute("GRANT UPDATE (state,attempt,fence,lease_until,available_at,last_code,updated_at) "
               "ON notification_deliveries TO proteus_app")


def downgrade():
    for table in reversed(TABLES):
        op.execute(f"DROP TABLE {table}")
