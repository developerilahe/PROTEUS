"""Identity and tenancy tables.

CP2 defines global identity: users, sessions, account invitations, password
reset tokens. CP3 adds organizations, memberships, and organization
invitations. Scans, URL inspections, and AI records remain deferred.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    email_normalized: Mapped[str] = mapped_column(String(254), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'active'")
    )
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint("status IN ('active','deactivated')", name="status"),
        Index("ix_users_status", "status"),
    )


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    idle_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_reason: Mapped[str | None] = mapped_column(String(32))
    ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(Text)

    user: Mapped[User] = relationship()

    __table_args__ = (
        Index("ix_user_sessions_user_id", "user_id"),
        Index("ix_user_sessions_expires_at", "expires_at"),
        Index("ix_user_sessions_user_revoked", "user_id", "revoked_at"),
    )


class Invitation(Base):
    __tablename__ = "invitations"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    email_normalized: Mapped[str] = mapped_column(String(254), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    used_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("ix_invitations_email_normalized", "email_normalized"),
        Index(
            "uq_invitations_active_email",
            "email_normalized",
            unique=True,
            postgresql_where=text("used_at IS NULL AND revoked_at IS NULL"),
        ),
    )


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_ip: Mapped[str | None] = mapped_column(String(45))

    __table_args__ = (
        Index("ix_password_reset_tokens_user_id", "user_id"),
        Index("ix_password_reset_tokens_expires_at", "expires_at"),
    )


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'active'")
    )
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint("kind IN ('personal','shared')", name="kind"),
        CheckConstraint("status IN ('active','inactive')", name="status"),
        CheckConstraint(
            "(kind = 'personal' AND owner_user_id IS NOT NULL) "
            "OR (kind = 'shared' AND owner_user_id IS NULL)",
            name="kind_owner",
        ),
        Index(
            "uq_organizations_personal_owner",
            "owner_user_id",
            unique=True,
            postgresql_where=text("kind = 'personal'"),
        ),
        Index("ix_organizations_created_by", "created_by_user_id"),
    )


class OrganizationMembership(Base):
    __tablename__ = "organization_memberships"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'active'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    user: Mapped[User] = relationship()

    __table_args__ = (
        CheckConstraint(
            "role IN ('owner','admin','member','viewer')", name="role"
        ),
        CheckConstraint("status IN ('active','revoked')", name="status"),
        Index(
            "uq_organization_memberships_org_user",
            "organization_id",
            "user_id",
            unique=True,
        ),
        Index(
            "uq_organization_memberships_active_owner",
            "organization_id",
            unique=True,
            postgresql_where=text("role = 'owner' AND status = 'active'"),
        ),
        Index("ix_organization_memberships_user", "user_id"),
        Index(
            "ix_organization_memberships_org_status", "organization_id", "status"
        ),
    )


class OrganizationInvitation(Base):
    __tablename__ = "organization_invitations"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    email_normalized: Mapped[str] = mapped_column(String(254), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    invited_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    accepted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint(
            "role IN ('admin','member','viewer')", name="role"
        ),
        Index(
            "uq_organization_invitations_active_email",
            "organization_id",
            "email_normalized",
            unique=True,
            postgresql_where=text("accepted_at IS NULL AND revoked_at IS NULL"),
        ),
        Index(
            "ix_organization_invitations_org", "organization_id", "created_at"
        ),
        Index(
            "ix_organization_invitations_email", "email_normalized"
        ),
    )

class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    brand: Mapped[str] = mapped_column(String(253), nullable=False)
    scan_pass: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    online_enrich: Mapped[bool] = mapped_column(Boolean, nullable=False)
    inspect_websites: Mapped[bool] = mapped_column(Boolean, nullable=False)
    allowlist: Mapped[list] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'queued'")
    )
    progress_pct: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("0")
    )
    current_step: Mapped[str] = mapped_column(
        String(80), nullable=False, server_default=text("'queued'")
    )
    domains_total: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    domains_processed: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    findings_so_far: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    failure_code: Mapped[str | None] = mapped_column(String(40))
    failure_message: Mapped[str | None] = mapped_column(String(500))
    worker_id: Mapped[str | None] = mapped_column(String(80))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('queued','running','completed','failed','cancelled')",
            name="status",
        ),
        CheckConstraint("scan_pass IN (1,2)", name="scan_pass"),
        CheckConstraint("progress_pct BETWEEN 0 AND 100", name="progress"),
        CheckConstraint("domains_processed >= 0", name="domains_processed"),
        CheckConstraint("findings_so_far >= 0", name="findings_so_far"),
        UniqueConstraint(
            "id", "organization_id", name="uq_scans_id_organization"
        ),
        Index("ix_scans_org_created", "organization_id", "created_at"),
        Index("ix_scans_org_status", "organization_id", "status"),
        Index("ix_scans_status", "status"),
        Index("ix_scans_creator", "created_by_user_id"),
    )


class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    ascii_form: Mapped[str] = mapped_column(String(253), nullable=False)
    registrable: Mapped[str] = mapped_column(String(253), nullable=False)
    tier: Mapped[str] = mapped_column(String(16), nullable=False)
    score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    similarity_pct: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    payload_version: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("1")
    )
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_findings_scan_org",
        ),
        UniqueConstraint("scan_id", "position", name="uq_scan_findings_position"),
        CheckConstraint("payload_version >= 1", name="payload_version"),
        CheckConstraint(
            "octet_length(payload::text) <= 1048576", name="payload_size"
        ),
        CheckConstraint("score BETWEEN 0 AND 100", name="score"),
        CheckConstraint("similarity_pct BETWEEN 0 AND 100", name="similarity"),
        Index("ix_scan_findings_scan", "scan_id", "position"),
        Index("ix_scan_findings_org", "organization_id"),
    )


class ScanCluster(Base):
    __tablename__ = "scan_clusters"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    cluster_key: Mapped[str] = mapped_column(String(64), nullable=False)
    asn: Mapped[str] = mapped_column(String(64), nullable=False)
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    threats: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    highest_severity: Mapped[str | None] = mapped_column(String(16))
    member_count: Mapped[int] = mapped_column(Integer, nullable=False)
    payload_version: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("1")
    )
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_clusters_scan_org",
        ),
        UniqueConstraint("scan_id", "position", name="uq_scan_clusters_position"),
        UniqueConstraint("scan_id", "cluster_key", name="uq_scan_clusters_key"),
        CheckConstraint("payload_version >= 1", name="payload_version"),
        CheckConstraint(
            "octet_length(payload::text) <= 1048576", name="payload_size"
        ),
        Index("ix_scan_clusters_scan", "scan_id", "position"),
        Index("ix_scan_clusters_org", "organization_id"),
    )


class ScanSummary(Base):
    __tablename__ = "scan_summaries"

    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    generated_count: Mapped[int] = mapped_column(Integer, nullable=False)
    tier_counts: Mapped[dict] = mapped_column(JSONB, nullable=False)
    impact: Mapped[dict] = mapped_column(JSONB, nullable=False)
    geo: Mapped[list] = mapped_column(JSONB, nullable=False)
    payload_version: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("1")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_summaries_scan_org",
        ),
        CheckConstraint("payload_version >= 1", name="payload_version"),
        CheckConstraint(
            "octet_length(tier_counts::text) <= 1048576", name="tier_counts_size"
        ),
        CheckConstraint(
            "octet_length(impact::text) <= 1048576", name="impact_size"
        ),
        CheckConstraint("octet_length(geo::text) <= 1048576", name="geo_size"),
        Index("ix_scan_summaries_org", "organization_id"),
    )


class UrlInspection(Base):
    __tablename__ = "url_inspections"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(253))
    registrable: Mapped[str | None] = mapped_column(String(253))
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_score: Mapped[int | None] = mapped_column(SmallInteger)
    severity: Mapped[str | None] = mapped_column(String(16))
    confidence_score: Mapped[int | None] = mapped_column(SmallInteger)
    confidence_level: Mapped[str | None] = mapped_column(String(16))
    payload_version: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("1")
    )
    result: Mapped[dict | None] = mapped_column(JSONB)
    failure_code: Mapped[str | None] = mapped_column(String(40))
    failure_message: Mapped[str | None] = mapped_column(String(500))
    evaluated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint("status IN ('completed','failed')", name="status"),
        CheckConstraint("payload_version >= 1", name="payload_version"),
        CheckConstraint(
            "octet_length(coalesce(result::text, '')) <= 1048576",
            name="result_size",
        ),
        Index("ix_url_inspections_org_created", "organization_id", "created_at"),
        Index("ix_url_inspections_created", "created_at"),
        Index("ix_url_inspections_creator", "created_by_user_id"),
    )


# ---------------------------------------------------------------------------
# CP5.1 database foundation (Spec §3). RLS policies, SECURITY DEFINER
# functions, grants, and role provisioning live in migration 0006 and
# deploy/dev/init/02_cp5_roles.sh; models mirror the schema only.
# ---------------------------------------------------------------------------


class OrganizationAiQuota(Base):
    __tablename__ = "organization_ai_quotas"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), primary_key=True
    )
    plan_code: Mapped[str] = mapped_column(String(32), nullable=False)
    daily_requests: Mapped[int] = mapped_column(Integer, nullable=False)
    monthly_requests: Mapped[int] = mapped_column(Integer, nullable=False)
    user_daily_requests: Mapped[int] = mapped_column(Integer, nullable=False)
    monthly_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False)
    monthly_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    operation_limits: Mapped[dict | None] = mapped_column(JSONB)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))

    __table_args__ = (
        CheckConstraint("daily_requests >= 0", name="ck_org_ai_quotas_daily"),
        CheckConstraint("monthly_requests >= 0", name="ck_org_ai_quotas_monthly"),
        CheckConstraint("user_daily_requests >= 0", name="ck_org_ai_quotas_user_daily"),
        CheckConstraint("monthly_tokens >= 0", name="ck_org_ai_quotas_tokens"),
        CheckConstraint("monthly_cost_micros >= 0", name="ck_org_ai_quotas_cost"),
        CheckConstraint("version >= 1", name="ck_org_ai_quotas_version"),
    )


class AiUsageEvent(Base):
    __tablename__ = "ai_usage_events"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, unique=True)
    quota_reserved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    operation: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    provider_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    accounting_state: Mapped[str] = mapped_column(String(24), nullable=False)
    failure_category: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_ai_usage_events_id_org"),
        CheckConstraint("operation IN ('explain_domain','assistant')", name="ck_ai_usage_events_operation"),
        CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="ck_ai_usage_events_duration"),
        CheckConstraint(
            "outcome IN ('pending','succeeded','accounting_incomplete','failed',"
            "'provider_outcome_unknown','refused_input','not_configured','quota_denied',"
            "'abandoned_pre_provider')",
            name="ck_ai_usage_events_outcome",
        ),
        CheckConstraint(
            "provider_outcome IN ('not_called','unknown','succeeded','failed')",
            name="ck_ai_usage_events_provider_outcome",
        ),
        CheckConstraint(
            "accounting_state IN ('admitted','finalized','finalization_failed')",
            name="ck_ai_usage_events_accounting_state",
        ),
        CheckConstraint(
            "failure_category IS NULL OR failure_category IN ('quota','rate_limit',"
            "'input_refused','timeout','provider_http','malformed_response',"
            "'persistence_error','interrupted','not_configured','abandoned')",
            name="ck_ai_usage_events_failure_category",
        ),
        CheckConstraint(
            "(provider_outcome IN ('unknown','succeeded','failed')) = "
            "(provider_started_at IS NOT NULL)",
            name="ck_ai_usage_events_marker",
        ),
        CheckConstraint(
            "provider_outcome <> 'succeeded' OR outcome IN ('succeeded','accounting_incomplete')",
            name="ck_ai_usage_events_success",
        ),
        CheckConstraint(
            "outcome <> 'accounting_incomplete' OR (provider_outcome = 'succeeded' "
            "AND accounting_state = 'finalization_failed' AND failure_category = 'persistence_error')",
            name="ck_ai_usage_events_acct_incomplete",
        ),
        CheckConstraint(
            "provider_outcome <> 'failed' OR (outcome = 'failed' AND accounting_state = 'finalized' "
            "AND failure_category IN ('timeout','provider_http','malformed_response'))",
            name="ck_ai_usage_events_provider_failed",
        ),
        CheckConstraint(
            "provider_outcome <> 'unknown' OR ((outcome = 'pending' AND accounting_state = 'admitted' "
            "AND finalized_at IS NULL) OR (outcome = 'provider_outcome_unknown' "
            "AND accounting_state = 'finalized' AND failure_category = 'interrupted'))",
            name="ck_ai_usage_events_unknown",
        ),
        CheckConstraint(
            "accounting_state <> 'admitted' OR (outcome = 'pending' AND finalized_at IS NULL "
            "AND completed_at IS NULL)",
            name="ck_ai_usage_events_admitted",
        ),
        CheckConstraint(
            "accounting_state = 'admitted' OR (finalized_at IS NOT NULL AND completed_at IS NOT NULL)",
            name="ck_ai_usage_events_terminal_ts",
        ),
        CheckConstraint(
            "outcome <> 'succeeded' OR (accounting_state = 'finalized' AND failure_category IS NULL)",
            name="ck_ai_usage_events_succeeded",
        ),
        CheckConstraint(
            "outcome <> 'failed' OR provider_outcome <> 'not_called' OR "
            "(accounting_state = 'finalized' AND failure_category = 'persistence_error')",
            name="ck_ai_usage_events_preprovider_failed",
        ),
        CheckConstraint(
            "outcome NOT IN ('refused_input','not_configured','quota_denied','abandoned_pre_provider') "
            "OR (provider_outcome = 'not_called' AND accounting_state = 'finalized' "
            "AND failure_category = CASE outcome WHEN 'refused_input' THEN 'input_refused' "
            "WHEN 'not_configured' THEN 'not_configured' WHEN 'quota_denied' THEN 'quota' "
            "ELSE 'abandoned' END)",
            name="ck_ai_usage_events_preprovider_terminal",
        ),
        CheckConstraint(
            "(quota_reserved_at IS NULL OR quota_reserved_at >= started_at) "
            "AND (provider_started_at IS NULL OR provider_started_at >= started_at) "
            "AND (completed_at IS NULL OR completed_at >= started_at)",
            name="ck_ai_usage_events_ordering",
        ),
        Index("ix_ai_usage_events_org_created", "organization_id", text("created_at DESC")),
        Index("ix_ai_usage_events_user_created", "user_id", text("created_at DESC")),
        Index("ix_ai_usage_events_outcome", "outcome"),
        Index("ix_ai_usage_events_provider_state", "provider_outcome", "accounting_state"),
    )


class AiProviderAttempt(Base):
    __tablename__ = "ai_provider_attempts"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    usage_event_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    attempt_number: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    fallback_used: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    failure_category: Mapped[str | None] = mapped_column(String(32))
    provider_request_id: Mapped[str | None] = mapped_column(String(128))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer)
    candidate_tokens: Mapped[int | None] = mapped_column(Integer)
    total_tokens: Mapped[int | None] = mapped_column(Integer)
    cached_tokens: Mapped[int | None] = mapped_column(Integer)
    token_source: Mapped[str | None] = mapped_column(String(16))
    pricing_version: Mapped[str | None] = mapped_column(String(32))
    pricing_provider: Mapped[str | None] = mapped_column(String(32))
    pricing_model: Mapped[str | None] = mapped_column(String(128))
    pricing_effective_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    estimated_cost_micros: Mapped[int | None] = mapped_column(BigInteger)
    cost_source: Mapped[str | None] = mapped_column(String(16))

    __table_args__ = (
        ForeignKeyConstraint(
            ["usage_event_id", "organization_id"],
            ["ai_usage_events.id", "ai_usage_events.organization_id"],
            name="fk_ai_provider_attempts_event_org", ondelete="CASCADE",
        ),
        UniqueConstraint("usage_event_id", "attempt_number", name="uq_ai_provider_attempts_event_number"),
        CheckConstraint("attempt_number >= 1", name="ck_ai_provider_attempts_number"),
        CheckConstraint("status IN ('started','succeeded','failed','unavailable')", name="ck_ai_provider_attempts_status"),
        CheckConstraint(
            "failure_category IS NULL OR failure_category IN ('timeout','provider_http',"
            "'malformed_response','persistence_error','interrupted','not_configured')",
            name="ck_ai_provider_attempts_failure_category",
        ),
        CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="ck_ai_provider_attempts_duration"),
        CheckConstraint("prompt_tokens IS NULL OR prompt_tokens >= 0", name="ck_ai_provider_attempts_prompt_tokens"),
        CheckConstraint("candidate_tokens IS NULL OR candidate_tokens >= 0", name="ck_ai_provider_attempts_candidate_tokens"),
        CheckConstraint("total_tokens IS NULL OR total_tokens >= 0", name="ck_ai_provider_attempts_total_tokens"),
        CheckConstraint("cached_tokens IS NULL OR cached_tokens >= 0", name="ck_ai_provider_attempts_cached_tokens"),
        CheckConstraint("estimated_cost_micros IS NULL OR estimated_cost_micros >= 0", name="ck_ai_provider_attempts_cost"),
        CheckConstraint("token_source IS NULL OR token_source IN ('provider','partial','unavailable')", name="ck_ai_provider_attempts_token_source"),
        CheckConstraint("cost_source IS NULL OR cost_source IN ('computed','partial','unavailable')", name="ck_ai_provider_attempts_cost_source"),
        CheckConstraint("status <> 'started' OR completed_at IS NULL", name="ck_ai_provider_attempts_started_open"),
        CheckConstraint(
            "status = 'started' OR (completed_at IS NOT NULL AND completed_at >= started_at)",
            name="ck_ai_provider_attempts_terminal_ts",
        ),
        CheckConstraint("status <> 'succeeded' OR failure_category IS NULL", name="ck_ai_provider_attempts_success_category"),
        CheckConstraint("status NOT IN ('failed','unavailable') OR failure_category IS NOT NULL", name="ck_ai_provider_attempts_failure_required"),
        CheckConstraint(
            "token_source <> 'unavailable' OR (prompt_tokens IS NULL AND candidate_tokens IS NULL AND total_tokens IS NULL)",
            name="ck_ai_provider_attempts_unavailable_tokens",
        ),
        CheckConstraint(
            "token_source <> 'provider' OR (prompt_tokens IS NOT NULL AND candidate_tokens IS NOT NULL AND total_tokens IS NOT NULL)",
            name="ck_ai_provider_attempts_provider_tokens",
        ),
        CheckConstraint(
            "token_source <> 'partial' OR ((prompt_tokens IS NOT NULL OR candidate_tokens IS NOT NULL OR total_tokens IS NOT NULL) "
            "AND (prompt_tokens IS NULL OR candidate_tokens IS NULL OR total_tokens IS NULL))",
            name="ck_ai_provider_attempts_partial_tokens",
        ),
        CheckConstraint("cost_source <> 'computed' OR estimated_cost_micros IS NOT NULL", name="ck_ai_provider_attempts_computed_cost"),
        CheckConstraint("cost_source <> 'unavailable' OR estimated_cost_micros IS NULL", name="ck_ai_provider_attempts_unavailable_cost"),
        Index("ix_ai_provider_attempts_event_org", "usage_event_id", "organization_id"),
    )


class OrganizationUsageCounter(Base):
    __tablename__ = "organization_usage_counters"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), primary_key=True
    )
    period_kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    requests: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    reserved_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    consumed_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    reserved_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    consumed_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("period_kind IN ('day','month')", name="ck_org_usage_counters_period_kind"),
        CheckConstraint("requests >= 0", name="ck_org_usage_counters_requests"),
        CheckConstraint("reserved_tokens >= 0 AND consumed_tokens >= 0", name="ck_org_usage_counters_tokens"),
        CheckConstraint("reserved_cost_micros >= 0 AND consumed_cost_micros >= 0", name="ck_org_usage_counters_cost"),
    )


class UserUsageCounter(Base):
    __tablename__ = "user_usage_counters"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True
    )
    period_kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    requests: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    reserved_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    consumed_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    reserved_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    consumed_cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("period_kind IN ('day','month')", name="ck_user_usage_counters_period_kind"),
        CheckConstraint("requests >= 0", name="ck_user_usage_counters_requests"),
        CheckConstraint("reserved_tokens >= 0 AND consumed_tokens >= 0", name="ck_user_usage_counters_tokens"),
        CheckConstraint("reserved_cost_micros >= 0 AND consumed_cost_micros >= 0", name="ck_user_usage_counters_cost"),
    )


class AiQuotaAuditEvent(Base):
    __tablename__ = "ai_quota_audit_events"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    actor_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    before: Mapped[dict | None] = mapped_column(JSONB)
    after: Mapped[dict | None] = mapped_column(JSONB)
    reason: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("action IN ('quota_override','plan_change')", name="ck_ai_quota_audit_action"),
        Index("ix_ai_quota_audit_org_created", "organization_id", text("created_at DESC")),
    )


class AiIdempotencyRecord(Base):
    __tablename__ = "ai_idempotency_records"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    idempotency_key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # Intentionally no FK to ai_usage_events (Spec §3.9, Issue 3): the
    # reservation precedes event insertion in the same admission transaction.
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    previous_request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", "idempotency_key_hash", name="uq_ai_idempotency_org_user_key"),
        CheckConstraint("idempotency_key_hash ~ '^[0-9a-f]{64}$'", name="ck_ai_idempotency_hash_format"),
        CheckConstraint("expires_at > created_at", name="ck_ai_idempotency_expiry"),
        Index("ix_ai_idempotency_expires", "expires_at"),
        Index("ix_ai_idempotency_request", "request_id"),
    )


class AiUsageRecoveryAudit(Base):
    __tablename__ = "ai_usage_recovery_audit"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ai_usage_events.id", ondelete="RESTRICT"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    operator_role: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    evidence_ref: Mapped[str] = mapped_column(String(200), nullable=False)
    before_state: Mapped[dict] = mapped_column(JSONB, nullable=False)
    after_state: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("length(reason) BETWEEN 1 AND 500", name="ck_ai_recovery_audit_reason"),
        CheckConstraint("length(evidence_ref) BETWEEN 1 AND 200", name="ck_ai_recovery_audit_evidence"),
        Index("ix_ai_recovery_audit_event", "event_id"),
        Index("ix_ai_recovery_audit_org_created", "organization_id", text("created_at DESC")),
    )


class RateLimitCounter(Base):
    __tablename__ = "rate_limit_counters"

    scope: Mapped[str] = mapped_column(String(16), primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_seconds: Mapped[int] = mapped_column(Integer, primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint("scope IN ('ip','user','organization','operation')", name="ck_rate_limit_scope"),
        CheckConstraint("key_hash ~ '^[0-9a-f]{64}$'", name="ck_rate_limit_hash_format"),
        CheckConstraint("window_seconds > 0", name="ck_rate_limit_window_positive"),
        CheckConstraint("count >= 0", name="ck_rate_limit_count"),
        Index("ix_rate_limit_expires", "expires_at"),
    )


class AiPlanTemplate(Base):
    __tablename__ = "ai_plan_templates"

    plan_code: Mapped[str] = mapped_column(String(32), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(64), nullable=False)
    limits: Mapped[dict] = mapped_column(JSONB, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AiModelPrice(Base):
    __tablename__ = "ai_model_prices"

    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    model: Mapped[str] = mapped_column(String(128), primary_key=True)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    input_micros_per_million: Mapped[int] = mapped_column(BigInteger, nullable=False)
    output_micros_per_million: Mapped[int] = mapped_column(BigInteger, nullable=False)
    effective_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    pricing_version: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("currency = 'USD'", name="ck_ai_model_prices_currency"),
        CheckConstraint("input_micros_per_million >= 0", name="ck_ai_model_prices_input"),
        CheckConstraint("output_micros_per_million >= 0", name="ck_ai_model_prices_output"),
    )


class OrganizationDomain(Base):
    """Customer-provided protected domain with verified DNS control state."""

    __tablename__ = "organization_domains"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    normalized_domain: Mapped[str] = mapped_column(String(253), nullable=False)
    display_domain: Mapped[str] = mapped_column(String(253), nullable=False)
    scope: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'apex'")
    )
    verification_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'UNKNOWN'")
    )
    verification_method: Mapped[str | None] = mapped_column(String(24))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint("scope IN ('apex','subdomain')", name="ck_org_domains_scope"),
        CheckConstraint(
            "verification_status IN ('VERIFIED_OWNED','VERIFIED_AUTHORIZED',"
            "'VERIFIED_NOT_OWNED','UNKNOWN','CONFLICTED')",
            name="ck_org_domains_status",
        ),
        UniqueConstraint(
            "organization_id", "normalized_domain", name="uq_org_domains_org_domain"
        ),
        UniqueConstraint("id", "organization_id", name="uq_org_domains_id_org"),
        Index("ix_org_domains_org_created", "organization_id", "created_at"),
        Index("ix_org_domains_expires", "verification_expires_at"),
    )


class DomainVerificationChallenge(Base):
    """Single-use, expiring DNS TXT challenge. Only keyed digest is stored."""

    __tablename__ = "domain_verification_challenges"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    organization_domain_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organization_domains.id", ondelete="CASCADE"), nullable=False
    )
    token_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    dns_record_name: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'PENDING'")
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING','VERIFIED','EXPIRED','CANCELLED','FAILED')",
            name="ck_domain_challenges_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_domain_challenges_attempts"),
        CheckConstraint(
            "completed_at IS NULL OR status = 'VERIFIED'",
            name="ck_domain_challenges_completed",
        ),
        Index(
            "ix_domain_challenges_domain_status",
            "organization_domain_id", "status",
        ),
        Index("ix_domain_challenges_expiry", "expires_at"),
        ForeignKeyConstraint(
            ["organization_domain_id", "organization_id"],
            ["organization_domains.id", "organization_domains.organization_id"],
            name="fk_domain_challenges_domain_org",
        ),
    )


class OwnershipEvidence(Base):
    """Metadata-only proof of DNS control or customer authorization."""

    __tablename__ = "ownership_evidence"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    organization_domain_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organization_domains.id", ondelete="CASCADE"), nullable=False
    )
    evidence_type: Mapped[str] = mapped_column(String(40), nullable=False)
    evidence_reference: Mapped[str] = mapped_column(String(320), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provenance: Mapped[dict] = mapped_column(JSONB, nullable=False)
    verification_method: Mapped[str] = mapped_column(String(24), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "evidence_type IN ('DOMAIN_CONTROL','OWNER_INVENTORY',"
            "'AUTHORIZED_CONFIRMATION','OWNER_EXCLUSION','CONFLICT')",
            name="ck_ownership_evidence_type",
        ),
        Index(
            "ix_ownership_evidence_domain",
            "organization_domain_id", "collected_at",
        ),
        ForeignKeyConstraint(
            ["organization_domain_id", "organization_id"],
            ["organization_domains.id", "organization_domains.organization_id"],
            name="fk_ownership_evidence_domain_org",
        ),
    )


class DomainVerificationAudit(Base):
    """Safe reason-code audit trail. Never contains tokens or raw TXT values."""

    __tablename__ = "domain_verification_audit"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    organization_domain_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organization_domains.id", ondelete="SET NULL")
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    outcome: Mapped[str] = mapped_column(String(40), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(40))
    detail: Mapped[dict] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        Index(
            "ix_domain_audit_org_created", "organization_id", "created_at"
        ),
        ForeignKeyConstraint(
            ["organization_domain_id", "organization_id"],
            ["organization_domains.id", "organization_domains.organization_id"],
            name="fk_domain_audit_domain_org",
        ),
    )


class UserPreference(Base):
    """Typed, user-scoped preferences (CP6.2). No organization scope in MVP."""

    __tablename__ = "user_preferences"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    preferences: Mapped[dict] = mapped_column(JSONB, nullable=False)
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AiReport(Base):
    """Evidence-grounded AI investigation report (PEEP-05C).

    Tenant-scoped AI-generated investigation report with versioned history.
    Reports are analyst-editable drafts that are never distributed automatically.
    """

    __tablename__ = "ai_reports"
    snapshot: Mapped[dict | None] = mapped_column(JSONB)

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        nullable=False
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'draft'")
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    model_id: Mapped[str | None] = mapped_column(String(128))
    model_label: Mapped[str | None] = mapped_column(String(128))
    prompt_version: Mapped[str | None] = mapped_column(String(128))
    evidence_snapshot_id: Mapped[str | None] = mapped_column(String(128))
    generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    narrative: Mapped[dict | None] = mapped_column(JSONB)
    validated_claims: Mapped[list[dict] | None] = mapped_column(JSONB)
    rejected_claims: Mapped[list[dict] | None] = mapped_column(JSONB)
    raw_tokens_in: Mapped[int | None] = mapped_column(Integer)
    raw_tokens_out: Mapped[int | None] = mapped_column(Integer)
    raw_cost_micros: Mapped[int | None] = mapped_column(BigInteger)
    cost_source: Mapped[str | None] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        Index("ix_ai_reports_org_created", "organization_id", text("created_at DESC")),
        Index("ix_ai_reports_investigation", "investigation_id"),
        CheckConstraint(
            "status IN ('draft','finalized','archived')",
            name="ck_ai_reports_status",
        ),
    )


class AiReportVersion(Base):
    """Immutable version history for AI report narratives (PEEP-05C)."""

    __tablename__ = "ai_report_versions"
    snapshot: Mapped[dict | None] = mapped_column(JSONB)

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    report_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ai_reports.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    narrative: Mapped[dict | None] = mapped_column(JSONB)
    validated_claims: Mapped[list[dict] | None] = mapped_column(JSONB)
    rejected_claims: Mapped[list[dict] | None] = mapped_column(JSONB)
    model_id: Mapped[str | None] = mapped_column(String(128))
    model_label: Mapped[str | None] = mapped_column(String(128))
    prompt_version: Mapped[str | None] = mapped_column(String(128))
    evidence_snapshot_id: Mapped[str | None] = mapped_column(String(128))
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["report_id", "organization_id"],
            ["ai_reports.id", "ai_reports.organization_id"],
            name="fk_ai_report_versions_report", ondelete="CASCADE",
        ),
        Index("ix_ai_report_versions_report_version", "report_id", "version"),
        UniqueConstraint("report_id", "version", name="uq_ai_report_versions_version"),
    )


class AiDomainAssessment(Base):
    """Durable validated explain-domain assessment (UIX-05R).

    One row per (organization, investigation, domain); regeneration upserts.
    Reopening a saved assessment never triggers a provider inference.
    """

    __tablename__ = "ai_domain_assessments"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    assessment: Mapped[dict] = mapped_column(JSONB, nullable=False)
    evidence_refs: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    evidence_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id", "investigation_id", "domain",
            name="uq_ai_domain_assessments_org_inv_domain",
        ),
        Index("ix_ai_domain_assessments_org_inv", "organization_id", "investigation_id"),
    )
