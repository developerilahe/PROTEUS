"""Tenant-bound transactional outbox. The caller owns the transaction."""
from __future__ import annotations

import hashlib
import json
import uuid

from sqlalchemy import text

from core.integrations.events import EVENT_TYPES
from core.integrations.protocol import DeliveryPolicyError, destination, retry_delay
from core.org_ai.crypto import CredentialCrypto
from core.reporting.formats import canonical
from persistence.org_ai_store import OrgAiStore

SAFE_CONFIG = ("id", "kind", "destination", "event_types", "enabled", "authorized",
               "version", "created_at", "updated_at", "deleted_at")


class IntegrationStore:
    def __init__(self, session, org, actor=None):
        self.db = session
        self.org = uuid.UUID(str(org))
        self.actor = uuid.UUID(str(actor)) if actor else None

    async def bind(self, *, admin=False):
        await OrgAiStore._bind(self.db, self.org, self.actor)
        role = await OrgAiStore(self.db).active_role(self.db, self.org, self.actor)
        active = await self.db.scalar(text("SELECT 1 FROM organizations WHERE id=:org AND status='active'"),
                                      {"org": self.org})
        if not active or role not in (("owner", "admin") if admin else ("owner", "admin", "member", "viewer")):
            raise DeliveryPolicyError("membership_denied")
        return role

    async def _audit(self, integration_id, action):
        await self.db.execute(text(
            "INSERT INTO integration_audit(organization_id,integration_id,actor_id,action) "
            "VALUES(:org,:id,:actor,:action)"),
            {"org": self.org, "id": integration_id, "actor": self.actor, "action": action})

    async def list(self):
        await self.bind()
        rows = (await self.db.execute(text(
            "SELECT * FROM organization_integrations WHERE organization_id=:org "
            "AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 100"),
            {"org": self.org})).mappings().all()
        return [self._safe(row) for row in rows]

    @staticmethod
    def _safe(row):
        return {**{key: row[key] for key in SAFE_CONFIG},
                "credential_configured": row["ciphertext"] is not None}

    async def create(self, kind, target, event_types):
        await self.bind(admin=True)
        if kind not in ("webhook", "siem", "smtp") or not event_types or not set(event_types) <= EVENT_TYPES:
            raise DeliveryPolicyError("invalid_integration")
        if kind != "smtp":
            destination(target)
        else:
            from core.integrations.smtp import validate_recipient
            validate_recipient(target)
        count = await self.db.scalar(text("SELECT count(*) FROM organization_integrations "
                                         "WHERE organization_id=:org AND deleted_at IS NULL"),
                                     {"org": self.org})
        if count >= 20:
            raise DeliveryPolicyError("integration_limit")
        row = (await self.db.execute(text(
            "INSERT INTO organization_integrations(organization_id,kind,destination,event_types) "
            "VALUES(:org,:kind,:destination,CAST(:events AS jsonb)) RETURNING *"),
            {"org": self.org, "kind": kind, "destination": target,
             "events": json.dumps(sorted(set(event_types)))})).mappings().one()
        await self._audit(row["id"], "created_disabled")
        return self._safe(row)

    async def _config(self, integration_id, version=None):
        await self.bind(admin=True)
        row = (await self.db.execute(text(
            "SELECT * FROM organization_integrations WHERE id=:id AND organization_id=:org "
            "AND deleted_at IS NULL FOR UPDATE"),
            {"id": uuid.UUID(str(integration_id)), "org": self.org})).mappings().first()
        if row is None or (version is not None and row["version"] != version):
            raise DeliveryPolicyError("missing_or_stale_integration")
        return row

    async def _cancel_pending(self, integration_id):
        await self.db.execute(text(
            "UPDATE notification_deliveries SET state='cancelled',lease_until=NULL,"
            "fence=fence+1,last_code='integration_changed',updated_at=now() "
            "WHERE organization_id=:org AND integration_id=:id "
            "AND state IN ('pending','claimed','retry_scheduled')"),
            {"org": self.org, "id": integration_id})

    async def configure(self, integration_id, *, version, enabled, authorized, event_types=None):
        row = await self._config(integration_id, version)
        if enabled and (not authorized or row["ciphertext"] is None):
            raise DeliveryPolicyError("activation_requires_authorization_and_credential")
        events = event_types if event_types is not None else row["event_types"]
        if not events or not set(events) <= EVENT_TYPES:
            raise DeliveryPolicyError("invalid_event_types")
        await self.db.execute(text(
            "UPDATE organization_integrations SET enabled=:enabled,authorized=:authorized,"
            "authorized_by=:actor,version=version+1,event_types=CAST(:events AS jsonb),updated_at=now() "
            "WHERE id=:id AND organization_id=:org"),
            {"org": self.org, "id": row["id"], "enabled": enabled, "authorized": authorized,
             "actor": self.actor if authorized else None, "events": json.dumps(sorted(set(events)))})
        await self._cancel_pending(row["id"])
        await self._audit(row["id"], "settings_updated")

    async def replace_secret(self, integration_id, *, version, secret):
        row = await self._config(integration_id, version)
        if not 32 <= len(secret.encode()) <= 4096 or secret != secret.strip():
            raise DeliveryPolicyError("invalid_secret")
        ref = uuid.uuid4()
        nonce, cipher, key_id = CredentialCrypto.from_env().encrypt(
            organization_id=self.org, provider_id=f"integration:{row['kind']}:{row['id']}",
            credential_ref=str(ref), plaintext=secret)
        await self.db.execute(text(
            "UPDATE organization_integrations SET credential_ref=:ref,nonce=:nonce,"
            "ciphertext=:cipher,key_id=:key,version=version+1,updated_at=now() "
            "WHERE id=:id AND organization_id=:org"),
            {"org": self.org, "id": row["id"], "ref": ref, "nonce": nonce,
             "cipher": cipher, "key": key_id})
        await self._cancel_pending(row["id"])
        await self._audit(row["id"], "secret_replaced")

    async def revoke(self, integration_id, *, version, delete=False):
        row = await self._config(integration_id, version)
        await self.db.execute(text(
            "UPDATE organization_integrations SET enabled=false,authorized=false,nonce=NULL,"
            "ciphertext=NULL,key_id=NULL,version=version+1,updated_at=now(),"
            "deleted_at=CASE WHEN :deleted THEN now() ELSE deleted_at END "
            "WHERE id=:id AND organization_id=:org"),
            {"id": row["id"], "org": self.org, "deleted": delete})
        await self._cancel_pending(row["id"])
        await self._audit(row["id"], "deleted" if delete else "credential_revoked")

    async def enqueue(self, event, *, source_kind, source_id, evidence_refs):
        # Also used inside a monitoring transaction already bound to its tenant.
        if str(event["organization_id"]) != str(self.org) or event["event_type"] not in EVENT_TYPES:
            raise DeliveryPolicyError("invalid_event_scope")
        data = canonical(event)
        eid = uuid.UUID(event["event_id"])
        await OrgAiStore._bind(self.db, self.org, self.actor)
        inserted = await self.db.scalar(text(
            "INSERT INTO security_events(id,organization_id,event_type,version,source_kind,"
            "source_id,evidence_refs,payload,payload_hash) VALUES(:id,:org,:type,:version,"
            ":kind,:source,CAST(:refs AS jsonb),CAST(:body AS jsonb),:hash) "
            "ON CONFLICT DO NOTHING RETURNING id"),
            {"id": eid, "org": self.org, "type": event["event_type"], "version": event["version"],
             "kind": source_kind, "source": source_id, "refs": json.dumps(evidence_refs),
             "body": data.decode(), "hash": hashlib.sha256(data).hexdigest()})
        if inserted is None:
            existing = await self.db.scalar(text("SELECT payload_hash FROM security_events "
                                                "WHERE id=:id AND organization_id=:org"),
                                            {"id": eid, "org": self.org})
            if existing != hashlib.sha256(data).hexdigest():
                raise DeliveryPolicyError("event_identity_conflict")
        await self.db.execute(text(
            "INSERT INTO notification_deliveries(organization_id,event_id,integration_id,integration_version) "
            "SELECT :org,:event,id,version FROM organization_integrations "
            "WHERE organization_id=:org AND enabled AND authorized AND deleted_at IS NULL "
            "AND ciphertext IS NOT NULL AND event_types @> CAST(:types AS jsonb) "
            "ON CONFLICT DO NOTHING"),
            {"org": self.org, "event": eid, "types": json.dumps([event["event_type"]])})
        return str(eid)

    async def claim(self):
        await self.bind(admin=True)
        await self.db.execute(text(
            "UPDATE notification_deliveries SET state='terminal_failure',lease_until=NULL,"
            "last_code='attempts_exhausted',updated_at=now() WHERE organization_id=:org "
            "AND state='claimed' AND lease_until<=now() AND attempt>=8"), {"org": self.org})
        row = (await self.db.execute(text(
            "WITH candidate AS (SELECT id FROM notification_deliveries WHERE organization_id=:org "
            "AND attempt<8 AND ((state IN ('pending','retry_scheduled') AND available_at<=now()) "
            "OR (state='claimed' AND lease_until<=now())) "
            "ORDER BY available_at,created_at FOR UPDATE SKIP LOCKED LIMIT 1) "
            "UPDATE notification_deliveries d SET state='claimed',attempt=attempt+1,fence=fence+1,"
            "lease_until=now()+interval '60 seconds',updated_at=now() FROM candidate c "
            "WHERE d.id=c.id AND d.organization_id=:org RETURNING d.*"),
            {"org": self.org})).mappings().first()
        return dict(row) if row else None

    async def finish(self, delivery_id, fence, *, status=None, blocked=False, code=None):
        await self.bind(admin=True)
        job = (await self.db.execute(text(
            "SELECT * FROM notification_deliveries WHERE id=:id AND organization_id=:org "
            "AND state='claimed' AND fence=:fence AND lease_until>clock_timestamp() FOR UPDATE"),
            {"id": delivery_id, "org": self.org, "fence": fence})).mappings().first()
        if not job:
            raise DeliveryPolicyError("stale_delivery_claim")
        if blocked:
            state, safe_code = "policy_blocked", "policy_blocked"
        elif status is not None and 200 <= status < 300:
            state, safe_code = "acknowledged", "http_accepted"
        elif job["attempt"] >= 8 or (status is not None and status not in (408, 429) and status < 500):
            state, safe_code = "terminal_failure", "receiver_rejected"
        else:
            state, safe_code = "retry_scheduled", "temporary_delivery_failure"
        delay = retry_delay(job["attempt"]) if state == "retry_scheduled" else 0
        await self.db.execute(text(
            "INSERT INTO notification_attempts(organization_id,delivery_id,fence,attempt,outcome,http_status) "
            "VALUES(:org,:id,:fence,:attempt,:outcome,:status)"),
            {"org": self.org, "id": delivery_id, "fence": fence, "attempt": job["attempt"],
             "outcome": safe_code, "status": status})
        await self.db.execute(text(
            "UPDATE notification_deliveries SET state=:state,lease_until=NULL,last_code=:code,"
            "available_at=now()+(:delay * interval '1 second'),updated_at=now() "
            "WHERE id=:id AND organization_id=:org AND fence=:fence"),
            {"org": self.org, "id": delivery_id, "fence": fence, "state": state,
             "code": safe_code, "delay": delay})

    async def history(self):
        await self.bind()
        return [dict(row) for row in (await self.db.execute(text(
            "SELECT id,event_id,integration_id,state,attempt,fence,available_at,last_code,created_at,updated_at "
            "FROM notification_deliveries WHERE organization_id=:org ORDER BY created_at DESC LIMIT 100"),
            {"org": self.org})).mappings()]

    async def retry(self, delivery_id):
        await self.bind(admin=True)
        result = await self.db.execute(text(
            "UPDATE notification_deliveries SET state='pending',available_at=now(),"
            "last_code='authorized_retry',updated_at=now() WHERE id=:id AND organization_id=:org "
            "AND attempt<8 AND state IN ('retry_scheduled','terminal_failure')"),
            {"id": delivery_id, "org": self.org})
        if result.rowcount != 1:
            raise DeliveryPolicyError("delivery_not_retryable")
