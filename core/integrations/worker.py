"""One bounded delivery per invocation; schedule this command as a separate worker."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from core.integrations.protocol import DeliveryPolicyError
from core.integrations.transport import send_webhook
from core.org_ai.config import OrgAiConfigError
from core.org_ai.crypto import CredentialCrypto
from core.reporting.formats import canonical
from core.reporting.service import evidence_by_refs, load_report
from persistence.integration_store import IntegrationStore
from persistence.org_ai_store import OrgAiStore


async def run_once(sessions, org, actor) -> bool:
    org, actor = uuid.UUID(str(org)), uuid.UUID(str(actor))
    async with sessions() as db:
        store = IntegrationStore(db, org, actor)
        job = await store.claim()
        await db.commit()
    if not job:
        return False
    async with sessions() as db:
        store = IntegrationStore(db, org, actor)
        await store.bind(admin=True)
        # Config first, then job: identical lock order to revocation, avoiding
        # deadlock. Hold the locks through bounded transport and acknowledgement.
        config = (await db.execute(text(
            "SELECT * FROM organization_integrations WHERE organization_id=:org AND id=:id FOR UPDATE"),
            {"org": org, "id": job["integration_id"]})).mappings().one()
        current = (await db.execute(text(
            "SELECT * FROM notification_deliveries WHERE organization_id=:org AND id=:id "
            "AND state='claimed' AND fence=:fence AND lease_until>clock_timestamp() FOR UPDATE"),
            {"org": org, "id": job["id"], "fence": job["fence"]})).mappings().first()
        if not current:
            return True
        status, blocked = None, False
        try:
            role = await OrgAiStore(db).active_role(db, org, config["authorized_by"])
            if (not config["enabled"] or not config["authorized"] or config["deleted_at"]
                    or not config["ciphertext"] or config["version"] != job["integration_version"]
                    or role not in ("owner", "admin")):
                raise DeliveryPolicyError("integration_no_longer_authorized")
            event = (await db.execute(text(
                "SELECT * FROM security_events WHERE organization_id=:org AND id=:id"),
                {"org": org, "id": job["event_id"]})).mappings().one()
            if event["event_type"] not in config["event_types"]:
                raise DeliveryPolicyError("subscription_revoked")
            await evidence_by_refs(db, org, event["evidence_refs"], lock=True)
            report = await load_report(db, org, actor, event["source_kind"], event["source_id"])
            payload = event["payload"]
            if report["input_digest"] != payload.get("report_digest"):
                raise DeliveryPolicyError("source_changed")
            body = canonical(payload)
            if hashlib.sha256(body).hexdigest() != event["payload_hash"]:
                raise DeliveryPolicyError("event_integrity_failure")
            secret = CredentialCrypto.from_env().decrypt(
                organization_id=org, provider_id=f"integration:{config['kind']}:{config['id']}",
                credential_ref=str(config["credential_ref"]), nonce=config["nonce"],
                ciphertext=config["ciphertext"], key_id=config["key_id"])
            if config["kind"] == "smtp":
                from core.integrations.smtp import send_email
                status = await asyncio.to_thread(send_email, config["destination"], body,
                                                secret, str(job["id"]))
            else:
                status = await asyncio.to_thread(send_webhook, config["destination"], body,
                                                secret.encode(), str(job["id"]))
        except (DeliveryPolicyError, OrgAiConfigError, ValueError):
            blocked = True
        except (OSError, TimeoutError):
            status = None
        await store.finish(job["id"], job["fence"], status=status, blocked=blocked)
        await db.commit()
    return True


async def _main(org, actor):
    # Explicit application URL only; never load a developer .env or migrate.
    url = os.environ.get("PROTEUS_DATABASE_URL")
    if not url:
        raise SystemExit("PROTEUS_DATABASE_URL required")
    engine = create_async_engine(url, pool_pre_ping=True)
    try:
        return await run_once(async_sessionmaker(engine, expire_on_commit=False), org, actor)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--organization", type=uuid.UUID, required=True)
    parser.add_argument("--actor", type=uuid.UUID, required=True)
    args = parser.parse_args()
    asyncio.run(_main(args.organization, args.actor))
