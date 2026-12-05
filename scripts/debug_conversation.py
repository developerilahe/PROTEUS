"""Direct test of conversation engine through the actual gateway path."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["PROTEUS_ORG_AI_KEYS"] = json.dumps({
    "kilo-demo-key-1": "tTbxiyfe1RQuVIR/UsYjIIvC8in3cuMpa+qCLFGGps0="
})
os.environ["PROTEUS_ORG_AI_ACTIVE_KEY_ID"] = "kilo-demo-key-1"

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from core.org_ai.crypto import CredentialCrypto
from core.ai_conversation import (
    build_empty_conversation,
    build_conversation_context,
    run_conversation_turn,
)
from core.ai_provider import AIGateway, InMemoryQuota
from core.ai_investigation import build_package, ControlledProvider, GatewayDeniedError
from persistence.ai_conversation_store import AiConversationStore
from persistence.org_ai_store import OrgAiStore
from core.org_ai.resolver import OrgAiResolver

DB_URL = "postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"
ORG_ID = uuid.UUID("e472aa97-26b9-4aa8-bed5-8ad366bf83f6")
USER_ID = uuid.UUID("1749b3f3-d86d-49a5-9be7-9f0400f5b062")
SCAN_ID = uuid.UUID("ca13df39-b717-4830-b81a-221b886b27f4")


async def main():
    engine = create_async_engine(DB_URL)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    
    async with session_factory() as session:
        async with session.begin():
            # Load scan findings to build evidence context
            result = await session.execute(
                text("SELECT payload FROM public.scan_findings WHERE scan_id = :scan_id ORDER BY position"),
                {"scan_id": str(SCAN_ID)}
            )
            findings = result.fetchall()
            print(f"Loaded {len(findings)} findings")
            
            evidence_items = []
            for row in findings:
                payload = row[0]
                if isinstance(payload, str):
                    payload = json.loads(payload)
                for obs in payload.get("evidence_observations", []):
                    evidence_items.append({
                        "evidence_id": obs.get("observation_id"),
                        "section": obs.get("evidence_type"),
                        "state": obs.get("status"),
                        "facts": json.loads(obs.get("value", "{}")) if obs.get("value") else {},
                        "observed_at": obs.get("observed_at"),
                        "source": obs.get("upstream_source"),
                    })
            
            print(f"Extracted {len(evidence_items)} evidence items")
            for ei in evidence_items:
                print(f"  {ei['evidence_id']}: {ei['section']} / {ei['state']}")
            
            # Build package
            package = build_package(
                tenant_id=str(ORG_ID),
                investigation_id=str(SCAN_ID),
                domain="acme-updates.example.test",
                monitored_brand="acme",
                evidence=evidence_items,
                untrusted_content=[],
            )
            
            # Build context
            context = build_conversation_context(
                investigation_id=str(SCAN_ID),
                domain="acme-updates.example.test",
                monitored_brand="acme",
                evidence=evidence_items,
                conversation_history=(),
                max_history_turns=6,
            )
            context["package"] = package
            
            # Set up gateway with ControlledProvider
            crypto = CredentialCrypto.from_env()
            resolver = OrgAiResolver(
                store=OrgAiStore(session),
                crypto=crypto,
            )
            
            resolved = await resolver.resolve(
                ORG_ID, db=session, actor_id=USER_ID,
            )
            print(f"Resolver: {resolved.safe_metadata()}")
            
            gateway = AIGateway(
                provider=None,
                org_ai_resolver=resolver,
                quota=InMemoryQuota(),
            )
            
            # Test run_conversation_turn
            conv = build_empty_conversation(
                investigation_id=str(SCAN_ID),
                tenant_id=str(ORG_ID),
                actor_id=str(USER_ID),
            )
            
            try:
                result = await run_conversation_turn(
                    conversation=conv,
                    question="Why was this domain flagged?",
                    context=context,
                    gateway=gateway,
                    actor_id=USER_ID,
                    org_ai_db=session,
                )
                print(f"\nSUCCESS! Outcome: {result.result.outcome}")
                print(f"Answer: {result.turn.text[:200]}...")
                print(f"Evidence IDs: {result.turn.evidence_ids}")
                print(f"Validated: {result.turn.validated}")
            except GatewayDeniedError as exc:
                print(f"\nGATEWAY DENIED: {exc.reason}")
            except Exception as exc:
                print(f"\nERROR: {type(exc).__name__}: {exc}")
    
    await engine.dispose()


asyncio.run(main())
