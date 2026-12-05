"""Debug org AI resolution for the live demo."""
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

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from core.org_ai.resolver import OrgAiResolver, OrgAiDenied
from persistence.org_ai_store import OrgAiStore
from core.org_ai.crypto import CredentialCrypto

DB_URL = "postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"
ORG_ID = uuid.UUID("e472aa97-26b9-4aa8-bed5-8ad366bf83f6")
USER_ID = uuid.UUID("1749b3f3-d86d-49a5-9be7-9f0400f5b062")


async def main():
    engine = create_async_engine(DB_URL)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    
    async with session_factory() as session:
        async with session.begin():
            crypto = CredentialCrypto.from_env()
            print(f"Crypto key IDs: {crypto.active_key_id}")
            
            store = OrgAiStore(session)
            resolver = OrgAiResolver(store=store, crypto=crypto)
            
            try:
                resolved = await resolver.resolve(
                    ORG_ID, db=session, actor_id=USER_ID,
                )
                print(f"Resolved: {resolved.safe_metadata()}")
                print(f"Credential: {'present' if resolved.credential else 'NONE'}")
            except OrgAiDenied as exc:
                print(f"OrgAiDenied: {exc.reason}")
            except Exception as exc:
                print(f"Other error: {type(exc).__name__}: {exc}")
    
    await engine.dispose()


asyncio.run(main())
