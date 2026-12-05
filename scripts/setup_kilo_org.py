"""Set up org AI config with Kilo BYOK credentials for the live demo."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Set up keyring env vars before importing CredentialCrypto
os.environ["PROTEUS_ORG_AI_KEYS"] = json.dumps({
    "kilo-demo-key-1": "tTbxiyfe1RQuVIR/UsYjIIvC8in3cuMpa+qCLFGGps0="
})
os.environ["PROTEUS_ORG_AI_ACTIVE_KEY_ID"] = "kilo-demo-key-1"

from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import text
from core.org_ai.crypto import CredentialCrypto

DB_URL = "postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"

# Use an existing org and user
ORG_ID = uuid.UUID("4779b6c2-f1ec-44a2-b5d6-caa28ed8fea0")
USER_ID = uuid.UUID("9f2ed4ef-35fc-4cd2-96ab-89992713dbca")

# KILO_API_KEY from environment
KILO_API_KEY = os.environ.get("KILO_API_KEY", "")
if not KILO_API_KEY:
    print("ERROR: KILO_API_KEY not set in environment")
    sys.exit(1)


async def main():
    crypto = CredentialCrypto.from_env()
    
    nonce, ciphertext, key_id = crypto.encrypt(
        organization_id=ORG_ID,
        provider_id="kilo",
        credential_ref="kilo-cred-1",
        plaintext=KILO_API_KEY,
    )
    
    engine = create_async_engine(DB_URL)
    async with engine.begin() as conn:
        # Check if org AI config already exists
        result = await conn.execute(
            text("SELECT organization_id FROM public.organization_ai_config WHERE organization_id = :org"),
            {"org": str(ORG_ID)}
        )
        existing = result.fetchone()
        
        if existing:
            print(f"Org AI config already exists for {ORG_ID}, updating...")
            await conn.execute(
                text("""
                    UPDATE public.organization_ai_config
                    SET mode = 'BYOK',
                        provider_id = 'kilo',
                        model_id = 'nvidia/nemotron-3.5-super-vl:free',
                        credential_ref = 'kilo-cred-1',
                        credential_status = 'ACTIVE',
                        credential_key_id = :key_id,
                        credential_nonce = :nonce,
                        credential_ciphertext = :ciphertext,
                        external_ai_authorized = true,
                        version = version + 1,
                        updated_by_user_id = :user_id,
                        updated_at = now(),
                        credential_rotated_at = now()
                    WHERE organization_id = :org
                """),
                {
                    "org": str(ORG_ID),
                    "user_id": str(USER_ID),
                    "key_id": key_id,
                    "nonce": nonce,
                    "ciphertext": ciphertext,
                }
            )
        else:
            print(f"Creating org AI config for {ORG_ID}...")
            config_id = uuid.uuid4()
            await conn.execute(
                text("""
                    INSERT INTO public.organization_ai_config
                    (id, organization_id, mode, provider_id, model_id, credential_ref,
                     credential_status, credential_key_id, credential_nonce,
                     credential_ciphertext, external_ai_authorized, version,
                     created_by_user_id, updated_by_user_id, created_at, updated_at,
                     credential_created_at)
                    VALUES (:id, :org, 'BYOK', 'kilo', 'nvidia/nemotron-3.5-super-vl:free',
                            'kilo-cred-1', 'ACTIVE', :key_id, :nonce,
                            :ciphertext, true, 1, :user_id, :user_id, now(), now(), now())
                """),
                {
                    "id": str(config_id),
                    "org": str(ORG_ID),
                    "key_id": key_id,
                    "nonce": nonce,
                    "ciphertext": ciphertext,
                    "user_id": str(USER_ID),
                }
            )
        
        await conn.commit()
    
    await engine.dispose()
    print("Org AI config set up successfully!")
    print(f"Org: {ORG_ID}")
    print(f"User: {USER_ID}")
    print(f"Provider: kilo")
    print(f"Model: nvidia/nemotron-3.5-super-vl:free")


asyncio.run(main())
