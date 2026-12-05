"""Update DB check constraints to allow Kilo provider and model."""
from __future__ import annotations

import asyncio
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import text

db_url = 'postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus'

async def main():
    engine = create_async_engine(db_url)
    async with engine.begin() as conn:
        # Drop old provider constraint and create new one allowing 'kilo'
        await conn.execute(text(
            "ALTER TABLE public.organization_ai_config "
            "DROP CONSTRAINT IF EXISTS ck_organization_ai_config_ck_org_ai_provider"
        ))
        await conn.execute(text(
            "ALTER TABLE public.organization_ai_config "
            "ADD CONSTRAINT ck_organization_ai_config_ck_org_ai_provider "
            "CHECK ((provider_id IS NULL) OR ((provider_id)::text = ANY ((ARRAY['gemini'::character varying, 'kilo'::character varying])::text[])))"
        ))
        
        # Drop old model constraint and create new one allowing nemotron
        await conn.execute(text(
            "ALTER TABLE public.organization_ai_config "
            "DROP CONSTRAINT IF EXISTS ck_organization_ai_config_ck_org_ai_model"
        ))
        await conn.execute(text(
            "ALTER TABLE public.organization_ai_config "
            "ADD CONSTRAINT ck_organization_ai_config_ck_org_ai_model "
            "CHECK ((model_id IS NULL) OR ((model_id)::text = ANY ((ARRAY['gemini-4-hydrogen'::character varying, 'gemini-3.1-flash-lite'::character varying, 'nvidia/nemotron-3.5-super-vl:free'::character varying])::text[])))"
        ))
        
        await conn.commit()
    
    await engine.dispose()
    print("DB constraints updated successfully!")

asyncio.run(main())
