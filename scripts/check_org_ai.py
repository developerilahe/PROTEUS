import asyncio
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import text

db_url = 'postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus'

async def check():
    engine = create_async_engine(db_url)
    async with engine.connect() as conn:
        result = await conn.execute(text(
            "SELECT organization_id, mode, provider_id, model_id, credential_status, external_ai_authorized FROM public.organization_ai_config"
        ))
        for row in result.fetchall():
            print(f'org={row[0]} mode={row[1]} provider={row[2]} model={row[3]} status={row[4]} authorized={row[5]}')
    
    await engine.dispose()

asyncio.run(check())
