import asyncio
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import text

db_url = 'postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus'

async def check():
    engine = create_async_engine(db_url)
    async with engine.connect() as conn:
        # Check provider_id constraint
        result = await conn.execute(text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname LIKE '%org_ai_provider%'"
        ))
        for row in result.fetchall():
            print('Provider constraint:', row[0])
        
        # Check model_id constraint
        result = await conn.execute(text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname LIKE '%org_ai_model%'"
        ))
        for row in result.fetchall():
            print('Model constraint:', row[0])
    
    await engine.dispose()

asyncio.run(check())
