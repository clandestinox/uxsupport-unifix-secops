import asyncio
import logging

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from .config import DATABASE_URL
from .models import Base

logger = logging.getLogger("secops.database")

engine = create_async_engine(DATABASE_URL, pool_size=10, max_overflow=20, pool_pre_ping=True)
SessionFactory = async_sessionmaker(engine, expire_on_commit=False)


async def get_session():
    async with SessionFactory() as session:
        yield session


async def init_db(retries=8, wait=4):
    for i in range(1, retries + 1):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            logger.info("init_db OK: esquema verificado")
            return
        except Exception as e:
            logger.warning(f"init_db intento {i}/{retries} fallo: {e}")
            await asyncio.sleep(wait)
    raise RuntimeError("init_db: no se pudo conectar a PostgreSQL")
