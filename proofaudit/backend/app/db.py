from collections.abc import AsyncIterator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.config import settings

engine = create_async_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def get_session() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session


MIGRATIONS = (
    "ALTER TABLE audits ADD COLUMN IF NOT EXISTS error_code VARCHAR(32)",
    "ALTER TABLE audits ADD COLUMN IF NOT EXISTS analysis_status VARCHAR(16) NOT NULL DEFAULT 'skipped'",
    "ALTER TABLE audits ADD COLUMN IF NOT EXISTS analysis JSONB",
    "ALTER TABLE audits ADD COLUMN IF NOT EXISTS analysis_error TEXT",
)


async def create_tables() -> None:
    from app import models  # noqa: F401  (регистрирует таблицы)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # create_all не добавляет колонки в существующую таблицу: мини-миграции для старых томов
        for ddl in MIGRATIONS:
            await conn.execute(text(ddl))
