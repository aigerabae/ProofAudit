"""Очередь задач аудита: PostgreSQL — источник правды, Redis — транспорт.

Почему так:
* Строка в таблице audits создаётся ДО постановки в очередь, поэтому задача не теряется,
  даже если Redis перезапустился: воркер раз в 30 секунд переотправляет зависшие `queued`.
* Захват задачи — атомарный UPDATE ... WHERE status='queued'. Дубликат id в Redis
  (после переотправки) безвреден: второй воркер просто не сможет его захватить.
* Задача, упавшая вместе с воркером (`running` дольше job_stale_after_s), возвращается
  в очередь; после job_max_attempts попыток помечается failed с понятной ошибкой.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import select, update

from app.config import settings
from app.db import SessionLocal
from app.models import Audit

QUEUE_KEY = "proofaudit:audit-queue"

_redis: Redis | None = None


def redis() -> Redis:
    global _redis
    if _redis is None:
        _redis = Redis.from_url(settings.redis_url, decode_responses=True)
    return _redis


async def enqueue(payload: dict[str, Any], source: str | None) -> uuid.UUID:
    async with SessionLocal() as s:
        audit = Audit(
            status="queued",
            source=source,
            model=payload["model"],
            zones=payload["zones"],
            policies=payload["policies"],
            report_status="pending" if settings.auto_report else "skipped",
            analysis_status="pending" if settings.auto_analysis else "skipped",
        )
        s.add(audit)
        await s.commit()
        audit_id = audit.id
    await redis().rpush(QUEUE_KEY, str(audit_id))
    return audit_id


async def claim(audit_id: uuid.UUID) -> Audit | None:
    """Атомарно забрать задачу себе. None — уже взята или не существует."""
    async with SessionLocal() as s:
        row = (
            await s.execute(
                update(Audit)
                .where(Audit.id == audit_id, Audit.status == "queued")
                .values(
                    status="running",
                    attempts=Audit.attempts + 1,
                    started_at=datetime.now(UTC),
                )
                .returning(Audit)
            )
        ).scalar_one_or_none()
        await s.commit()
        return row


async def finish(audit_id: uuid.UUID, **values: Any) -> None:
    async with SessionLocal() as s:
        await s.execute(update(Audit).where(Audit.id == audit_id).values(**values))
        await s.commit()


async def sweep() -> int:
    """Переотправить потерянные задачи. Возвращает, сколько id снова положено в Redis."""
    now = datetime.now(UTC)
    requeue: list[uuid.UUID] = []
    async with SessionLocal() as s:
        stale = now - timedelta(seconds=settings.job_stale_after_s)
        # 1) упавшие посреди работы
        hung = (
            await s.execute(
                select(Audit).where(Audit.status == "running", Audit.started_at < stale)
            )
        ).scalars()
        for a in hung:
            if a.attempts >= settings.job_max_attempts:
                a.status = "failed"
                a.error = f"Аудит не завершился за {settings.job_max_attempts} попытки"
                a.finished_at = now
            else:
                a.status = "queued"
                requeue.append(a.id)
        # 2) стоят в очереди дольше 30 секунд (например, Redis перезапускался)
        lost = await s.execute(
            select(Audit.id).where(
                Audit.status == "queued", Audit.created_at < now - timedelta(seconds=30)
            )
        )
        requeue += list(lost.scalars())
        # 3) аналитика Claude, прерванная перезапуском воркера
        cut = now - timedelta(seconds=settings.analysis_stale_after_s)
        await s.execute(
            update(Audit)
            .where(
                Audit.status == "done",
                Audit.analysis_status == "pending",
                Audit.finished_at < cut,
            )
            .values(
                analysis_status="failed",
                analysis_error="Аналитика прервана (воркер перезапускался). "
                "Запустите заново: POST /api/audits/{id}/analysis",
            )
        )
        await s.commit()
    for audit_id in dict.fromkeys(requeue):
        await redis().rpush(QUEUE_KEY, str(audit_id))
    return len(requeue)
