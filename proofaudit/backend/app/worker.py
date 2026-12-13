"""Воркер аудита: забирает id из Redis, гоняет Z3-ядро и строит два отчёта, пишет в Postgres.

Отчёт 1 (детерминированный) строится сразу после ядра. Отчёт 2 (аналитика Claude) идёт
фоновой задачей, чтобы долгий запрос к Claude API не задерживал следующие аудиты в очереди.

Запуск: `python -m app.worker` (в docker-compose это сервис `worker`).
"""

import asyncio
import logging
import signal
import uuid
from datetime import UTC, datetime
from typing import Any

from app import jobs
from app.config import settings
from app.db import create_tables
from app.integration import Skip
from app.pipeline import ComponentError, InputError, run_analysis, run_audit, run_report

log = logging.getLogger("proofaudit.worker")
SWEEP_EVERY_S = 30
_analysis_slots = asyncio.Semaphore(settings.analysis_concurrency)
_background: set[asyncio.Task[None]] = set()


async def analyze(
    audit_id: uuid.UUID,
    result: dict[str, Any],
    report: dict[str, Any] | None,
    model: dict[str, Any],
    policies: list[dict[str, Any]],
) -> None:
    """Отчёт 2. Любая ошибка пишется в analysis_error, аудит и отчёт 1 не страдают."""
    async with _analysis_slots:
        try:
            analysis = await run_analysis(result, report, model, policies)
            await jobs.finish(
                audit_id, analysis=analysis, analysis_status="done", analysis_error=None
            )
            log.info(
                "audit %s: analysis done, consistency ok=%s",
                audit_id,
                analysis["consistency"]["ok"],
            )
        except Skip as e:
            await jobs.finish(audit_id, analysis_status="skipped", analysis_error=str(e))
        except Exception as e:
            log.warning("audit %s: analysis failed: %s", audit_id, e)
            try:
                await jobs.finish(audit_id, analysis_status="failed", analysis_error=str(e))
            except Exception:
                log.exception("audit %s: cannot save analysis error", audit_id)


async def process(audit_id: uuid.UUID) -> None:
    audit = await jobs.claim(audit_id)
    if audit is None:
        return  # дубликат или уже обработан
    log.info("audit %s: start (attempt %s)", audit_id, audit.attempts)
    try:
        result = await run_audit(audit.model, audit.zones, audit.policies)
    except (ComponentError, InputError) as e:
        log.warning("audit %s failed: %s", audit_id, e)
        await jobs.finish(
            audit_id,
            status="failed",
            error=str(e),
            error_code="invalid_input" if isinstance(e, InputError) else "component_failed",
            report_status="skipped",
            analysis_status="skipped",
            finished_at=datetime.now(UTC),
        )
        return
    await jobs.finish(
        audit_id,
        status="done",
        result={k: result[k] for k in ("verdicts", "summary", "graph")},
        summary=result["summary"],
        duration_ms=result["duration_ms"],
        finished_at=datetime.now(UTC),
    )
    log.info("audit %s: done %s in %s ms", audit_id, result["summary"], result["duration_ms"])
    report = None
    if settings.auto_report:
        try:
            report = await run_report(result, audit.model, audit.policies)
            await jobs.finish(audit_id, report=report, report_status="done")
        except (ComponentError, InputError) as e:
            log.warning("audit %s: report failed: %s", audit_id, e)
            await jobs.finish(audit_id, report_status="failed", report_error=str(e))
    if settings.auto_analysis:
        task = asyncio.create_task(analyze(audit_id, result, report, audit.model, audit.policies))
        _background.add(task)
        task.add_done_callback(_background.discard)


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    await create_tables()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    requeued = await jobs.sweep()
    log.info("worker ready, requeued %s pending audits", requeued)
    last_sweep = loop.time()
    r = jobs.redis()
    while not stop.is_set():
        try:
            item = await r.blpop([jobs.QUEUE_KEY], timeout=2)
            if item is not None:
                try:
                    audit_id = uuid.UUID(str(item[1]))
                except ValueError:
                    log.warning("bad job id in queue: %r", item[1])
                    continue
                await process(audit_id)
            if loop.time() - last_sweep > SWEEP_EVERY_S:
                await jobs.sweep()
                last_sweep = loop.time()
        except Exception:  # Redis/Postgres моргнул: не падаем, пробуем снова
            log.exception("worker loop error, retry in 2s")
            await asyncio.sleep(2)
    if _background:  # дать фоновой аналитике шанс дописаться
        await asyncio.wait(_background, timeout=10)
    log.info("worker stopped")


if __name__ == "__main__":
    asyncio.run(main())
