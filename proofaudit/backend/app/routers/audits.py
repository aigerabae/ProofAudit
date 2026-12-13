"""Аудит через очередь, история аудитов и два отчёта (input-spec.md, разделы 8, 10, 11).

Отчёт 1 — детерминированный, только из данных ядра: GET /api/audits/{id}/report.
Отчёт 2 — выводы и аналитика Claude, сверенные с ядром: GET /api/audits/{id}/analysis.
Оба сразу для сайта: GET /api/audits/{id}/reports.
"""

import asyncio
import time
import uuid
from typing import Any

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

from app import jobs
from app.config import settings
from app.db import SessionLocal
from app.errors import error_body
from app.integration import Skip
from app.models import Audit
from app.pipeline import VERDICTS, InputError, run_analysis, run_report, summarize
from app.schemas import AuditRequest, ReportRequest

router = APIRouter(prefix="/api", tags=["audits"])


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def _short(a: Audit) -> dict[str, Any]:
    return {
        "audit_id": str(a.id),
        "status": a.status,
        "created_at": _iso(a.created_at),
        "finished_at": _iso(a.finished_at),
        "source": a.source,
        "summary": a.summary,
        "duration_ms": a.duration_ms,
        "policies": len(a.policies or []),
        "workloads": len((a.model or {}).get("workloads", [])),
        "report_status": a.report_status,
        "analysis_status": a.analysis_status,
        "error": a.error,
        "error_code": a.error_code,
    }


def _full(a: Audit) -> dict[str, Any]:
    return {
        **_short(a),
        **(a.result or {}),  # verdicts, summary, graph — формат раздела 10
        "attempts": a.attempts,
        "model": a.model,
        "zones": a.zones,
        "policies": a.policies,
        "report": a.report,
        "report_error": a.report_error,
        "analysis": a.analysis,
        "analysis_error": a.analysis_error,
    }


def _links(a: Audit) -> dict[str, str]:
    return {
        "report": f"/api/audits/{a.id}/report",
        "analysis": f"/api/audits/{a.id}/analysis",
        "reports": f"/api/audits/{a.id}/reports",
    }


def _uuid(audit_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(audit_id)
    except ValueError:
        raise InputError(f"audit_id «{audit_id}» имеет неверный формат") from None


async def _get(audit_id: uuid.UUID) -> Audit | None:
    async with SessionLocal() as s:
        return await s.get(Audit, audit_id)


def _not_found(audit_id: Any) -> JSONResponse:
    return JSONResponse(error_body("not_found", f"Аудит {audit_id} не найден"), status_code=404)


def _audit_response(a: Audit) -> JSONResponse:
    if a.status == "done":
        body = {"audit_id": str(a.id), "status": a.status, **(a.result or {})}
        body.update(
            duration_ms=a.duration_ms,
            report_status=a.report_status,
            analysis_status=a.analysis_status,
            links=_links(a),
        )
        return JSONResponse(body)
    if a.status == "failed":
        if a.error_code == "invalid_input":
            body = error_body("invalid_input", a.error or "", audit_id=str(a.id), status=a.status)
            return JSONResponse(body, status_code=422)
        msg = f"Аудит не выполнен: {a.error}"
        return JSONResponse(
            error_body("audit_failed", msg, audit_id=str(a.id), status=a.status), status_code=502
        )
    body = {"audit_id": str(a.id), "status": a.status, "poll": f"/api/audits/{a.id}"}
    return JSONResponse(body, status_code=202)


@router.post(
    "/audit",
    summary="Запустить аудит: {model, zones, policies} -> {verdicts, summary, graph, duration_ms}",
    description=(
        "Задача ставится в очередь (Redis) и сохраняется в историю (PostgreSQL). "
        "При wait=true (по умолчанию) ответ приходит, когда воркер закончил; если дольше "
        "AUDIT_SYNC_TIMEOUT_S, возвращается 202 с audit_id для опроса GET /api/audits/{id}."
    ),
)
async def audit(body: AuditRequest) -> JSONResponse:
    audit_id = await jobs.enqueue(body.payload(), body.source)
    if not body.wait:
        return JSONResponse(
            {"audit_id": str(audit_id), "status": "queued", "poll": f"/api/audits/{audit_id}"},
            status_code=202,
        )
    deadline = time.monotonic() + settings.audit_sync_timeout_s
    delay = 0.05
    while True:
        a = await _get(audit_id)
        assert a is not None
        if a.status in ("done", "failed") or time.monotonic() >= deadline:
            return _audit_response(a)
        await asyncio.sleep(delay)
        delay = min(delay * 1.5, 0.5)


@router.get("/audits", summary="История аудитов, новые сверху")
async def list_audits(
    limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)
) -> dict[str, Any]:
    async with SessionLocal() as s:
        total = await s.scalar(select(func.count()).select_from(Audit))
        rows = (
            await s.execute(
                select(Audit).order_by(Audit.created_at.desc()).limit(limit).offset(offset)
            )
        ).scalars()
        return {"total": total, "items": [_short(a) for a in rows]}


@router.get("/audits/{audit_id}", summary="Один аудит целиком: вход, вердикты, граф, отчёт")
async def get_audit(audit_id: str) -> JSONResponse:
    a = await _get(_uuid(audit_id))
    return JSONResponse(_full(a)) if a else _not_found(audit_id)


def _pending(a: Audit, status: str) -> bool:
    return a.status in ("queued", "running") or status == "pending"


@router.get(
    "/audits/{audit_id}/report",
    summary="Отчёт 1: детерминированный, из сухих данных ядра (202, пока строится)",
)
async def get_report(audit_id: str) -> JSONResponse:
    a = await _get(_uuid(audit_id))
    if a is None:
        return _not_found(audit_id)
    body = {"audit_id": str(a.id), "report_status": a.report_status, "report": a.report}
    if a.report_status == "failed":
        body["report_error"] = a.report_error
    return JSONResponse(body, status_code=202 if _pending(a, a.report_status) else 200)


def _analysis_body(a: Audit) -> dict[str, Any]:
    body: dict[str, Any] = {
        "audit_id": str(a.id),
        "analysis_status": a.analysis_status,
        "analysis": a.analysis,
    }
    if a.analysis_status in ("failed", "skipped"):
        body["analysis_error"] = a.analysis_error
    return body


@router.get(
    "/audits/{audit_id}/analysis",
    summary="Отчёт 2: выводы и аналитика Claude, сверенные с ядром (202, пока строится)",
    description=(
        "analysis_status: pending — Claude ещё думает, done — готово, skipped — не задан "
        "ANTHROPIC_API_KEY, failed — ошибка Claude API (текст в analysis_error). "
        "Итоги и вердикты в analysis взяты из ядра; consistency показывает результат сверки."
    ),
)
async def get_analysis(audit_id: str) -> JSONResponse:
    a = await _get(_uuid(audit_id))
    if a is None:
        return _not_found(audit_id)
    return JSONResponse(
        _analysis_body(a), status_code=202 if _pending(a, a.analysis_status) else 200
    )


@router.post(
    "/audits/{audit_id}/analysis",
    summary="Построить аналитику Claude заново (например, после добавления ключа)",
)
async def rerun_analysis(audit_id: str) -> JSONResponse:
    a = await _get(_uuid(audit_id))
    if a is None:
        return _not_found(audit_id)
    if a.status != "done" or a.result is None:
        raise InputError(f"Аудит {a.id} ещё не завершён (статус {a.status})")
    try:
        analysis = await run_analysis(a.result, a.report, a.model, a.policies)
    except Skip as e:
        await jobs.finish(a.id, analysis_status="skipped", analysis_error=str(e))
        return JSONResponse(error_body("claude_unavailable", str(e)), status_code=503)
    await jobs.finish(a.id, analysis=analysis, analysis_status="done", analysis_error=None)
    return JSONResponse({"audit_id": str(a.id), "analysis_status": "done", "analysis": analysis})


@router.get(
    "/audits/{audit_id}/reports",
    summary="Оба отчёта сразу (для сайта): deterministic и claude со статусами",
)
async def get_reports(audit_id: str) -> JSONResponse:
    a = await _get(_uuid(audit_id))
    if a is None:
        return _not_found(audit_id)
    body = {
        "audit_id": str(a.id),
        "status": a.status,
        "summary": a.summary,
        "deterministic": {
            "status": a.report_status,
            "report": a.report,
            "error": a.report_error,
        },
        "claude": {
            "status": a.analysis_status,
            "analysis": a.analysis,
            "error": a.analysis_error,
        },
        "links": _links(a),
    }
    busy = _pending(a, a.report_status) or _pending(a, a.analysis_status)
    return JSONResponse(body, status_code=202 if busy else 200)


@router.post(
    "/report",
    summary="Отчёт: {audit_id} или {verdicts, summary, graph, model, policies} -> {report}",
)
async def report(body: ReportRequest) -> JSONResponse:
    if body.audit_id:
        a = await _get(_uuid(body.audit_id))
        if a is None:
            return _not_found(body.audit_id)
        if a.status != "done" or a.result is None:
            raise InputError(f"Аудит {a.id} ещё не завершён (статус {a.status})")
        if a.report_status == "done" and a.report is not None:
            return JSONResponse({"audit_id": str(a.id), "report": a.report})
        rep = await run_report(a.result, a.model, a.policies)
        await jobs.finish(a.id, report=rep, report_status="done", report_error=None)
        return JSONResponse({"audit_id": str(a.id), "report": rep})
    assert body.verdicts is not None and body.model is not None and body.policies is not None
    bad = [v for v in body.verdicts if v.get("verdict") not in VERDICTS or "policy" not in v]
    if bad:
        raise InputError(
            "verdicts: у каждого вердикта нужны policy и verdict (proved/violated/unknown)"
        )
    result = {
        "verdicts": body.verdicts,
        "summary": summarize(body.verdicts),
        "graph": body.graph or {"nodes": [], "edges": []},
    }
    return JSONResponse({"report": await run_report(result, body.model, body.policies)})
