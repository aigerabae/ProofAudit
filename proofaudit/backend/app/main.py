from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app import errors, integration, jobs
from app.config import settings
from app.db import create_tables, engine
from app.routers import analysis, audits


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_tables()
    for name in ("PARSE", "AUDIT", "BUILD_REPORT", "TRANSLATE"):
        integration.load(name)  # падаем на старте, а не на первом запросе жюри
    yield
    await engine.dispose()


app = FastAPI(
    title="ProofAudit API",
    description="Доказательный аудит сетевого доступа Kubernetes: парсер -> Z3 -> отчёт.",
    lifespan=lifespan,
)
# CORS открыт, чтобы фронтенд с любого адреса (dev-сервер, файл) мог ходить в API
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
errors.install(app)
app.include_router(analysis.router)
app.include_router(audits.router)


@app.get("/health", tags=["health"])
@app.get("/api/health", tags=["health"])
async def health() -> JSONResponse:
    checks: dict[str, Any] = {}
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        checks["postgres"] = "ok"
    except Exception as e:
        checks["postgres"] = f"error: {type(e).__name__}"
    try:
        await jobs.redis().ping()
        checks["redis"] = "ok"
        checks["queue_length"] = await jobs.redis().llen(jobs.QUEUE_KEY)
    except Exception as e:
        checks["redis"] = f"error: {type(e).__name__}"
    ok = checks["postgres"] == "ok" and checks["redis"] == "ok"
    body = {
        "status": "ok" if ok else "degraded",
        **checks,
        "components": integration.describe(),
        "claude_api_key": bool(settings.anthropic_api_key),
    }
    return JSONResponse(body, status_code=200 if ok else 503)


if settings.frontend_dir.is_dir():  # собранный фронтенд Аяжан, если он есть
    app.mount("/", StaticFiles(directory=settings.frontend_dir, html=True), name="frontend")
else:
    from fastapi.responses import RedirectResponse

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse("/docs")
