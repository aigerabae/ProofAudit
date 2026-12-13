"""Единый формат ошибок: {"error": {"code", "message", "details"}} с понятным текстом по-русски."""

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy.exc import OperationalError

from app.integration import PluginError
from app.pipeline import ComponentError, InputError


def error_body(code: str, message: str, details: list[str] | None = None, **extra: Any) -> Any:
    return {"error": {"code": code, "message": message, "details": details or []}, **extra}


def _loc(loc: tuple[Any, ...]) -> str:
    return ".".join(str(x) for x in loc if x not in ("body",))


def _msg(err: dict[str, Any]) -> str:
    msg = str(err.get("msg", "")).removeprefix("Value error, ")
    if err.get("type") == "json_invalid":
        return "Тело запроса — не JSON. Проверьте кавычки и запятые"
    if err.get("type") == "missing":
        msg = "обязательное поле не заполнено"
    where = _loc(tuple(err.get("loc", ())))
    return f"{where}: {msg}" if where else msg


def install(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = [_msg(e) for e in exc.errors()]
        message = details[0] if len(details) == 1 else "Ошибки во входных данных"
        return JSONResponse(error_body("invalid_input", message, details), status_code=422)

    @app.exception_handler(InputError)
    async def _input(_: Request, exc: InputError) -> JSONResponse:
        return JSONResponse(error_body("invalid_input", str(exc), exc.details), status_code=422)

    @app.exception_handler(ComponentError)
    async def _component(_: Request, exc: ComponentError) -> JSONResponse:
        return JSONResponse(error_body("component_failed", str(exc)), status_code=502)

    @app.exception_handler(PluginError)
    async def _plugin(_: Request, exc: PluginError) -> JSONResponse:
        return JSONResponse(error_body("plugin_not_loaded", str(exc)), status_code=500)

    @app.exception_handler(RedisError)
    async def _redis(_: Request, exc: RedisError) -> JSONResponse:
        msg = "Очередь задач (Redis) недоступна, попробуйте через минуту"
        return JSONResponse(error_body("queue_unavailable", msg), status_code=503)

    @app.exception_handler(OperationalError)
    async def _db(_: Request, exc: OperationalError) -> JSONResponse:
        msg = "База данных недоступна, попробуйте через минуту"
        return JSONResponse(error_body("db_unavailable", msg), status_code=503)
