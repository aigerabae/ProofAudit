"""Шаги до аудита: загрузка манифестов, демо, перевод своих правил (input-spec.md, раздел 8)."""

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.datastructures import UploadFile

from app.config import DEFAULT_ZONES, settings
from app.errors import error_body
from app.pipeline import ComponentError, InputError, readback, run_parse, run_translate
from app.plugins.claude import ClaudeError
from app.plugins.company_website import CompanyName, WebsiteError, lookup_company
from app.plugins.spec_extraction import ExtractionError, extract_specifications
from app.schemas import (
    CompanyLookupRequest,
    SpecificationExtractionRequest,
    TranslateRequest,
    Zones,
)

router = APIRouter(prefix="/api", tags=["analysis"])

YAML_EXT = (".yaml", ".yml")


def _too_big() -> InputError:
    mb = settings.max_upload_bytes / 1024 / 1024
    return InputError(f"Слишком большой набор файлов (больше {mb:g} МБ)")


def _decode(name: str, raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError(f"Файл {name}: это не текстовый YAML (не UTF-8)") from None


def _zones(raw: Any) -> dict[str, list[str]]:
    if raw in (None, ""):
        return {k: list(v) for k, v in DEFAULT_ZONES.items()}
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
        return Zones.model_validate(data).model_dump()
    except json.JSONDecodeError:
        raise InputError('zones: ожидается JSON, например {"internal": ["10.0.0.0/8"]}') from None
    except ValidationError as e:
        details = [str(err["msg"]).removeprefix("Value error, ") for err in e.errors()]
        raise InputError("Неверные сетевые зоны. Формат: 10.0.0.0/8", details) from None


async def _read_input(request: Request) -> tuple[list[dict[str, str]], dict[str, list[str]]]:
    """Принимает multipart (files[] и/или text, zones) или JSON {"text", "zones"}."""
    declared = int(request.headers.get("content-length") or 0)
    if declared > settings.max_upload_bytes + 64 * 1024:  # запас на multipart-обвязку
        raise _too_big()
    files: list[dict[str, str]] = []
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("application/json"):
        try:
            body = await request.json()
        except ValueError:
            raise InputError("Тело запроса — не JSON") from None
        if not isinstance(body, dict):
            raise InputError('Ожидается JSON-объект {"text": "..."}')
        text, zones_raw = body.get("text"), body.get("zones")
    elif ctype.startswith("multipart/form-data") or ctype.startswith("application/x-www-form"):
        form = await request.form()
        for item in form.getlist("files") + form.getlist("file"):
            if not isinstance(item, UploadFile):
                continue
            name = item.filename or "upload.yaml"
            if not name.lower().endswith(YAML_EXT):
                raise InputError(f"Файл {name}: поддерживаются только .yaml и .yml")
            files.append({"name": name, "content": _decode(name, await item.read())})
        text, zones_raw = form.get("text"), form.get("zones")
    else:
        raise InputError(
            "Загрузите YAML-файлы (multipart/form-data, поле files) или вставьте текст"
        )
    if isinstance(text, str) and text.strip():
        files.append({"name": "text", "content": text})
    if not files:
        raise InputError("Загрузите хотя бы один YAML-файл или вставьте текст манифестов")
    if sum(len(f["content"].encode()) for f in files) > settings.max_upload_bytes:
        raise _too_big()
    return files, _zones(zones_raw)


async def _parse_response(files: list[dict[str, str]], zones: dict[str, list[str]]) -> JSONResponse:
    result = await run_parse(files, zones)
    result["warnings"] = result["warnings"] + Zones.model_validate(zones).warnings()
    if result["errors"]:
        body = error_body("invalid_manifests", result["errors"][0], result["errors"], **result)
        return JSONResponse(body, status_code=422)
    return JSONResponse(result)


@router.post(
    "/parse",
    summary="Kubernetes-манифесты -> модель, inventory, предложенные политики",
    openapi_extra={
        "requestBody": {
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "files": {
                                "type": "array",
                                "items": {"type": "string", "format": "binary"},
                            },
                            "text": {"type": "string"},
                            "zones": {"type": "string", "description": "JSON зон (необяз.)"},
                        },
                    }
                },
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"text": {"type": "string"}, "zones": {"type": "object"}},
                    }
                },
            }
        }
    },
)
async def parse(request: Request) -> JSONResponse:
    files, zones = await _read_input(request)
    return await _parse_response(files, zones)


@router.get("/demo", summary="То же, что /api/parse, для демо-набора ShopDemo")
async def demo() -> JSONResponse:
    demo_dir = settings.demo_dir
    paths = sorted(p for p in demo_dir.glob("*") if p.suffix in YAML_EXT)
    if not paths:
        raise InputError(f"Демо-набор не найден в {demo_dir}")
    files = [{"name": p.name, "content": p.read_text(encoding="utf-8")} for p in paths]
    zones = {k: list(v) for k, v in DEFAULT_ZONES.items()}
    response = await _parse_response(files, zones)
    policies_file = demo_dir / "policies.json"
    if response.status_code == 200 and policies_file.exists():
        body = json.loads(bytes(response.body))
        body["suggested_policies"] = json.loads(policies_file.read_text(encoding="utf-8"))
        body["files"] = [p.name for p in paths]
        return JSONResponse(body)
    return response


@router.post("/policies/translate", summary="Своё правило текстом -> Policy JSON + пересказ")
async def translate(body: TranslateRequest) -> dict[str, Any]:
    return await run_translate(body.text, body.model.model_dump())


@router.post("/company/lookup", summary="Публичный сайт → название компании")
async def company_lookup(body: CompanyLookupRequest) -> CompanyName:
    try:
        return await asyncio.to_thread(lookup_company, body.url)
    except WebsiteError as error:
        raise InputError(str(error)) from None
    except ClaudeError as error:
        raise ComponentError(str(error)) from None


@router.post("/specifications/extract", summary="Описание системы → предложения политик и зон")
async def specification_extraction(body: SpecificationExtractionRequest) -> dict[str, Any]:
    try:
        result = await asyncio.to_thread(extract_specifications, body.text, body.model.model_dump())
    except ExtractionError as error:
        raise InputError(str(error)) from None
    except ClaudeError as error:
        raise ComponentError(str(error)) from None
    for proposal in result["policies"]:
        proposal["readback"] = readback(proposal["policy"])
    return result
