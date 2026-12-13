"""Вызов подключаемых частей (app/integration.py) с проверкой их входа и выхода.

API и воркер работают только через эти функции: если плагин вернул что-то не по
контракту, пользователь получает понятную ошибку, а не 500 с трейсбеком.
"""

import asyncio
import inspect
import time
from typing import Any

from pydantic import ValidationError

from app import integration
from app.inventory import build_inventory, suggest_policies
from app.schemas import Policy

JSON = dict[str, Any]


class InputError(ValueError):
    """Ошибка во входных данных пользователя: отдаём 422 с текстом."""

    def __init__(self, message: str, details: list[str] | None = None) -> None:
        super().__init__(message)
        self.details = details or []


class ComponentError(RuntimeError):
    """Подключённая часть упала или нарушила контракт: отдаём 502 с текстом."""


async def call(name: str, *args: Any) -> Any:
    fn = integration.load(name)
    try:
        if inspect.iscoroutinefunction(fn):
            return await fn(*args)
        return await asyncio.to_thread(fn, *args)
    except (InputError, ComponentError, integration.Skip):
        raise
    except Exception as e:  # плагин чужой: любая его ошибка — ошибка компонента
        raise ComponentError(f"{name.lower()}: {type(e).__name__}: {e}") from e


# ---------------------------------------------------------------- parse
async def run_parse(files: list[dict[str, str]], zones: dict[str, list[str]]) -> JSON:
    out = await call("PARSE", files)
    if not isinstance(out, dict):
        raise ComponentError("parse: ожидался JSON-объект")
    if "workloads" in out:  # плагин вернул голую модель
        out = {"model": out}
    model = out.get("model")
    if not isinstance(model, dict):
        raise ComponentError("parse: в ответе нет model")
    model.setdefault("zones", zones)
    warnings = list(dict.fromkeys([*(out.get("warnings") or []), *(model.get("warnings") or [])]))
    errors = list(out.get("errors") or [])
    if not errors and not model.get("workloads"):
        errors.append("Не нашли ни одного сервиса. Загрузите файлы с Deployment или Pod")
    return {
        "model": model,
        "inventory": out.get("inventory") or build_inventory(model),
        "suggested_policies": out.get("suggested_policies") or suggest_policies(model, zones),
        "warnings": warnings,
        "errors": errors,
    }


# ---------------------------------------------------------------- audit
VERDICTS = {"proved", "violated", "unknown"}


def summarize(verdicts: list[JSON]) -> JSON:
    count = {k: sum(v["verdict"] == k for v in verdicts) for k in ("proved", "violated", "unknown")}
    return {"total": len(verdicts), **count}


async def run_audit(model: JSON, zones: JSON, policies: list[JSON]) -> JSON:
    started = time.perf_counter()
    out = await call("AUDIT", model, zones, policies)
    if not isinstance(out, dict) or not isinstance(out.get("verdicts"), list):
        raise ComponentError("audit: в ответе нет списка verdicts")
    ids = {p["id"] for p in policies}
    for v in out["verdicts"]:
        if (
            not isinstance(v, dict)
            or v.get("verdict") not in VERDICTS
            or v.get("policy") not in ids
        ):
            raise ComponentError(f"audit: некорректный вердикт {v!r}")
    # Цифры считает код, а не плагин и не Claude (раздел 10): пересчитываем всегда.
    summary = summarize(out["verdicts"])
    return {
        "verdicts": out["verdicts"],
        "summary": summary,
        "graph": out.get("graph") or {"nodes": [], "edges": []},
        "duration_ms": int((time.perf_counter() - started) * 1000),
    }


# ---------------------------------------------------------------- report
async def run_report(audit_result: JSON, model: JSON, policies: list[JSON]) -> JSON:
    report = await call("BUILD_REPORT", audit_result, model, policies)
    if isinstance(report, str):
        report = {"markdown": report}
    if not isinstance(report, dict):
        raise ComponentError("build_report: ожидался JSON-объект или Markdown-строка")
    return report


# ---------------------------------------------------------------- analysis (отчёт 2)
async def run_analysis(
    audit_result: JSON, report: JSON | None, model: JSON, policies: list[JSON]
) -> JSON:
    """Аналитика Claude, сверенная с данными ядра. integration.Skip — шаг пропущен."""
    from app.analysis import ground

    raw = await call("ANALYZE", audit_result, report, model, policies)
    if not isinstance(raw, dict):
        raise ComponentError("analyze: ожидался JSON-объект")
    return ground(raw, audit_result, model, policies)


# ---------------------------------------------------------------- translate
def _selector(sel: dict[str, str]) -> str:
    return ", ".join(f"{k}={v}" for k, v in sel.items()) or "все поды"


def readback(policy: JSON) -> str:
    """Пересказ для подтверждения строит КОД из JSON, а не Claude (раздел 6.3, п. 4)."""
    port = f"на порт {policy['port']}" if policy.get("port") else "на любой порт"
    if policy["kind"] == "all_pods_isolated":
        return f"Проверим: каждый под в namespace «{policy.get('namespace')}» выбран входящей сетевой политикой. Верно?"
    t = policy["target"]
    target = f"до подов `{_selector(t.get('podSelector') or {})}` в `{t['namespace']}`"
    if policy["kind"] == "not_reachable_from_internet":
        return f"Проверим: {target} нельзя достучаться ни с одного адреса интернета, {port}. Верно?"
    parts = []
    for s in policy.get("allowed_sources") or []:
        if "cidr" in s:
            parts.append(f"адресов `{s['cidr']}`")
        else:
            parts.append(f"подов `{_selector(s.get('podSelector') or {})}` в `{s['namespace']}`")
    return f"Проверим: {target} можно достучаться только с {' или '.join(parts)}, {port}. Верно?"


async def run_translate(text: str, model: JSON) -> JSON:
    out = await call("TRANSLATE", text, model)
    if not isinstance(out, dict):
        raise ComponentError("translate: ожидался JSON-объект")
    if out.get("error"):
        raise InputError(str(out["error"]))
    try:
        policy = Policy.model_validate({**(out.get("policy") or {}), "origin": "custom"}).dump()
    except ValidationError as e:
        raise InputError(
            "Не удалось понять правило, переформулируйте",
            [err["msg"] for err in e.errors()],
        ) from e
    known = {w["namespace"] for w in model.get("workloads", [])}
    ns = (policy.get("target") or {}).get("namespace") or policy.get("namespace")
    if ns not in known:
        raise InputError(f"Не удалось понять правило: сервис в namespace «{ns}» не найден")
    return {"policy": policy, "readback": readback(policy)}
