"""ТОЧКИ ПОДКЛЮЧЕНИЯ частей команды.

Чтобы подключить настоящую реализацию, поменяйте ОДНУ строку ниже на "модуль:функция".
Можно и без правки кода: переменные окружения PROOFAUDIT_PARSE, PROOFAUDIT_AUDIT,
PROOFAUDIT_BUILD_REPORT, PROOFAUDIT_ANALYZE, PROOFAUDIT_TRANSLATE (см. .env.example)
перекрывают значения.

Контракты (input-spec.md, раздел 15.1):
  parse(files: list[{"name", "content"}]) -> {"model", "warnings"?, "errors"?, "inventory"?, "suggested_policies"?}
                                             (можно вернуть и просто model — API обернёт)
  audit(model, zones, policies)          -> {"verdicts", "summary"?, "graph"?}
  build_report(audit_result, model, policies) -> dict (раздел 11)  — отчёт 1, детерминированный
  analyze(audit_result, report, model, policies) -> dict          — отчёт 2, аналитика Claude
                                             (поля схемы app/plugins/claude_analysis.py; код потом
                                              сверяет их с данными ядра, см. app/analysis.py)
  translate(text, model)                 -> {"policy", "readback"?} | {"error"}
"""

from __future__ import annotations

import importlib
import os
from collections.abc import Callable
from functools import cache
from typing import Any

from app.config import settings

# --- Никита Борсов: парсер YAML -> модель ---------------------------------------
PARSE = "app.plugins.z3_core:parse"  # запасной: "app.plugins.builtin_parser:parse"
# --- Никита Борсов: Z3-ядро -------------------------------------------------------
AUDIT = "app.plugins.z3_core:audit"  # запасной: "app.plugins.reference_core:audit"
# --- Отчёт 1: детерминированный, только из данных ядра ------------------------------
BUILD_REPORT = "app.plugins.template_report:build_report"
# --- Отчёт 2: выводы и аналитика Claude API ----------------------------------------
ANALYZE = (
    "app.plugins.claude_analysis:analyze"  # без ключа/офлайн: "app.plugins.mock_analysis:analyze"
)
# --- Никита Борсов / Айгерим: перевод своих правил через Claude ------------------
TRANSLATE = "app.plugins.mock_translate:translate"  # -> "app.policies.translate:translate"

_DEFAULTS = {
    "PARSE": PARSE,
    "AUDIT": AUDIT,
    "BUILD_REPORT": BUILD_REPORT,
    "ANALYZE": ANALYZE,
    "TRANSLATE": TRANSLATE,
}


class PluginError(RuntimeError):
    pass


class Skip(RuntimeError):
    """Плагин сознательно пропускает шаг (например, не задан ANTHROPIC_API_KEY)."""


def target(name: str) -> str:
    override = os.environ.get(f"PROOFAUDIT_{name}")
    if override:
        return override
    if name == "TRANSLATE" and settings.anthropic_api_key:
        return "app.plugins.spec_extraction:translate"
    return _DEFAULTS[name]


@cache
def load(name: str) -> Callable[..., Any]:
    spec = target(name)
    module_name, _, attr = spec.partition(":")
    try:
        fn = getattr(importlib.import_module(module_name), attr)
    except (ImportError, AttributeError) as e:
        raise PluginError(f"Не удалось загрузить {name}={spec}: {e}") from e
    if not callable(fn):
        raise PluginError(f"{name}={spec} не является функцией")
    result: Callable[..., Any] = fn
    return result


def describe() -> dict[str, str]:
    return {k.lower(): target(k) for k in _DEFAULTS}
