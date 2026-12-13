"""Адаптер настоящего Z3-ядра команды (Breakthrough/core_converter_infr2smt, Никита Борсов).

Ядро — отдельный пакет со своими тестами; здесь только приведение к контрактам API
(app/integration.py). Ошибки ввода ядра (core InputError) превращаются в 422 с текстом ядра.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

from app.pipeline import InputError

try:
    import core_converter_infr2smt as core
except ImportError:  # локальный запуск без PYTHONPATH: пакет лежит в Breakthrough/
    here = Path(__file__).resolve()
    for root in (here.parents[2], here.parents[4] if len(here.parents) > 4 else here.parents[2]):
        if (root / "core_converter_infr2smt").is_dir() and str(root) not in sys.path:
            sys.path.insert(0, str(root))
    import core_converter_infr2smt as core


# Сообщения ядра на английском: показываем пользователю по-русски (раздел 12 input-spec).
_RU: list[tuple[str, str]] = [
    (
        r"^(?P<f>.+?), line (?P<l>\d+): could not read YAML$",
        "Файл {f}, строка {l}: не удалось прочитать YAML",
    ),
    (r"^(?P<f>.+?): could not read YAML$", "Файл {f}: не удалось прочитать YAML"),
    (
        r"^no Deployment, StatefulSet, DaemonSet, or Pod found$",
        "Не нашли ни одного сервиса. Загрузите файлы с Deployment или Pod",
    ),
    (r"^the combined manifest input exceeds 2 MiB$", "Слишком большой набор файлов (больше 2 МБ)"),
    (r"^(?P<f>.+?): expected Unicode text$", "Файл {f}: это не текстовый YAML (не UTF-8)"),
    (
        r"^(?P<k>\w+): skipped sensitive resource$",
        "{k}: секреты мы не используем и не сохраняем, пропущен",
    ),
    (
        r"^Environment or kubeconfig file skipped$",
        "Файл окружения или kubeconfig пропущен и не сохранён",
    ),
    (r"^(?P<r>.+?): resource type skipped$", "Пропущено (не анализируется): {r}"),
    (r"^(?P<r>.+?): egress is outside the audit$", "{r}: исходящий трафик (egress) не проверяется"),
    (
        r"^(?P<r>.+?): environment settings skipped$",
        "{r}: переменные окружения пропущены и не сохранены",
    ),
    (
        r"^No NetworkPolicies found; pod ingress is allowed by default$",
        "Сетевых политик нет: в Kubernetes это значит, что всё открыто для всех. "
        "Скорее всего, аудит найдёт проблемы",
    ),
    (
        r"^(?P<r>.+?): externalTrafficPolicy is Cluster, external source IP is uncertain$",
        "{r}: externalTrafficPolicy=Cluster, исходный IP клиента не сохраняется, "
        "проверки внешнего доступа могут получить «не удалось проверить»",
    ),
]


def ru(message: str) -> str:
    for pattern, template in _RU:
        m = re.match(pattern, message)
        if m:
            return template.format(**m.groupdict())
    return message


def parse(files: list[dict[str, str]]) -> dict[str, Any]:
    try:
        model: dict[str, Any] = core.parse({f["name"]: f["content"] for f in files})
    except core.InputError as e:
        empty: dict[str, list[Any]] = {
            "namespaces": [],
            "workloads": [],
            "services": [],
            "networkPolicies": [],
        }
        return {"model": empty, "warnings": [], "errors": [ru(str(e))]}
    warnings = [ru(w) for w in model.get("warnings") or []]
    model["warnings"] = warnings
    return {"model": model, "warnings": warnings, "errors": []}


def audit(
    model: dict[str, Any], zones: dict[str, Any], policies: list[dict[str, Any]]
) -> dict[str, Any]:
    try:
        result: dict[str, Any] = core.audit(model, zones, policies)
    except core.InputError as e:
        raise InputError(f"Ядро отклонило входные данные: {ru(str(e))}") from e
    return result
