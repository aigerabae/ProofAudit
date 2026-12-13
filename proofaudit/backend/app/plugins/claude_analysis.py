"""Отчёт 2: выводы и аналитика Claude API по результату Z3-ядра.

Claude получает сухие данные аудита (вердикты, примеры атак, граф, модель сети, политики,
детерминированный отчёт) и возвращает JSON строго по схеме ниже (structured outputs).
Факты он не меняет: код в app/analysis.py сверяет ответ с ядром.

Без ANTHROPIC_API_KEY шаг пропускается (analysis_status = skipped), детерминированный отчёт
при этом есть всегда.
"""

import json
from typing import Any

import anthropic

from app.config import settings
from app.integration import Skip
from app.pipeline import ComponentError

JSON = dict[str, Any]
FALLBACK_BETA = "server-side-fallback-2026-07-01"

_TEXT = {"type": "string"}
SCHEMA: JSON = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "headline",
        "risk_level",
        "executive_summary",
        "findings",
        "proved",
        "patterns",
        "priorities",
    ],
    "properties": {
        "headline": {**_TEXT, "description": "Одна фраза-вывод для заголовка"},
        "risk_level": {"type": "string", "enum": ["critical", "high", "medium", "low", "none"]},
        "executive_summary": {**_TEXT, "description": "2–4 предложения для руководителя"},
        "findings": {
            "type": "array",
            "description": "По одной записи на каждую политику с вердиктом violated или unknown",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "policy",
                    "severity",
                    "title",
                    "what_happens",
                    "why",
                    "business_impact",
                    "fix",
                    "fix_yaml",
                ],
                "properties": {
                    "policy": {**_TEXT, "description": "id политики из входных данных"},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                    "title": {**_TEXT, "description": "Короткое название проблемы"},
                    "what_happens": {
                        **_TEXT,
                        "description": "Сценарий атаки или что не удалось проверить",
                    },
                    "why": {**_TEXT, "description": "Какое правило или сервис это допускает"},
                    "business_impact": {**_TEXT, "description": "Чем это грозит бизнесу"},
                    "fix": {**_TEXT, "description": "Конкретное действие"},
                    "fix_yaml": {
                        **_TEXT,
                        "description": "Исправленный фрагмент YAML или пустая строка",
                    },
                },
            },
        },
        "proved": {
            "type": "array",
            "description": "По одной записи на каждую доказанную политику",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["policy", "meaning"],
                "properties": {
                    "policy": _TEXT,
                    "meaning": {
                        **_TEXT,
                        "description": "Что теперь гарантировано, простыми словами",
                    },
                },
            },
        },
        "patterns": {"type": "array", "items": _TEXT},
        "priorities": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["action", "closes", "effort"],
                "properties": {
                    "action": _TEXT,
                    "closes": {"type": "array", "items": _TEXT},
                    "effort": {"type": "string", "enum": ["minutes", "hours", "days"]},
                },
            },
        },
    },
}

SYSTEM = """Ты помогаешь команде платформы понять результаты формальной проверки сетевой \
безопасности Kubernetes-кластера и решить, что делать.

Проверку уже выполнило Z3-ядро ProofAudit. Для каждой политики оно либо доказало её для всех \
адресов и портов в модели (proved), либо нашло конкретный трафик, который её нарушает \
(violated, поле counterexample), либо честно сообщило, что проверить не смогло (unknown, поле \
detail). Эти вердикты — факты, их не надо перепроверять или оспаривать. Твоя задача — \
объяснить их людям и предложить исправления.

Читатели: инженер, который будет чинить, и руководитель, которому нужно понять риск за \
минуту. Пиши по-русски, коротко и конкретно.

Отчёт ценен, пока ему можно доверять, поэтому:
- Не пиши в тексте количество доказанных и нарушенных политик: итоги код подставит сам из \
данных ядра.
- Используй только имена, адреса, CIDR и порты из входных данных. Код сверяет каждый IP и порт \
в твоём тексте с данными ядра и помечает расхождения. В fix_yaml можно писать новый манифест.
- Пример атаки бери из counterexample (source, target, port). Если external=true, source — \
адрес в интернете, который решатель выбрал как пример: речь о любом адресе вне разрешённых.
- because — правила и сервисы, через которые прошёл трафик. Корень проблемы ищи там и в \
манифестах из model.
- Для unknown объясни, чего не хватило для проверки, и что добавить в манифесты.

Что вернуть:
- findings: каждая политика с вердиктом violated или unknown, от самой опасной.
- fix — конкретное действие; fix_yaml — минимальный исправленный фрагмент (NetworkPolicy, \
Service) или пустая строка.
- proved: каждая доказанная политика и что именно теперь гарантировано.
- patterns: общие причины, если несколько нарушений вызваны одним правилом. Иначе пустой список.
- priorities: шаги исправления по порядку; closes — id политик, которые закроет шаг.
- risk_level — общий уровень риска, headline — одна фраза-вывод, executive_summary — 2–4 \
предложения для руководителя."""


def _client() -> anthropic.AsyncAnthropic:
    return anthropic.AsyncAnthropic(
        api_key=settings.anthropic_api_key,
        timeout=settings.claude_timeout_s,
        max_retries=2,
    )


def _payload(audit_result: JSON, report: JSON | None, model: JSON, policies: list[JSON]) -> str:
    data = {
        "summary": audit_result["summary"],
        "verdicts": audit_result["verdicts"],
        "policies": policies,
        "graph": audit_result.get("graph"),
        "model": model,
        "deterministic_report_headline": (report or {}).get("headline"),
    }
    return "Данные аудита:\n```json\n" + json.dumps(data, ensure_ascii=False) + "\n```"


async def _create(client: anthropic.AsyncAnthropic, **kwargs: Any) -> Any:
    if settings.claude_fallbacks == "off":
        return await client.beta.messages.create(**kwargs)
    try:
        return await client.beta.messages.create(
            **kwargs, betas=[FALLBACK_BETA], fallbacks="default"
        )
    except anthropic.BadRequestError as e:
        if "fallback" not in str(e).lower():
            raise
        return await client.beta.messages.create(**kwargs)  # сервер не принял fallbacks


async def analyze(
    audit_result: JSON, report: JSON | None, model: JSON, policies: list[JSON]
) -> JSON:
    if not settings.anthropic_api_key:
        raise Skip("Не задан ANTHROPIC_API_KEY: добавьте его в .env и перезапустите стек")
    try:
        resp = await _create(
            _client(),
            model=settings.claude_model,
            max_tokens=settings.claude_max_tokens,
            system=SYSTEM,
            messages=[{"role": "user", "content": _payload(audit_result, report, model, policies)}],
            output_config={
                "effort": settings.claude_effort,
                "format": {"type": "json_schema", "schema": SCHEMA},
            },
        )
    except anthropic.AuthenticationError as e:
        raise ComponentError("Claude API отклонил ANTHROPIC_API_KEY: проверьте ключ") from e
    except anthropic.RateLimitError as e:
        raise ComponentError("Claude API: превышен лимит запросов, повторите позже") from e
    except anthropic.APIStatusError as e:
        raise ComponentError(f"Claude API вернул {e.status_code}: {e.message}") from e
    except anthropic.APIConnectionError as e:
        raise ComponentError("Нет связи с Claude API (api.anthropic.com)") from e

    if resp.stop_reason == "refusal":
        details = getattr(resp, "stop_details", None)
        category = getattr(details, "category", None)
        raise ComponentError(f"Claude отказался анализировать эти данные (категория: {category})")
    if resp.stop_reason == "max_tokens":
        raise ComponentError(
            f"Ответ Claude обрезан на {settings.claude_max_tokens} токенах: увеличьте CLAUDE_MAX_TOKENS"
        )
    text = next((b.text for b in resp.content if b.type == "text"), None)
    if not text:
        raise ComponentError("Claude не вернул текст анализа")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ComponentError(f"Claude вернул не JSON: {e}") from e
    if not isinstance(data, dict):
        raise ComponentError("Claude вернул JSON не того вида")
    data["generator"] = "claude"
    data["model_used"] = resp.model
    data["usage"] = {
        "input_tokens": resp.usage.input_tokens,
        "output_tokens": resp.usage.output_tokens,
    }
    return data
