"""Structured Claude calls shared by the extraction plugins."""

import json
from typing import Any

from anthropic import Anthropic, APIError
from pydantic import BaseModel, ValidationError

from app.config import settings


class ClaudeError(RuntimeError):
    """A provider or configuration failure safe to show to the caller."""


def require_claude() -> str:
    if not settings.anthropic_api_key:
        raise ClaudeError("Настройте ANTHROPIC_API_KEY для извлечения данных через Claude")
    return settings.anthropic_api_key


def extract_json[Output: BaseModel](
    instructions: str,
    data: dict[str, Any],
    schema: type[Output],
    *,
    max_tokens: int,
) -> Output:
    try:
        with Anthropic(api_key=require_claude(), timeout=20.0, max_retries=0) as client:
            response = client.messages.parse(
                model=settings.claude_model,
                system=instructions,
                messages=[{"role": "user", "content": json.dumps(data, ensure_ascii=False)}],
                output_format=schema,
                max_tokens=max_tokens,
            )
    except (APIError, ValidationError, ValueError):
        raise ClaudeError("Claude не вернул корректный результат извлечения") from None
    if response.stop_reason != "end_turn" or response.parsed_output is None:
        raise ClaudeError("Claude не завершил извлечение данных")
    return response.parsed_output
